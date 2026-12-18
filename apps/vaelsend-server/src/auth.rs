//! Caller identities, credentials, and request authorization.
//!
//! Three authentication modes exist, and only the third is an
//! *application* mode with named identities:
//!
//! - **Local trust** (no `[auth]`): no credential is checked. Requests
//!   authenticate as a synthetic send-only actor, so even code paths
//!   that reuse authorization later cannot accidentally gain history or
//!   admin powers from the absence of auth config.
//! - **Legacy bearer** (`[auth] mode = "bearer"`): one startup-loaded
//!   token authenticates as a synthetic *sender* actor only — `send`
//!   scope, all configured destinations, never history or admin. This
//!   preserves the single-token behaviour without accidentally making
//!   that token an administrator.
//! - **Applications** (`[auth] mode = "applications"`): named
//!   application identities, each with a [`Role`], effective [`Scope`]s,
//!   a per-application destination allowlist, and one or more
//!   credentials (overlapping credentials are how rotation works: the
//!   next token is added alongside the current one, then the old one is
//!   removed, expires, or is revoked — all by restart). A credential
//!   may carry an expiry instant and a revoked flag; expired and revoked
//!   credentials never authenticate.
//!
//! [`AuthConfig::authenticate_at`] is the reusable authorization entry
//! point: it maps a presented token to an [`Actor`] or a sanitized
//! [`AuthenticationFailure`]. HTTP turns every failure into the same
//! `401` (the failure kind is for audit only), a successful actor
//! without the `send` scope into `403`, and [`Actor::require_scope`] /
//! [`Actor::require_admin`] are the guards future endpoints (history,
//! admin, async handlers) should call — both are sync functions usable
//! directly from async handlers, and [`AuthConfig::authorize_token`] is
//! an async wrapper over the same core for callers that prefer one.

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vaelsend_core::is_valid_destination_name;

use crate::audit::AuditEvent;
use crate::config_file::ConfigLoadError;

/// Maximum number of named applications in applications mode.
pub const MAX_APPLICATIONS: usize = 64;
/// Maximum number of credentials (overlapping rotation tokens) per
/// application.
pub const MAX_CREDENTIALS_PER_APPLICATION: usize = 8;

/// Application identity reported for the legacy single-bearer mode.
pub const LEGACY_APPLICATION_ID: &str = "legacy-bearer";
/// Application identity reported for local trust (no `[auth]`).
pub const LOCAL_TRUST_APPLICATION_ID: &str = "local-trust";

/// Compares two byte strings without early exit: the loop always runs to
/// the longer length and folds both the length difference and every byte
/// difference into one accumulator, so the comparison does not
/// short-circuit on the first mismatch. Used for bearer tokens, where an
/// early-exit compare would leak the matching prefix through timing.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut accumulator = a.len() ^ b.len();
    let longest = a.len().max(b.len());
    for index in 0..longest {
        let left = if index < a.len() { a[index] } else { 0 };
        let right = if index < b.len() { b[index] } else { 0 };
        accumulator |= usize::from(left ^ right);
    }
    accumulator == 0
}

/// A validated bearer token. The token is a secret: it is never logged,
/// and its `Debug` output is redacted.
#[derive(Clone)]
pub struct BearerToken(String);

impl BearerToken {
    /// Builds a bearer token from an already-resolved (non-file) value,
    /// validating it exactly like a token read from a secret file: it
    /// must be non-empty, bounded, and contain only visible ASCII other
    /// than space (the characters legal inside an
    /// `Authorization: Bearer …` header).
    pub fn new(token: impl Into<String>) -> Result<Self, ConfigLoadError> {
        let token = token.into();
        let valid = !token.is_empty()
            && (token.len() as u64) <= crate::secrets::MAX_SECRET_FILE_BYTES
            && token.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
        if !valid {
            return Err(ConfigLoadError::new("auth bearer token is invalid"));
        }
        Ok(Self(token))
    }

    /// Returns the token value. Sensitive: never log, echo, or format
    /// this into an error message.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `presented` matches this token, compared in constant time
    /// (see [`constant_time_eq`]).
    #[must_use]
    pub fn verify(&self, presented: &str) -> bool {
        constant_time_eq(self.0.as_bytes(), presented.as_bytes())
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerToken(REDACTED)")
    }
}

impl PartialEq for BearerToken {
    fn eq(&self, other: &Self) -> bool {
        // Equality on tokens goes through the constant-time compare too,
        // so no caller can accidentally use a short-circuiting comparison.
        self.verify(other.as_str())
    }
}

impl Eq for BearerToken {}

/// An action an authenticated actor may be authorized for. Scopes are
/// the permissions endpoints check; roles (below) are identity classes
/// whose default scope bundles differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// Call `POST /v1/notifications`.
    Send,
    /// Read admin data (history, queue, audit, configuration views).
    History,
    /// Edit admin configuration endpoints (with the `admin` role).
    Admin,
}

impl Scope {
    /// Parses a config scope value (exact lowercase).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "send" => Some(Self::Send),
            "history" => Some(Self::History),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    /// Returns the stable wire/config name of this scope.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Send => "send",
            Self::History => "history",
            Self::Admin => "admin",
        }
    }
}

/// The identity class of an application. The sender role is distinct
/// from the viewer/operator/admin roles: it exists precisely for
/// callers that only send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Sends notifications; nothing else.
    Sender,
    /// Reads history; cannot send.
    Viewer,
    /// Sends and reads history (operates integrations); no admin.
    Operator,
    /// Sends, reads history, and administers.
    Admin,
}

impl Role {
    /// Parses a config role value (exact lowercase).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "sender" => Some(Self::Sender),
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    /// Returns the stable wire/config name of this role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sender => "sender",
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    /// The default scope bundle for this role, used when an application
    /// does not list explicit scopes.
    #[must_use]
    pub const fn scopes(self) -> &'static [Scope] {
        match self {
            Self::Sender => &[Scope::Send],
            Self::Viewer => &[Scope::History],
            Self::Operator => &[Scope::Send, Scope::History],
            Self::Admin => &[Scope::Send, Scope::History, Scope::Admin],
        }
    }
}

/// The admin-console role of an actor (`viewer` reads, `operator`
/// replays, `admin` edits), mirroring the admin API contract. The
/// sender role has no admin role: sender-class actors (including legacy
/// bearer and local trust) can never administer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AdminRole {
    /// Reads admin data (with the `history` scope); cannot replay or edit.
    Viewer,
    /// Reads and may replay queue items for authorized destinations.
    Operator,
    /// Reads, replays, and edits configuration (with the `admin` scope).
    Admin,
}

impl AdminRole {
    /// Parses an admin role value (exact lowercase).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    /// Returns the stable wire name of this admin role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    /// Whether this role ranks at least `minimum`
    /// (`viewer` < `operator` < `admin`).
    #[must_use]
    pub const fn at_least(self, minimum: Self) -> bool {
        (self as u8) >= (minimum as u8)
    }

    /// Whether this role may replay queue items (operator and above;
    /// destination authorization still applies per item).
    #[must_use]
    pub const fn can_replay(self) -> bool {
        self.at_least(Self::Operator)
    }

    /// Whether this role may edit configuration (admin only; the
    /// `admin` scope is additionally required server-side).
    #[must_use]
    pub const fn can_edit(self) -> bool {
        self.at_least(Self::Admin)
    }
}

fn canonical_scopes(mut scopes: Vec<Scope>) -> Vec<Scope> {
    scopes.sort_unstable();
    scopes.dedup();
    scopes
}

/// Which destinations an actor may send to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationAllowlist {
    /// Every destination in the operator config (legacy bearer and
    /// local-trust actors only).
    AllConfigured,
    /// Only the named configured destinations (applications mode; an
    /// empty list allows none).
    Only(Vec<String>),
}

/// Why authentication failed. This is an audit/operator diagnostic: the
/// HTTP layer maps every variant to the same uniform `401` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthenticationFailure {
    /// No credential was presented.
    Missing,
    /// The credential header was malformed.
    Malformed,
    /// More than one credential header was presented.
    Duplicate,
    /// The presented token matches no configured credential.
    UnknownCredential,
    /// The presented token matches a credential past its expiry.
    ExpiredCredential,
    /// The presented token matches a revoked credential.
    RevokedCredential,
}

impl AuthenticationFailure {
    /// Returns the stable audit name of this failure.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Malformed => "malformed",
            Self::Duplicate => "duplicate",
            Self::UnknownCredential => "unknown_credential",
            Self::ExpiredCredential => "expired_credential",
            Self::RevokedCredential => "revoked_credential",
        }
    }
}

/// An authenticated identity: who a request acts as, after its token
/// matched a usable credential. Actors carry no secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    application_id: String,
    role: Role,
    scopes: Vec<Scope>,
    destinations: DestinationAllowlist,
}

impl Actor {
    /// Builds an actor with canonicalized (sorted, deduplicated) scopes.
    #[must_use]
    pub fn new(
        application_id: impl Into<String>,
        role: Role,
        scopes: Vec<Scope>,
        destinations: DestinationAllowlist,
    ) -> Self {
        Self {
            application_id: application_id.into(),
            role,
            scopes: canonical_scopes(scopes),
            destinations,
        }
    }

    /// Returns the application identity name.
    #[must_use]
    pub fn application_id(&self) -> &str {
        &self.application_id
    }

    /// Returns the identity's role.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Returns the actor's admin-console role, or `None` for
    /// sender-class actors (sender role, legacy bearer, local trust),
    /// which can never administer.
    #[must_use]
    pub const fn admin_role(&self) -> Option<AdminRole> {
        match self.role {
            Role::Viewer => Some(AdminRole::Viewer),
            Role::Operator => Some(AdminRole::Operator),
            Role::Admin => Some(AdminRole::Admin),
            Role::Sender => None,
        }
    }

    /// Returns the actor's effective scopes, in canonical order.
    #[must_use]
    pub fn scopes(&self) -> &[Scope] {
        &self.scopes
    }

    /// Returns the actor's destination allowlist.
    #[must_use]
    pub fn destination_allowlist(&self) -> &DestinationAllowlist {
        &self.destinations
    }

    /// Whether this actor holds `scope`.
    #[must_use]
    pub fn can(&self, scope: Scope) -> bool {
        self.scopes.contains(&scope)
    }

    /// Whether this actor holds the `admin` scope. Note this is a scope
    /// check, not a role check: an `admin`-role identity whose explicit
    /// scopes were restricted does not pass, and neither do the
    /// local-trust or legacy-bearer actors (send only).
    #[must_use]
    pub fn has_admin_scope(&self) -> bool {
        self.can(Scope::Admin)
    }

    /// Whether this actor may send to `destination` under its allowlist.
    #[must_use]
    pub fn allows_destination(&self, destination: &str) -> bool {
        match &self.destinations {
            DestinationAllowlist::AllConfigured => true,
            DestinationAllowlist::Only(names) => names.iter().any(|name| name == destination),
        }
    }

    /// Returns this actor if it holds `scope`, else an
    /// [`AuthorizationError`]. This is the guard future endpoints call
    /// (and the notification handler calls with [`Scope::Send`]).
    ///
    /// # Errors
    /// Returns an error naming the missing scope when not held.
    pub fn require_scope(&self, scope: Scope) -> Result<Actor, AuthorizationError> {
        if self.can(scope) {
            Ok(self.clone())
        } else {
            Err(AuthorizationError::new(scope))
        }
    }

    /// Returns this actor if it may administer, i.e. holds the
    /// [`Scope::Admin`] scope (see [`Actor::has_admin_scope`]).
    ///
    /// # Errors
    /// Returns an error when the admin scope is not held.
    pub fn require_admin(&self) -> Result<Actor, AuthorizationError> {
        self.require_scope(Scope::Admin)
    }
}

/// A failed scope requirement. Carries only the required scope name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationError {
    required_scope: Scope,
}

impl AuthorizationError {
    /// Creates an error for a missing `required_scope`.
    #[must_use]
    pub const fn new(required_scope: Scope) -> Self {
        Self { required_scope }
    }

    /// Returns the scope that was required.
    #[must_use]
    pub const fn required_scope(&self) -> Scope {
        self.required_scope
    }
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "forbidden: missing {} scope",
            self.required_scope.as_str()
        )
    }
}

impl std::error::Error for AuthorizationError {}

/// One startup-loaded credential: a token plus its lifecycle state
/// (expiry instant and revocation). Revoked and expired credentials are
/// retained so presented tokens matching them fail as expired/revoked
/// (audit-distinct) rather than merely unknown — and always `401`.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct StoredCredential {
    token: BearerToken,
    expires_at: Option<SystemTime>,
    revoked: bool,
}

impl StoredCredential {
    pub(crate) fn new(
        token: String,
        expires_at: Option<SystemTime>,
        revoked: bool,
    ) -> Result<Self, ConfigLoadError> {
        Ok(Self {
            token: BearerToken::new(token)?,
            expires_at,
            revoked,
        })
    }

    fn verify(&self, presented: &str) -> bool {
        self.token.verify(presented)
    }

    fn failure_at(&self, now: SystemTime) -> Option<AuthenticationFailure> {
        if self.revoked {
            Some(AuthenticationFailure::RevokedCredential)
        } else if self.expires_at.is_some_and(|expiry| now >= expiry) {
            Some(AuthenticationFailure::ExpiredCredential)
        } else {
            None
        }
    }

    fn expires_at_unix(&self) -> Option<u64> {
        self.expires_at
            .and_then(|expiry| expiry.duration_since(UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs())
    }

    fn lifecycle_event(
        &self,
        application_id: &str,
        credential_index: usize,
        now: SystemTime,
    ) -> AuditEvent {
        if self.revoked {
            AuditEvent::CredentialRevoked {
                application_id: application_id.to_owned(),
                credential_index,
            }
        } else if self.expires_at.is_some_and(|expiry| now >= expiry) {
            AuditEvent::CredentialExpired {
                application_id: application_id.to_owned(),
                credential_index,
                expires_at_unix: self.expires_at_unix(),
            }
        } else {
            AuditEvent::CredentialLoaded {
                application_id: application_id.to_owned(),
                credential_index,
                expires_at_unix: self.expires_at_unix(),
            }
        }
    }
}

impl fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCredential")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("revoked", &self.revoked)
            .finish()
    }
}

/// One named application identity in applications mode. All validation
/// (id shape, destination names, credential count) happens at
/// construction; an `ApplicationIdentity` that exists is valid.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ApplicationIdentity {
    id: String,
    role: Role,
    scopes: Vec<Scope>,
    destinations: Vec<String>,
    credentials: Vec<StoredCredential>,
}

impl ApplicationIdentity {
    pub(crate) fn new(
        id: String,
        role: Role,
        scopes: Vec<Scope>,
        destinations: Vec<String>,
        credentials: Vec<StoredCredential>,
    ) -> Result<Self, ConfigLoadError> {
        if !is_valid_destination_name(&id) {
            return Err(ConfigLoadError::new(
                "application id is invalid (1-64 chars: lowercase letters, digits, '-', '_', starting with a letter or digit)",
            ));
        }
        if credentials.is_empty() || credentials.len() > MAX_CREDENTIALS_PER_APPLICATION {
            return Err(ConfigLoadError::new(
                "application must define between 1 and 8 credentials",
            ));
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for destination in &destinations {
            if !is_valid_destination_name(destination) || !seen.insert(destination.as_str()) {
                return Err(ConfigLoadError::new(
                    "application destinations must be distinct valid destination names",
                ));
            }
        }
        Ok(Self {
            id,
            role,
            scopes: canonical_scopes(scopes),
            destinations,
            credentials,
        })
    }

    fn actor(&self) -> Actor {
        Actor::new(
            self.id.clone(),
            self.role,
            self.scopes.clone(),
            DestinationAllowlist::Only(self.destinations.clone()),
        )
    }
}

impl fmt::Debug for ApplicationIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplicationIdentity")
            .field("id", &self.id)
            .field("role", &self.role)
            .field("scopes", &self.scopes)
            .field("destinations", &self.destinations)
            .field("credentials", &self.credentials.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
enum AuthMode {
    LocalTrust,
    Legacy {
        credential: StoredCredential,
    },
    Applications {
        applications: Vec<ApplicationIdentity>,
    },
}

/// Caller authentication for `POST /v1/notifications` and the reusable
/// authorization core for future endpoints. See the module docs for the
/// three modes and their actor shapes.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthConfig {
    mode: AuthMode,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self::local_trust()
    }
}

fn sender_actor(application_id: &str) -> Actor {
    Actor::new(
        application_id.to_owned(),
        Role::Sender,
        Role::Sender.scopes().to_vec(),
        DestinationAllowlist::AllConfigured,
    )
}

impl AuthConfig {
    /// Authentication disabled: the local-trust model applies, and
    /// requests authenticate as the send-only local-trust actor.
    #[must_use]
    pub const fn local_trust() -> Self {
        Self {
            mode: AuthMode::LocalTrust,
        }
    }

    /// Legacy bearer-token authentication with an already-resolved
    /// token value (no expiry, not revoked). The resulting actor is a
    /// sender only (see the module docs).
    pub fn bearer(token: impl Into<String>) -> Result<Self, ConfigLoadError> {
        Ok(Self {
            mode: AuthMode::Legacy {
                credential: StoredCredential::new(token.into(), None, false)?,
            },
        })
    }

    pub(crate) fn from_legacy_credential(credential: StoredCredential) -> Self {
        Self {
            mode: AuthMode::Legacy { credential },
        }
    }

    /// Builds applications mode, validating the whole identity set:
    /// 1–64 applications, unique ids, and no token value shared between
    /// any two credentials (a shared value would make the matching
    /// actor ambiguous).
    pub(crate) fn from_applications(
        applications: Vec<ApplicationIdentity>,
    ) -> Result<Self, ConfigLoadError> {
        if applications.is_empty() || applications.len() > MAX_APPLICATIONS {
            return Err(ConfigLoadError::new(
                "auth applications must define between 1 and 64 applications",
            ));
        }
        let mut ids: HashSet<&str> = HashSet::new();
        for application in &applications {
            if !ids.insert(application.id.as_str()) {
                return Err(ConfigLoadError::new("duplicate application id"));
            }
        }
        let tokens: Vec<&BearerToken> = applications
            .iter()
            .flat_map(|application| {
                application
                    .credentials
                    .iter()
                    .map(|credential| &credential.token)
            })
            .collect();
        for (index, left) in tokens.iter().enumerate() {
            for right in &tokens[index + 1..] {
                if *left == *right {
                    return Err(ConfigLoadError::new(
                        "application credentials must not share a token value",
                    ));
                }
            }
        }
        Ok(Self {
            mode: AuthMode::Applications { applications },
        })
    }

    /// Returns the configured application actor for
    /// `application_id`, when this config is in applications mode and
    /// names that identity. Legacy-bearer and local-trust modes have no
    /// named applications and always return `None` — callers that must
    /// act only as a named application (for example the durable async
    /// scheduler and its worker revalidation) use this to tell them
    /// apart without inspecting actor shapes.
    #[must_use]
    pub fn actor_for_application(&self, application_id: &str) -> Option<Actor> {
        match &self.mode {
            AuthMode::Applications { applications } => applications
                .iter()
                .find(|application| application.id == application_id)
                .map(ApplicationIdentity::actor),
            AuthMode::LocalTrust | AuthMode::Legacy { .. } => None,
        }
    }

    /// Whether a credential is configured (legacy bearer or applications
    /// mode), i.e. whether callers must present one.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        !matches!(self.mode, AuthMode::LocalTrust)
    }

    /// Whether a request presenting `presented` may proceed, at the
    /// current instant. Local trust admits everything; the credential
    /// modes admit only an exact (constant-time compared), unexpired,
    /// unrevoked token.
    #[must_use]
    pub fn authorizes(&self, presented: Option<&str>) -> bool {
        self.authenticate_at(presented, SystemTime::now()).is_ok()
    }

    /// Authenticates `presented` at instant `now`, returning the actor
    /// on success. Every credential is compared (no early exit once one
    /// matches), and token uniqueness across credentials is a
    /// construction invariant, so a match is never ambiguous.
    ///
    /// # Errors
    /// Returns the sanitized failure kind (for audit); HTTP callers map
    /// every failure to the same uniform `401`.
    pub fn authenticate_at(
        &self,
        presented: Option<&str>,
        now: SystemTime,
    ) -> Result<Actor, AuthenticationFailure> {
        match &self.mode {
            AuthMode::LocalTrust => Ok(sender_actor(LOCAL_TRUST_APPLICATION_ID)),
            AuthMode::Legacy { credential } => {
                let presented = presented.ok_or(AuthenticationFailure::Missing)?;
                if !credential.verify(presented) {
                    return Err(AuthenticationFailure::UnknownCredential);
                }
                credential
                    .failure_at(now)
                    .map_or_else(|| Ok(sender_actor(LEGACY_APPLICATION_ID)), Err)
            }
            AuthMode::Applications { applications } => {
                let presented = presented.ok_or(AuthenticationFailure::Missing)?;
                let mut matched: Option<(&ApplicationIdentity, &StoredCredential)> = None;
                for application in applications {
                    for credential in &application.credentials {
                        if credential.verify(presented) {
                            matched = Some((application, credential));
                        }
                    }
                }
                let (application, credential) =
                    matched.ok_or(AuthenticationFailure::UnknownCredential)?;
                credential
                    .failure_at(now)
                    .map_or_else(|| Ok(application.actor()), Err)
            }
        }
    }

    /// Authenticates `presented` at the current instant. See
    /// [`AuthConfig::authenticate_at`].
    ///
    /// # Errors
    /// Returns the sanitized failure kind on failure.
    pub fn authenticate(&self, presented: Option<&str>) -> Result<Actor, AuthenticationFailure> {
        self.authenticate_at(presented, SystemTime::now())
    }

    /// Future-returning wrapper over [`AuthConfig::authenticate`] for
    /// async handlers: authorization is CPU-only today (credentials are
    /// loaded at startup), so the future resolves immediately, but the
    /// awaitable shape lets future credential sources (for example an
    /// async resolver) slot in without handler changes.
    ///
    /// # Errors
    /// The future resolves to the sanitized failure kind on failure.
    pub fn authorize_token(
        &self,
        presented: Option<&str>,
    ) -> impl Future<Output = Result<Actor, AuthenticationFailure>> {
        std::future::ready(self.authenticate(presented))
    }

    /// Credential-lifecycle audit events for the credentials loaded in
    /// this config, evaluated at `now` (loaded, expired, or revoked per
    /// credential). Local trust has no credentials and yields none.
    #[must_use]
    pub fn lifecycle_events_at(&self, now: SystemTime) -> Vec<AuditEvent> {
        match &self.mode {
            AuthMode::LocalTrust => Vec::new(),
            AuthMode::Legacy { credential } => {
                vec![credential.lifecycle_event(LEGACY_APPLICATION_ID, 0, now)]
            }
            AuthMode::Applications { applications } => applications
                .iter()
                .flat_map(|application| {
                    application
                        .credentials
                        .iter()
                        .enumerate()
                        .map(|(index, credential)| {
                            credential.lifecycle_event(&application.id, index, now)
                        })
                })
                .collect(),
        }
    }

    /// [`AuthConfig::lifecycle_events_at`] at the current instant.
    #[must_use]
    pub fn lifecycle_events(&self) -> Vec<AuditEvent> {
        self.lifecycle_events_at(SystemTime::now())
    }
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.mode {
            AuthMode::LocalTrust => f
                .debug_struct("AuthConfig")
                .field("mode", &"local-trust")
                .finish(),
            AuthMode::Legacy { .. } => f
                .debug_struct("AuthConfig")
                .field("mode", &"bearer")
                .field("application_id", &LEGACY_APPLICATION_ID)
                .field("token", &"<redacted>")
                .finish(),
            AuthMode::Applications { applications } => f
                .debug_struct("AuthConfig")
                .field("mode", &"applications")
                .field("applications", &applications.len())
                .finish(),
        }
    }
}

/// Parses an `expires_at` config value to the instant it first becomes
/// invalid. Accepted forms are RFC 3339 timestamps with a `Z` or a
/// `±HH:MM` offset (`2027-06-01T12:00:00Z`, optionally with fractional
/// seconds), years 1970–9999.
///
/// # Errors
/// Returns a static error for any malformed value (the value itself is
/// never echoed).
pub(crate) fn parse_expires_at(value: &str) -> Result<SystemTime, ConfigLoadError> {
    parse_expires_at_inner(value).ok_or_else(|| ConfigLoadError::new("auth expires_at is invalid"))
}

fn fixed_digits(bytes: &[u8], start: usize, len: usize) -> Option<i64> {
    let slice = bytes.get(start..start.checked_add(len)?)?;
    let mut value: i64 = 0;
    for &byte in slice {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(i64::from(byte - b'0'))?;
    }
    Some(value)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // Howard Hinnant's days-from-civil algorithm (days since 1970-01-01).
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn parse_expires_at_inner(value: &str) -> Option<SystemTime> {
    let bytes = value.as_bytes();
    if bytes.len() < 20 || !value.is_ascii() {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = fixed_digits(bytes, 0, 4)?;
    let month = fixed_digits(bytes, 5, 2)?;
    let day = fixed_digits(bytes, 8, 2)?;
    let hour = fixed_digits(bytes, 11, 2)?;
    let minute = fixed_digits(bytes, 14, 2)?;
    let second = fixed_digits(bytes, 17, 2)?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    if day < 1 || day > days_in_month {
        return None;
    }

    // Remainder: ["." fraction] ("Z" | ("+"|"-") HH:MM).
    let mut index = 19;
    let mut nanos: u32 = 0;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        let mut fraction: u32 = 0;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            fraction = fraction
                .checked_mul(10)?
                .checked_add(u32::from(bytes[index] - b'0'))?;
            index += 1;
        }
        let digits = index - start;
        if digits == 0 || digits > 9 {
            return None;
        }
        for _ in digits..9 {
            fraction *= 10;
        }
        nanos = fraction;
    }
    let offset_seconds: i64 = match bytes.get(index) {
        Some(b'Z') => {
            index += 1;
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            if bytes.len() != index + 6 || bytes[index + 3] != b':' {
                return None;
            }
            let offset_hour = fixed_digits(bytes, index + 1, 2)?;
            let offset_minute = fixed_digits(bytes, index + 4, 2)?;
            if offset_hour > 23 || offset_minute > 59 {
                return None;
            }
            let magnitude = offset_hour * 3600 + offset_minute * 60;
            index += 6;
            if *sign == b'+' { magnitude } else { -magnitude }
        }
        _ => return None,
    };
    if index != bytes.len() {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let local_seconds = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?;
    let epoch_seconds = local_seconds.checked_sub(offset_seconds)?;
    if !(0..=253_402_300_799).contains(&epoch_seconds) {
        return None;
    }
    Some(UNIX_EPOCH + Duration::new(epoch_seconds.cast_unsigned(), nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(year: i64, month: i64, day: i64) -> SystemTime {
        parse_expires_at(&format!("{year:04}-{month:02}-{day:02}T00:00:00Z")).unwrap()
    }

    #[test]
    fn role_scope_bundles_are_distinct() {
        assert_eq!(Role::Sender.scopes(), &[Scope::Send]);
        assert_eq!(Role::Viewer.scopes(), &[Scope::History]);
        assert_eq!(Role::Operator.scopes(), &[Scope::Send, Scope::History]);
        assert_eq!(
            Role::Admin.scopes(),
            &[Scope::Send, Scope::History, Scope::Admin]
        );
        assert_eq!(Role::parse("operator"), Some(Role::Operator));
        assert_eq!(Role::parse("Operator"), None);
        assert_eq!(Scope::parse("history"), Some(Scope::History));
        assert_eq!(Scope::parse("send "), None);
    }

    #[test]
    fn legacy_and_local_actors_are_sender_only_never_admin() {
        let now = at(2026, 1, 1);
        let legacy = AuthConfig::bearer("synthetic-token").unwrap();
        let actor = legacy
            .authenticate_at(Some("synthetic-token"), now)
            .unwrap();
        assert_eq!(actor.application_id(), LEGACY_APPLICATION_ID);
        assert_eq!(actor.role(), Role::Sender);
        assert!(actor.can(Scope::Send));
        assert!(!actor.can(Scope::History));
        assert!(!actor.has_admin_scope());
        assert!(actor.require_admin().is_err());
        assert!(actor.allows_destination("anything-configured"));

        let local = AuthConfig::local_trust();
        let actor = local.authenticate_at(None, now).unwrap();
        assert_eq!(actor.application_id(), LOCAL_TRUST_APPLICATION_ID);
        assert_eq!(actor.role(), Role::Sender);
        assert!(actor.require_admin().is_err());
        assert!(local.authorizes(None));
    }

    #[test]
    fn actor_guards_use_scopes_not_role_labels() {
        // An admin-role identity with restricted explicit scopes must not
        // pass the admin guard, and a viewer with an explicit send scope
        // may send but still may not administer.
        let restricted_admin = Actor::new(
            "restricted",
            Role::Admin,
            vec![Scope::History],
            DestinationAllowlist::Only(vec![]),
        );
        assert!(restricted_admin.can(Scope::History));
        assert!(!restricted_admin.can(Scope::Send));
        assert!(!restricted_admin.has_admin_scope());
        assert_eq!(
            restricted_admin
                .require_admin()
                .unwrap_err()
                .required_scope(),
            Scope::Admin
        );

        let sending_viewer = Actor::new(
            "viewer-sender",
            Role::Viewer,
            vec![Scope::Send],
            DestinationAllowlist::Only(vec!["hook-a".to_owned()]),
        );
        assert_eq!(
            sending_viewer.require_scope(Scope::Send).unwrap(),
            sending_viewer
        );
        assert!(sending_viewer.require_admin().is_err());
        assert!(sending_viewer.allows_destination("hook-a"));
        assert!(!sending_viewer.allows_destination("hook-b"));
    }

    fn credential(token: &str, expires_at: Option<SystemTime>, revoked: bool) -> StoredCredential {
        StoredCredential::new(token.to_owned(), expires_at, revoked).unwrap()
    }

    fn application(
        id: &str,
        role: Role,
        scopes: Vec<Scope>,
        destinations: Vec<&str>,
        credentials: Vec<StoredCredential>,
    ) -> ApplicationIdentity {
        ApplicationIdentity::new(
            id.to_owned(),
            role,
            scopes,
            destinations.into_iter().map(ToOwned::to_owned).collect(),
            credentials,
        )
        .unwrap()
    }

    #[test]
    fn applications_match_expiry_revocation_and_allowlist() {
        let expiry = at(2030, 1, 1);
        let before = at(2029, 1, 1);
        let apps = AuthConfig::from_applications(vec![
            application(
                "ci",
                Role::Operator,
                Role::Operator.scopes().to_vec(),
                vec!["hook-a"],
                vec![
                    credential("token-current", None, false),
                    credential("token-next", Some(expiry), false),
                ],
            ),
            application(
                "old",
                Role::Sender,
                vec![Scope::Send],
                vec!["hook-a"],
                vec![credential("token-expired", Some(at(2020, 1, 1)), false)],
            ),
            application(
                "dead",
                Role::Sender,
                vec![Scope::Send],
                vec!["hook-a"],
                vec![credential("token-revoked", None, true)],
            ),
        ])
        .unwrap();

        // Overlapping credentials of one application both authenticate.
        for token in ["token-current", "token-next"] {
            let actor = apps.authenticate_at(Some(token), before).unwrap();
            assert_eq!(actor.application_id(), "ci");
            assert_eq!(actor.role(), Role::Operator);
            assert!(actor.can(Scope::Send) && actor.can(Scope::History));
            assert!(!actor.can(Scope::Admin));
            assert!(actor.allows_destination("hook-a"));
            assert!(!actor.allows_destination("hook-b"));
        }

        // Expiry is exclusive: at the instant, the credential is expired.
        assert_eq!(
            apps.authenticate_at(Some("token-next"), expiry)
                .unwrap_err(),
            AuthenticationFailure::ExpiredCredential
        );
        assert_eq!(
            apps.authenticate_at(Some("token-expired"), before)
                .unwrap_err(),
            AuthenticationFailure::ExpiredCredential
        );
        assert_eq!(
            apps.authenticate_at(Some("token-revoked"), before)
                .unwrap_err(),
            AuthenticationFailure::RevokedCredential
        );
        assert_eq!(
            apps.authenticate_at(Some("token-wrong"), before)
                .unwrap_err(),
            AuthenticationFailure::UnknownCredential
        );
        assert_eq!(
            apps.authenticate_at(None, before).unwrap_err(),
            AuthenticationFailure::Missing
        );
    }

    #[test]
    fn duplicate_ids_and_shared_token_values_are_rejected() {
        let dup_id = AuthConfig::from_applications(vec![
            application(
                "ci",
                Role::Sender,
                vec![Scope::Send],
                vec![],
                vec![credential("token-one", None, false)],
            ),
            application(
                "ci",
                Role::Sender,
                vec![Scope::Send],
                vec![],
                vec![credential("token-two", None, false)],
            ),
        ]);
        assert!(dup_id.is_err());

        let shared = AuthConfig::from_applications(vec![
            application(
                "one",
                Role::Sender,
                vec![Scope::Send],
                vec![],
                vec![credential("token-shared", None, false)],
            ),
            application(
                "two",
                Role::Sender,
                vec![Scope::Send],
                vec![],
                vec![credential("token-shared", None, false)],
            ),
        ]);
        let e = shared.unwrap_err();
        assert!(!e.to_string().contains("token-shared"), "{e}");

        assert!(AuthConfig::from_applications(vec![]).is_err());
    }

    #[test]
    fn lifecycle_events_reflect_expiry_and_revocation() {
        let now = at(2026, 1, 1);
        let apps = AuthConfig::from_applications(vec![application(
            "ci",
            Role::Sender,
            vec![Scope::Send],
            vec!["hook-a"],
            vec![
                credential("token-live", Some(at(2030, 1, 1)), false),
                credential("token-old", Some(at(2020, 1, 1)), false),
                credential("token-dead", None, true),
            ],
        )])
        .unwrap();
        let events = apps.lifecycle_events_at(now);
        assert_eq!(events.len(), 3);
        assert!(matches!(
            &events[0],
            AuditEvent::CredentialLoaded { application_id, credential_index: 0, .. }
            if application_id == "ci"
        ));
        assert!(matches!(
            &events[1],
            AuditEvent::CredentialExpired {
                credential_index: 1,
                ..
            }
        ));
        assert!(matches!(
            &events[2],
            AuditEvent::CredentialRevoked {
                credential_index: 2,
                ..
            }
        ));
        // Events contain no token material.
        let rendered = format!("{events:?}");
        for token in ["token-live", "token-old", "token-dead"] {
            assert!(!rendered.contains(token), "{rendered}");
        }

        assert_eq!(AuthConfig::local_trust().lifecycle_events_at(now), []);
        let legacy = AuthConfig::bearer("token-legacy").unwrap();
        assert_eq!(legacy.lifecycle_events_at(now).len(), 1);
    }

    #[test]
    fn expires_at_parser_accepts_rfc3339_forms() {
        let zulu = at(2030, 6, 15);
        assert_eq!(parse_expires_at("2030-06-15T00:00:00Z").unwrap(), zulu);
        // The same instant at +02:00 and with a fractional second.
        assert_eq!(parse_expires_at("2030-06-15T02:00:00+02:00").unwrap(), zulu);
        assert_eq!(parse_expires_at("2030-06-14T19:00:00-05:00").unwrap(), zulu);
        let fractional = parse_expires_at("2030-06-15T00:00:00.5Z").unwrap();
        assert_eq!(
            fractional.duration_since(zulu).unwrap(),
            Duration::from_millis(500)
        );
        // 2028 is a leap year.
        assert!(parse_expires_at("2028-02-29T00:00:00Z").is_ok());
        assert_eq!(
            parse_expires_at("1970-01-01T00:00:00Z").unwrap(),
            UNIX_EPOCH
        );
    }

    #[test]
    fn expires_at_parser_rejects_malformed_values_without_echoing() {
        for invalid in [
            "",
            "2030-06-15",
            "2030-06-15 00:00:00Z",
            "2030-06-15t00:00:00z",
            "2030-13-01T00:00:00Z",
            "2030-06-31T00:00:00Z",
            "2029-02-29T00:00:00Z",
            "2030-06-15T24:00:00Z",
            "2030-06-15T00:00:60Z",
            "2030-06-15T00:00:00",
            "2030-06-15T00:00:00+24:00",
            "2030-06-15T00:00:00+02:60",
            "2030-06-15T00:00:00.Z",
            "1969-12-31T23:59:59Z",
            "synthetic-secret-lasting-value",
        ] {
            let e = parse_expires_at(invalid).unwrap_err();
            assert!(
                !e.to_string().contains(invalid) || invalid.is_empty(),
                "{invalid:?} echoed in {e}"
            );
        }
    }

    #[tokio::test]
    async fn async_authorize_token_returns_the_actor() {
        let auth = AuthConfig::bearer("synthetic-token").unwrap();
        let actor = auth.authorize_token(Some("synthetic-token")).await.unwrap();
        assert_eq!(actor.application_id(), LEGACY_APPLICATION_ID);
        assert_eq!(
            auth.authorize_token(Some("wrong")).await.unwrap_err(),
            AuthenticationFailure::UnknownCredential
        );
    }
}
