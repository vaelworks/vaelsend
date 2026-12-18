//! Sanitized audit events for credential lifecycle and authentication.
//!
//! Events carry only operator-safe metadata: application identity, role,
//! scopes, failure category, a configured destination name, and expiry
//! instants. They never carry tokens, `Authorization` header values,
//! file paths, URLs, configured header values, or request bodies — by
//! construction: no variant has a field that could hold one. (A future
//! variant must keep that property; the exhaustive match in
//! [`TracingAuditSink`] is where a new field would have to be wired in
//! explicitly.)
//!
//! Delivery is through the [`AuditSink`] interface: the application
//! emits credential-lifecycle events at startup (for the credentials it
//! loaded) and authentication/authorization events per request. The
//! default sink is [`TracingAuditSink`]; a ledger integration implements
//! `AuditSink` (for example persisting events through a repository in
//! the embedding application) and passes it to
//! `build_application_with_audit` / `build_router_with_audit`. This
//! crate ships no ledger and performs no audit I/O beyond the sink.

use std::fmt;
use std::sync::Arc;

use crate::auth::{AuthenticationFailure, Role, Scope};

/// One sanitized audit event. See the module docs for what may (and may
/// not) appear in an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditEvent {
    /// A credential was loaded at startup and is currently usable
    /// (not revoked and not past its expiry).
    CredentialLoaded {
        /// Application identity (or `legacy-bearer` for single-token mode).
        application_id: String,
        /// Index of the credential within its application, in config order.
        credential_index: usize,
        /// Expiry instant as Unix seconds, when the credential expires.
        expires_at_unix: Option<u64>,
    },
    /// A credential was loaded at startup but is already past its expiry.
    CredentialExpired {
        /// Application identity (or `legacy-bearer` for single-token mode).
        application_id: String,
        /// Index of the credential within its application, in config order.
        credential_index: usize,
        /// Expiry instant as Unix seconds.
        expires_at_unix: Option<u64>,
    },
    /// A credential was loaded at startup in revoked state; it can never
    /// authenticate.
    CredentialRevoked {
        /// Application identity (or `legacy-bearer` for single-token mode).
        application_id: String,
        /// Index of the credential within its application, in config order.
        credential_index: usize,
    },
    /// A request authenticated successfully; the actor is as shown.
    AuthenticationSucceeded {
        /// Authenticated application identity.
        application_id: String,
        /// The identity's role.
        role: Role,
        /// The identity's effective scopes.
        scopes: Vec<Scope>,
    },
    /// A request failed authentication (the client still sees one
    /// uniform `401`; the category is for operator audit only).
    AuthenticationFailed {
        /// Why authentication failed, without any credential material.
        reason: AuthenticationFailure,
    },
    /// An authenticated actor lacked a required scope (`403`).
    AuthorizationDenied {
        /// Authenticated application identity.
        application_id: String,
        /// The identity's role.
        role: Role,
        /// The scope the endpoint required.
        required_scope: Scope,
    },
    /// An authenticated, send-authorized actor named a destination its
    /// per-application allowlist does not include (`403`, zero sends).
    DestinationNotAllowed {
        /// Authenticated application identity.
        application_id: String,
        /// The configured destination name that was refused.
        destination: String,
    },
}

/// Receives audit events. Implementations are the ledger integration
/// point: persist, forward, or drop events as the embedding application
/// requires. `emit` must not panic on attacker-influenced fields (such
/// as destination names) and must not log credential material — events
/// contain none by construction.
pub trait AuditSink: Send + Sync {
    /// Records one event.
    fn emit(&self, event: &AuditEvent);
}

/// An [`AuditSink`] that drops every event (for tests and embedders who
/// audit elsewhere).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopAuditSink;

impl AuditSink for NoopAuditSink {
    fn emit(&self, _event: &AuditEvent) {}
}

/// The default sink: emits each event as a structured `tracing` info
/// event with its safe fields named. Event kinds and fields here are
/// the whole record; no other representation (in particular no `Debug`
/// dump of caller data) is logged.
#[derive(Debug, Clone, Copy, Default)]
pub struct TracingAuditSink;

impl AuditSink for TracingAuditSink {
    fn emit(&self, event: &AuditEvent) {
        match event {
            AuditEvent::CredentialLoaded {
                application_id,
                credential_index,
                expires_at_unix,
            } => {
                tracing::info!(
                    audit.event = "credential.loaded",
                    application_id,
                    credential_index,
                    expires_at_unix = ?expires_at_unix,
                    "vaelsend audit"
                );
            }
            AuditEvent::CredentialExpired {
                application_id,
                credential_index,
                expires_at_unix,
            } => {
                tracing::info!(
                    audit.event = "credential.expired",
                    application_id,
                    credential_index,
                    expires_at_unix = ?expires_at_unix,
                    "vaelsend audit"
                );
            }
            AuditEvent::CredentialRevoked {
                application_id,
                credential_index,
            } => {
                tracing::info!(
                    audit.event = "credential.revoked",
                    application_id,
                    credential_index,
                    "vaelsend audit"
                );
            }
            AuditEvent::AuthenticationSucceeded {
                application_id,
                role,
                scopes,
            } => {
                tracing::info!(
                    audit.event = "auth.succeeded",
                    application_id,
                    role = ?role,
                    scopes = ?scopes,
                    "vaelsend audit"
                );
            }
            AuditEvent::AuthenticationFailed { reason } => {
                tracing::info!(
                    audit.event = "auth.failed",
                    reason = reason.as_str(),
                    "vaelsend audit"
                );
            }
            AuditEvent::AuthorizationDenied {
                application_id,
                role,
                required_scope,
            } => {
                tracing::info!(
                    audit.event = "authz.denied",
                    application_id,
                    role = ?role,
                    required_scope = ?required_scope,
                    "vaelsend audit"
                );
            }
            AuditEvent::DestinationNotAllowed {
                application_id,
                destination,
            } => {
                tracing::info!(
                    audit.event = "authz.destination_not_allowed",
                    application_id,
                    destination,
                    "vaelsend audit"
                );
            }
        }
    }
}

/// A clonable handle to a boxed [`AuditSink`], the form registered in
/// the application container and injected into handlers.
#[derive(Clone)]
pub struct AuditSinkHandle {
    inner: Arc<dyn AuditSink>,
}

impl AuditSinkHandle {
    /// Wraps any [`AuditSink`] implementation.
    pub fn new(sink: impl AuditSink + 'static) -> Self {
        Self {
            inner: Arc::new(sink),
        }
    }

    /// Wraps an already-shared sink.
    #[must_use]
    pub fn from_arc(inner: Arc<dyn AuditSink>) -> Self {
        Self { inner }
    }

    /// A handle whose sink drops every event.
    #[must_use]
    pub fn noop() -> Self {
        Self::new(NoopAuditSink)
    }

    /// A handle to the tracing sink.
    #[must_use]
    pub fn tracing() -> Self {
        Self::new(TracingAuditSink)
    }

    /// Emits one event to the wrapped sink.
    pub fn emit(&self, event: &AuditEvent) {
        self.inner.emit(event);
    }
}

impl fmt::Debug for AuditSinkHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The sink implementation is operator code; never name it.
        f.write_str("AuditSinkHandle(<redacted>)")
    }
}

impl Default for AuditSinkHandle {
    fn default() -> Self {
        Self::tracing()
    }
}
