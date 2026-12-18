//! Laravel handlers for the `/v1/admin` API (see `ui/API.md` in the UI
//! handoff and the root README's admin section).
//!
//! Authorization is enforced here, server-side, before any store access
//! or body read:
//!
//! - Authentication is the same bearer core as `POST /v1/notifications`
//!   (`401` uniform, exact admin message, `WWW-Authenticate: Bearer`).
//! - Reads (`GET ...`) require an admin role (`viewer`/`operator`/
//!   `admin`) **and** the `history` scope. Sender-class actors — sender
//!   applications, the legacy bearer token, and local trust — are
//!   refused (`403`): they cannot administer.
//! - Replay requires `operator`+ (role rank) and the `history` scope,
//!   and the queue item's destination must be in the actor's allowlist.
//! - Edits (`PUT ...`) require the `admin` **role and** the `admin`
//!   **scope**; either alone is not enough.
//!
//! Reads are actor-scoped: explicit admins (admin role + admin scope)
//! read wide; everyone else is confined to their destination allowlist
//! (history/queue/destinations), to providers referenced by visible
//! destinations, and to their own/destination-related audit records.
//! Every list is bounded by `?limit=&offset=` (defaults
//! [`DEFAULT_ADMIN_LIST_LIMIT`], maximum [`MAX_ADMIN_LIST_LIMIT`]).
//!
//! Data comes only from the injected [`AdminStore`]; when none is wired
//! every endpoint fails closed with `503` after authentication and
//! authorization. Responses are `Cache-Control: no-store`, carry no
//! cookies and no CORS headers (same-origin only; `HandleCors` is
//! removed application-wide), and never contain URLs, header values, or
//! secrets — configuration travels by named reference only. Mutations
//! are recorded as audit records inside the store call (see
//! [`AdminStore`]).

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use laravel::axum::body::to_bytes;
use laravel::axum::extract::Request as AxumRequest;
use laravel::container::Inject;
use laravel::prelude::*;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use vaelsend_core::{DriverKind, is_valid_destination_name};

use crate::admin_store::{
    AdminAuditQuery, AdminDestinationQuery, AdminProviderQuery, AdminStore, AdminStoreError,
    AdminStoreErrorKind, AdminStoreHandle, AdminWindow, AuditRecord, DestinationRecord,
    DestinationScope, DestinationUpdate, HistoryRecord, ProviderRecord, ProviderUpdate,
    QueueRecord, RetentionRecord, RetentionUpdate, TemplateFormat, TemplateRecord, TemplateUpdate,
    TimelineRecord, format_rfc3339,
};
use crate::audit::{AuditEvent, AuditSinkHandle};
use crate::auth::{Actor, AdminRole, AuthConfig, Role, Scope};
use crate::handler::authenticate_actor_from_request;

/// Maximum request body size for admin `PUT`s (matches the preview
/// proxy's `client_max_body_size 64k`).
const MAX_ADMIN_BODY_BYTES: usize = 64 * 1024;
/// Maximum days value accepted for retention configuration (10 years).
const MAX_RETENTION_DAYS: u32 = 3650;
/// Recognizable raw-secret segment prefixes refused in named references.
const SECRET_PREFIXES: [&str; 8] = [
    "sk-",
    "sk_",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "xoxp-",
    "AIza",
];

// ---------------------------------------------------------------- responses

#[derive(Debug, Serialize)]
struct AdminErrorBody {
    error: AdminErrorDetail,
}

#[derive(Debug, Serialize)]
struct AdminErrorDetail {
    code: &'static str,
    message: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<String>,
}

fn status_code(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST)
}

/// Builds a JSON admin response with the no-store/no-cookie posture:
/// `Cache-Control: no-store`, and any `Set-Cookie` /
/// `Access-Control-*` headers stripped if a middleware added them.
fn admin_response(status: u16, body: impl Serialize) -> Response {
    let mut response = (status_code(status), Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(
        laravel::axum::http::header::CACHE_CONTROL,
        laravel::axum::http::HeaderValue::from_static("no-store"),
    );
    headers.remove("set-cookie");
    headers.remove("access-control-allow-origin");
    headers.remove("access-control-allow-methods");
    headers.remove("access-control-allow-headers");
    response
}

fn admin_error(
    status: u16,
    code: &'static str,
    message: &'static str,
    field: Option<String>,
) -> Response {
    admin_response(
        status,
        AdminErrorBody {
            error: AdminErrorDetail {
                code,
                message,
                field,
            },
        },
    )
}

fn unauthorized_response() -> Response {
    let mut response = admin_error(
        401,
        "unauthorized",
        "Invalid or missing bearer token.",
        None,
    );
    response.headers_mut().insert(
        laravel::axum::http::header::WWW_AUTHENTICATE,
        laravel::axum::http::HeaderValue::from_static("Bearer"),
    );
    response
}

fn forbidden_response() -> Response {
    admin_error(
        403,
        "forbidden",
        "This role cannot perform that action.",
        None,
    )
}

fn not_found_response() -> Response {
    admin_error(404, "not_found", "not found", None)
}

fn validation_response(field: &str) -> Response {
    admin_error(
        400,
        "validation_failed",
        "validation failed",
        Some(field.to_owned()),
    )
}

fn invalid_json_response() -> Response {
    admin_error(400, "invalid_json", "request body is not valid JSON", None)
}

fn store_unavailable_response() -> Response {
    admin_error(
        503,
        "admin_store_unavailable",
        "admin store unavailable",
        None,
    )
}

fn store_error_response(error: &AdminStoreError) -> Response {
    match error.kind() {
        AdminStoreErrorKind::NotFound => not_found_response(),
        AdminStoreErrorKind::Forbidden => forbidden_response(),
        AdminStoreErrorKind::Conflict => admin_error(409, "conflict", "conflict", None),
        AdminStoreErrorKind::Unavailable => store_unavailable_response(),
        AdminStoreErrorKind::Invalid => validation_response(error.field().unwrap_or("body")),
    }
}

// ------------------------------------------------------------ authorization

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdminRequirement {
    Session,
    Read,
    Replay,
    Edit,
}

/// Authenticates and authorizes an admin request, then resolves the
/// store. Failure order is deliberate: `401` (unauthenticated) →
/// `403` (authenticated but not authorized for this class of action) →
/// `503` (authorized but no store wired). Audit-sink events are emitted
/// for the authentication outcome and any scope denial.
fn authorize_admin(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    store: &AdminStoreHandle,
    headers: &laravel::axum::http::HeaderMap,
    requirement: AdminRequirement,
) -> Result<(Actor, Arc<dyn AdminStore>), Response> {
    let actor = match authenticate_actor_from_request(auth, headers) {
        Ok(actor) => actor,
        Err(reason) => {
            audit.emit(&AuditEvent::AuthenticationFailed { reason });
            return Err(unauthorized_response());
        }
    };
    audit.emit(&AuditEvent::AuthenticationSucceeded {
        application_id: actor.application_id().to_owned(),
        role: actor.role(),
        scopes: actor.scopes().to_vec(),
    });
    let (allowed, required_scope) = match requirement {
        AdminRequirement::Session => (effective_admin_role(&actor).is_some(), Scope::History),
        AdminRequirement::Read => (
            actor.admin_role().is_some() && actor.can(Scope::History),
            Scope::History,
        ),
        AdminRequirement::Replay => (
            actor.admin_role().is_some_and(AdminRole::can_replay) && actor.can(Scope::History),
            Scope::History,
        ),
        AdminRequirement::Edit => (
            actor.role() == Role::Admin && actor.can(Scope::Admin),
            Scope::Admin,
        ),
    };
    if !allowed {
        audit.emit(&AuditEvent::AuthorizationDenied {
            application_id: actor.application_id().to_owned(),
            role: actor.role(),
            required_scope,
        });
        return Err(forbidden_response());
    }
    match store.store() {
        Some(store) => Ok((actor, Arc::clone(store))),
        None => Err(store_unavailable_response()),
    }
}

/// The role the session response reports: the actor's *effective*
/// admin capability, reconciling role with explicit scopes so the
/// console never shows controls the server would refuse. An
/// admin-role actor without the `admin` scope reports as `operator`
/// (replay-capable, no edits); an actor with no read capability at all
/// (no `history` scope, or sender-class) has no session (`None`).
fn effective_admin_role(actor: &Actor) -> Option<AdminRole> {
    let admin_role = actor.admin_role()?;
    if !actor.can(Scope::History) {
        return None;
    }
    if actor.role() == Role::Admin && actor.can(Scope::Admin) {
        Some(AdminRole::Admin)
    } else if admin_role.can_replay() {
        Some(AdminRole::Operator)
    } else {
        Some(AdminRole::Viewer)
    }
}

/// Whether the actor may read admin-wide (every destination's data):
/// admin role **and** admin scope together.
fn admin_wide(actor: &Actor) -> bool {
    actor.role() == Role::Admin && actor.can(Scope::Admin)
}

/// The destination scope for an actor's reads.
fn destination_scope(actor: &Actor) -> DestinationScope {
    if admin_wide(actor) {
        DestinationScope::All
    } else {
        match actor.destination_allowlist() {
            crate::auth::DestinationAllowlist::AllConfigured => DestinationScope::All,
            crate::auth::DestinationAllowlist::Only(names) => DestinationScope::Only(names.clone()),
        }
    }
}

// ------------------------------------------------------------------ windows

fn parse_window(uri: &laravel::axum::http::Uri) -> Result<AdminWindow, Response> {
    let mut window = AdminWindow::default();
    let mut seen_limit = false;
    let mut seen_offset = false;
    let query = uri.query().unwrap_or_default();
    if query.is_empty() {
        return Ok(window);
    }
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            return Err(validation_response("query"));
        };
        let target = match key {
            "limit" if !seen_limit => {
                seen_limit = true;
                &mut window.limit
            }
            "offset" if !seen_offset => {
                seen_offset = true;
                &mut window.offset
            }
            _ => return Err(validation_response("query")),
        };
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(validation_response(key));
        }
        let parsed: usize = value.parse().map_err(|_| validation_response(key))?;
        *target = parsed;
    }
    if window.limit == 0 || window.limit > crate::admin_store::MAX_ADMIN_LIST_LIMIT {
        return Err(validation_response("limit"));
    }
    if window.offset > crate::admin_store::MAX_ADMIN_LIST_OFFSET {
        return Err(validation_response("offset"));
    }
    Ok(window)
}

// --------------------------------------------------------------- strict JSON

/// A JSON value parsed with duplicate-object-key rejection at any depth.
#[derive(Debug, Clone, PartialEq)]
enum StrictJson {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<StrictJson>),
    Object(Vec<(String, StrictJson)>),
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = StrictJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(StrictJson::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(StrictJson::Number(serde_json::Number::from(value)))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(StrictJson::Number(serde_json::Number::from(value)))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(value)
            .map(StrictJson::Number)
            .ok_or_else(|| E::custom("invalid number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(StrictJson::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(StrictJson::String(value))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(StrictJson::Null)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(StrictJson::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        StrictJson::deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<Self::Value>()? {
            items.push(item);
        }
        Ok(StrictJson::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut fields = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom("duplicate key"));
            }
            let value = map.next_value::<Self::Value>()?;
            fields.push((key, value));
        }
        Ok(StrictJson::Object(fields))
    }
}

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictVisitor)
    }
}

fn is_json_content_type(value: Option<&str>) -> bool {
    let Some(value) = value else { return false };
    let essence = value.split(';').next().unwrap_or_default().trim();
    essence.eq_ignore_ascii_case("application/json")
}

/// Reads a strict JSON object body: media-type gate, 64 KiB transport
/// cap, duplicate-key rejection, object-only, no explicit `null`s.
async fn read_strict_object(request: AxumRequest) -> Result<Vec<(String, StrictJson)>, Response> {
    let content_type = request
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    if !is_json_content_type(content_type.as_deref()) {
        return Err(admin_error(
            415,
            "invalid_content_type",
            "content-type must be application/json",
            Some("content-type".to_owned()),
        ));
    }
    let content = match to_bytes(request.into_body(), MAX_ADMIN_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(error) if error.to_string().contains("length limit") => {
            return Err(admin_error(
                413,
                "payload_too_large",
                "request body exceeds the maximum size",
                None,
            ));
        }
        Err(_) => return Err(invalid_json_response()),
    };
    let value: StrictJson =
        serde_json::from_slice(&content).map_err(|_| invalid_json_response())?;
    let StrictJson::Object(fields) = value else {
        return Err(invalid_json_response());
    };
    Ok(fields)
}

fn reject_unknown_fields(
    fields: &[(String, StrictJson)],
    allowed: &[&str],
) -> Result<(), Response> {
    for (key, _) in fields {
        if !allowed.contains(&key.as_str()) {
            return Err(validation_response(key));
        }
    }
    Ok(())
}

fn reject_null_fields(fields: &[(String, StrictJson)]) -> Result<(), Response> {
    for (key, value) in fields {
        if matches!(value, StrictJson::Null) {
            return Err(validation_response(key));
        }
    }
    Ok(())
}

fn require_fields(fields: &[(String, StrictJson)], required: &[&str]) -> Result<(), Response> {
    for name in required {
        if get_field(fields, name).is_none() {
            return Err(validation_response(name));
        }
    }
    Ok(())
}

fn get_field<'a>(fields: &'a [(String, StrictJson)], name: &str) -> Option<&'a StrictJson> {
    fields
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

fn field_string(fields: &[(String, StrictJson)], name: &str) -> Result<String, Response> {
    match get_field(fields, name) {
        Some(StrictJson::String(value)) => Ok(value.clone()),
        _ => Err(validation_response(name)),
    }
}

fn field_bool(fields: &[(String, StrictJson)], name: &str) -> Result<bool, Response> {
    match get_field(fields, name) {
        Some(StrictJson::Bool(value)) => Ok(*value),
        _ => Err(validation_response(name)),
    }
}

fn field_u64(fields: &[(String, StrictJson)], name: &str) -> Result<u64, Response> {
    match get_field(fields, name) {
        Some(StrictJson::Number(number)) => {
            number.as_u64().ok_or_else(|| validation_response(name))
        }
        _ => Err(validation_response(name)),
    }
}

fn field_string_vec(fields: &[(String, StrictJson)], name: &str) -> Result<Vec<String>, Response> {
    match get_field(fields, name) {
        Some(StrictJson::Array(items)) => {
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    StrictJson::String(value) => values.push(value.clone()),
                    _ => return Err(validation_response(name)),
                }
            }
            Ok(values)
        }
        _ => Err(validation_response(name)),
    }
}

// ---------------------------------------------------------------- validators

fn validation(field: &str) -> Response {
    validation_response(field)
}

fn validate_display_name(value: &str, field: &str) -> Result<String, Response> {
    if value.trim() != value
        || value.trim().is_empty()
        || value.chars().count() > 128
        || value.chars().any(char::is_control)
    {
        return Err(validation(field));
    }
    Ok(value.to_owned())
}

fn is_valid_resource_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'-'))
}

/// Validates a named configuration reference (never a URL or raw
/// secret): an optional lowercase scheme (denylisted schemes rejected)
/// plus `/`-separated name segments, with recognizable secret shapes
/// refused. See the root README for the exact rules.
fn validate_named_reference(value: &str, field: &str) -> Result<String, Response> {
    let invalid = || validation(field);
    if value.is_empty()
        || value.chars().count() > 256
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        || value.contains('\\')
        || value.contains('@')
        || value.contains('=')
        || value.contains('?')
        || value.contains('#')
        || value.contains("://")
    {
        return Err(invalid());
    }
    let path_part = if let Some((scheme, rest)) = value.split_once(':') {
        let scheme_valid = !scheme.is_empty()
            && scheme
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase())
            && scheme.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')
            });
        if !scheme_valid || scheme.len() > 32 {
            return Err(invalid());
        }
        if matches!(scheme, "http" | "https" | "ftp" | "bearer" | "basic") {
            return Err(invalid());
        }
        rest
    } else {
        value
    };
    if path_part.is_empty() {
        return Err(invalid());
    }
    let segments: Vec<&str> = path_part.split('/').collect();
    if segments.len() > 16 {
        return Err(invalid());
    }
    for segment in &segments {
        let bytes = segment.as_bytes();
        let segment_valid = !bytes.is_empty()
            && bytes.len() <= 128
            && *segment != "."
            && *segment != ".."
            && bytes[0].is_ascii_alphanumeric()
            && bytes.iter().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'-')
            })
            && !SECRET_PREFIXES
                .iter()
                .any(|prefix| segment.starts_with(prefix));
        if !segment_valid {
            return Err(invalid());
        }
    }
    Ok(value.to_owned())
}

fn is_valid_placeholder_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

/// Extracts `{{variable}}` placeholder names in order of first
/// appearance, rejecting unbalanced or malformed placeholders.
fn template_placeholders(text: &str, field: &str) -> Result<Vec<String>, Response> {
    let mut names = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        if rest[..start].contains("}}") {
            return Err(validation(field));
        }
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err(validation(field));
        };
        let name = &after[..end];
        if !is_valid_placeholder_name(name) {
            return Err(validation(field));
        }
        names.push(name.to_owned());
        rest = &after[end + 2..];
    }
    if rest.contains("}}") {
        return Err(validation(field));
    }
    Ok(names)
}

fn validate_template_text(
    value: &str,
    field: &str,
    max_chars: usize,
    allow_line_breaks: bool,
) -> Result<String, Response> {
    let has_bad_control = value.chars().any(|ch| {
        ch.is_control() && !(allow_line_breaks && matches!(ch, '\n' | '\r')) && ch != '\t'
    });
    let lower = value.to_ascii_lowercase();
    let has_script = ["<script", "<iframe", "javascript:", "onerror=", "onclick="]
        .iter()
        .any(|needle| lower.contains(needle));
    if value.trim().is_empty() || value.chars().count() > max_chars || has_bad_control || has_script
    {
        return Err(validation(field));
    }
    Ok(value.to_owned())
}

// --------------------------------------------------------------------- DTOs

#[derive(Debug, Serialize)]
struct ListBody<T: Serialize> {
    items: Vec<T>,
}

#[derive(Debug, Serialize)]
struct SessionBody {
    actor: String,
    role: String,
}

#[derive(Debug, Serialize)]
struct TimelineDto {
    at: String,
    event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

#[derive(Debug, Serialize)]
struct HistoryDto {
    id: String,
    created_at: String,
    destination: String,
    destination_kind: String,
    title: String,
    severity: String,
    status: String,
    selected_format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    tags: Vec<String>,
    attempts: u32,
    timeline: Vec<TimelineDto>,
}

fn history_dto(record: &HistoryRecord) -> HistoryDto {
    HistoryDto {
        id: record.id.clone(),
        created_at: format_rfc3339(record.created_at),
        destination: record.destination.clone(),
        destination_kind: record.destination_kind.as_str().to_owned(),
        title: record.title.clone(),
        severity: record.severity.as_str().to_owned(),
        status: record.status.as_str().to_owned(),
        selected_format: record.selected_format.clone(),
        http_status: record.http_status,
        error_code: record.error_code.clone(),
        tags: record.tags.clone(),
        attempts: record.attempts,
        timeline: record
            .timeline
            .iter()
            .map(|event: &TimelineRecord| TimelineDto {
                at: format_rfc3339(event.at),
                event: event.event.clone(),
                detail: event.detail.clone(),
            })
            .collect(),
    }
}

#[derive(Debug, Serialize)]
struct QueueDto {
    id: String,
    destination: String,
    destination_kind: String,
    title: String,
    severity: String,
    enqueued_at: String,
    attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_retry_at: Option<String>,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
}

fn queue_dto(record: &QueueRecord) -> QueueDto {
    QueueDto {
        id: record.id.clone(),
        destination: record.destination.clone(),
        destination_kind: record.destination_kind.as_str().to_owned(),
        title: record.title.clone(),
        severity: record.severity.as_str().to_owned(),
        enqueued_at: format_rfc3339(record.enqueued_at),
        attempts: record.attempts,
        next_retry_at: record.next_retry_at.map(format_rfc3339),
        status: record.status.as_str().to_owned(),
        error_code: record.error_code.clone(),
    }
}

#[derive(Debug, Serialize)]
struct ProviderDto {
    id: String,
    name: String,
    kind: String,
    credential_ref: String,
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
}

fn provider_dto(record: &ProviderRecord) -> ProviderDto {
    ProviderDto {
        id: record.id.clone(),
        name: record.name.clone(),
        kind: record.kind.as_str().to_owned(),
        credential_ref: record.credential_ref.clone(),
        enabled: record.enabled,
        updated_at: record.updated_at.map(format_rfc3339),
    }
}

#[derive(Debug, Serialize)]
struct DestinationDto {
    id: String,
    name: String,
    kind: String,
    provider_id: String,
    routing_ref: String,
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
}

fn destination_dto(record: &DestinationRecord) -> DestinationDto {
    DestinationDto {
        id: record.id.clone(),
        name: record.name.clone(),
        kind: record.kind.as_str().to_owned(),
        provider_id: record.provider_id.clone(),
        routing_ref: record.routing_ref.clone(),
        enabled: record.enabled,
        updated_at: record.updated_at.map(format_rfc3339),
    }
}

#[derive(Debug, Serialize)]
struct TemplateDto {
    id: String,
    name: String,
    format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<String>,
    body: String,
    variables: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
}

fn template_dto(record: &TemplateRecord) -> TemplateDto {
    TemplateDto {
        id: record.id.clone(),
        name: record.name.clone(),
        format: record.format.as_str().to_owned(),
        subject: record.subject.clone(),
        body: record.body.clone(),
        variables: record.variables.clone(),
        updated_at: record.updated_at.map(format_rfc3339),
    }
}

#[derive(Debug, Serialize)]
struct RetentionDto {
    history_retention_days: u32,
    audit_retention_days: u32,
    archive_enabled: bool,
    archive_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
}

fn retention_dto(record: &RetentionRecord) -> RetentionDto {
    RetentionDto {
        history_retention_days: record.history_retention_days,
        audit_retention_days: record.audit_retention_days,
        archive_enabled: record.archive_enabled,
        archive_ref: record.archive_ref.clone(),
        updated_at: record.updated_at.map(format_rfc3339),
    }
}

#[derive(Debug, Serialize)]
struct AuditDto {
    id: String,
    at: String,
    actor: String,
    role: String,
    action: String,
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

fn audit_dto(record: &AuditRecord) -> AuditDto {
    AuditDto {
        id: record.id.clone(),
        at: format_rfc3339(record.at),
        actor: record.actor.clone(),
        role: record.role.as_str().to_owned(),
        action: record.action.clone(),
        target: record.target.clone(),
        detail: record.detail.clone(),
    }
}

#[derive(Debug, Serialize)]
struct ReplayDto {
    queue_id: String,
    status: String,
    enqueued_at: String,
}

// ------------------------------------------------------------- path handling

/// Extracts and validates the single-segment resource id from an admin
/// path of the form `/v1/admin/<collection>/<id>` (updates) or
/// `/v1/admin/queue/<id>/replay`. Ids follow the preview proxy's shape;
/// anything else is a plain `404` (fail closed, like the proxy).
fn path_resource_id(
    uri: &laravel::axum::http::Uri,
    collection: &str,
    replay: bool,
) -> Result<String, Response> {
    let segments: Vec<&str> = uri.path().split('/').collect();
    let shape_ok = if replay {
        segments.len() == 6
            && segments[1] == "v1"
            && segments[2] == "admin"
            && segments[3] == "queue"
            && segments[5] == "replay"
    } else {
        segments.len() == 5
            && segments[1] == "v1"
            && segments[2] == "admin"
            && segments[3] == collection
    };
    if !shape_ok {
        return Err(not_found_response());
    }
    let id = segments[4];
    if !is_valid_resource_id(id) {
        return Err(not_found_response());
    }
    Ok(id.to_owned())
}

static AUDIT_ID_COUNTER: AtomicU64 = AtomicU64::new(0);

fn mutation_audit(
    actor: &Actor,
    role: AdminRole,
    action: &str,
    target: &str,
    destination: Option<String>,
    detail: &str,
    at: SystemTime,
) -> AuditRecord {
    let serial = AUDIT_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let epoch = at
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    AuditRecord {
        id: format!("audit-{epoch}-{serial}"),
        at,
        actor: actor.application_id().to_owned(),
        role,
        action: action.to_owned(),
        target: target.to_owned(),
        detail: Some(detail.to_owned()),
        destination,
    }
}

// ------------------------------------------------------------ GET handlers

fn session_response(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    store: &AdminStoreHandle,
    headers: &laravel::axum::http::HeaderMap,
) -> Response {
    let (actor, _store) =
        match authorize_admin(auth, audit, store, headers, AdminRequirement::Session) {
            Ok(value) => value,
            Err(response) => return response,
        };
    let Some(role) = effective_admin_role(&actor) else {
        return forbidden_response();
    };
    admin_response(
        200,
        SessionBody {
            actor: actor.application_id().to_owned(),
            role: role.as_str().to_owned(),
        },
    )
}

/// `GET /v1/admin/session` — resolves the bearer to an actor and role.
// Laravel injectors are by-value extractors; the sync handler forwards references.
#[allow(clippy::needless_pass_by_value)]
pub fn session(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> impl Future<Output = Response> {
    std::future::ready(session_response(&auth, &audit, &store, request.headers()))
}

async fn history_response(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    store: &AdminStoreHandle,
    headers: &laravel::axum::http::HeaderMap,
    uri: &laravel::axum::http::Uri,
) -> Response {
    let (actor, store) = match authorize_admin(auth, audit, store, headers, AdminRequirement::Read)
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    let window = match parse_window(uri) {
        Ok(window) => window,
        Err(response) => return response,
    };
    let scope = destination_scope(&actor);
    let query = AdminDestinationQuery {
        scope: scope.clone(),
        window,
    };
    let mut records = match store.list_history(&query).await {
        Ok(records) => records,
        Err(error) => return store_error_response(&error),
    };
    records.retain(|record| scope.allows(&record.destination));
    records.sort_by(|left, right| {
        right
            .created_at
            .cmp(&left.created_at)
            .then_with(|| right.id.cmp(&left.id))
    });
    admin_response(
        200,
        ListBody {
            items: records.iter().map(history_dto).collect::<Vec<_>>(),
        },
    )
}

/// `GET /v1/admin/history` — newest first, actor-scoped, bounded.
pub async fn history(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> Response {
    history_response(&auth, &audit, &store, request.headers(), request.uri()).await
}

async fn queue_response(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    store: &AdminStoreHandle,
    headers: &laravel::axum::http::HeaderMap,
    uri: &laravel::axum::http::Uri,
) -> Response {
    let (actor, store) = match authorize_admin(auth, audit, store, headers, AdminRequirement::Read)
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    let window = match parse_window(uri) {
        Ok(window) => window,
        Err(response) => return response,
    };
    let scope = destination_scope(&actor);
    let query = AdminDestinationQuery {
        scope: scope.clone(),
        window,
    };
    let records = match store.list_queue(&query).await {
        Ok(records) => records,
        Err(error) => return store_error_response(&error),
    };
    let items = records
        .iter()
        .filter(|record| scope.allows(&record.destination))
        .map(queue_dto)
        .collect::<Vec<_>>();
    admin_response(200, ListBody { items })
}

/// `GET /v1/admin/queue` — actor-scoped, bounded.
pub async fn queue(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> Response {
    queue_response(&auth, &audit, &store, request.headers(), request.uri()).await
}

async fn providers_response(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    store: &AdminStoreHandle,
    headers: &laravel::axum::http::HeaderMap,
    uri: &laravel::axum::http::Uri,
) -> Response {
    let (actor, store) = match authorize_admin(auth, audit, store, headers, AdminRequirement::Read)
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    let window = match parse_window(uri) {
        Ok(window) => window,
        Err(response) => return response,
    };
    let scope = destination_scope(&actor);
    // Providers visible to this actor are those referenced by visible
    // destinations (all of them for admin-wide reads).
    let visible_provider_ids: HashSet<String> = match scope {
        DestinationScope::All => HashSet::new(),
        DestinationScope::Only(_) => {
            let dest_query = AdminDestinationQuery {
                scope: scope.clone(),
                window: AdminWindow {
                    offset: 0,
                    limit: crate::admin_store::MAX_ADMIN_LIST_LIMIT,
                },
            };
            match store.list_destinations(&dest_query).await {
                Ok(destinations) => destinations
                    .iter()
                    .filter(|record| scope.allows(&record.name))
                    .map(|record| record.provider_id.clone())
                    .collect(),
                Err(error) => return store_error_response(&error),
            }
        }
    };
    let query = AdminProviderQuery { scope, window };
    let records = match store.list_providers(&query).await {
        Ok(records) => records,
        Err(error) => return store_error_response(&error),
    };
    let items = records
        .iter()
        .filter(|record| {
            matches!(query.scope, DestinationScope::All)
                || visible_provider_ids.contains(&record.id)
        })
        .map(provider_dto)
        .collect::<Vec<_>>();
    admin_response(200, ListBody { items })
}

/// `GET /v1/admin/providers` — providers of visible destinations.
pub async fn providers(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> Response {
    providers_response(&auth, &audit, &store, request.headers(), request.uri()).await
}

async fn destinations_response(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    store: &AdminStoreHandle,
    headers: &laravel::axum::http::HeaderMap,
    uri: &laravel::axum::http::Uri,
) -> Response {
    let (actor, store) = match authorize_admin(auth, audit, store, headers, AdminRequirement::Read)
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    let window = match parse_window(uri) {
        Ok(window) => window,
        Err(response) => return response,
    };
    let scope = destination_scope(&actor);
    let query = AdminDestinationQuery {
        scope: scope.clone(),
        window,
    };
    let records = match store.list_destinations(&query).await {
        Ok(records) => records,
        Err(error) => return store_error_response(&error),
    };
    let items = records
        .iter()
        .filter(|record| scope.allows(&record.name))
        .map(destination_dto)
        .collect::<Vec<_>>();
    admin_response(200, ListBody { items })
}

/// `GET /v1/admin/destinations` — actor-scoped, bounded.
pub async fn destinations(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> Response {
    destinations_response(&auth, &audit, &store, request.headers(), request.uri()).await
}

async fn templates_response(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    store: &AdminStoreHandle,
    headers: &laravel::axum::http::HeaderMap,
    uri: &laravel::axum::http::Uri,
) -> Response {
    let (_actor, store) = match authorize_admin(auth, audit, store, headers, AdminRequirement::Read)
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    let window = match parse_window(uri) {
        Ok(window) => window,
        Err(response) => return response,
    };
    let records = match store.list_templates(&window).await {
        Ok(records) => records,
        Err(error) => return store_error_response(&error),
    };
    admin_response(
        200,
        ListBody {
            items: records.iter().map(template_dto).collect::<Vec<_>>(),
        },
    )
}

/// `GET /v1/admin/templates` — viewer+ (history scope), bounded.
pub async fn templates(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> Response {
    templates_response(&auth, &audit, &store, request.headers(), request.uri()).await
}

async fn retention_response(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    store: &AdminStoreHandle,
    headers: &laravel::axum::http::HeaderMap,
    _uri: &laravel::axum::http::Uri,
) -> Response {
    let (_actor, store) = match authorize_admin(auth, audit, store, headers, AdminRequirement::Read)
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    match store.retention().await {
        Ok(record) => admin_response(200, retention_dto(&record)),
        Err(error) => store_error_response(&error),
    }
}

/// `GET /v1/admin/retention` — viewer+ (history scope).
pub async fn retention(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> Response {
    retention_response(&auth, &audit, &store, request.headers(), request.uri()).await
}

async fn audit_list_response(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    store: &AdminStoreHandle,
    headers: &laravel::axum::http::HeaderMap,
    uri: &laravel::axum::http::Uri,
) -> Response {
    let (actor, store) = match authorize_admin(auth, audit, store, headers, AdminRequirement::Read)
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    let window = match parse_window(uri) {
        Ok(window) => window,
        Err(response) => return response,
    };
    let wide = admin_wide(&actor);
    let query = AdminAuditQuery {
        window,
        admin_wide: wide,
        actor_id: actor.application_id().to_owned(),
        destination_scope: destination_scope(&actor),
    };
    let mut records = match store.list_audit(&query).await {
        Ok(records) => records,
        Err(error) => return store_error_response(&error),
    };
    records.retain(|record| {
        wide || record.actor == actor.application_id()
            || record
                .destination
                .as_deref()
                .is_some_and(|destination| actor.allows_destination(destination))
    });
    records.sort_by(|left, right| right.at.cmp(&left.at).then_with(|| right.id.cmp(&left.id)));
    admin_response(
        200,
        ListBody {
            items: records.iter().map(audit_dto).collect::<Vec<_>>(),
        },
    )
}

/// `GET /v1/admin/audit` — newest first; admin-wide or actor-scoped.
pub async fn audit_list(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> Response {
    audit_list_response(&auth, &audit, &store, request.headers(), request.uri()).await
}

// -------------------------------------------------------------- replay (POST)

async fn replay_response(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    store: &AdminStoreHandle,
    headers: &laravel::axum::http::HeaderMap,
    uri: &laravel::axum::http::Uri,
) -> Response {
    let (actor, store) =
        match authorize_admin(auth, audit, store, headers, AdminRequirement::Replay) {
            Ok(value) => value,
            Err(response) => return response,
        };
    let id = match path_resource_id(uri, "queue", true) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let item = match store.queue_item(&id).await {
        Ok(Some(item)) => item,
        Ok(None) => return not_found_response(),
        Err(error) => return store_error_response(&error),
    };
    if !actor.allows_destination(&item.destination) {
        audit.emit(&AuditEvent::DestinationNotAllowed {
            application_id: actor.application_id().to_owned(),
            destination: item.destination.clone(),
        });
        return forbidden_response();
    }
    let at = SystemTime::now();
    let Some(role) = actor.admin_role() else {
        return forbidden_response();
    };
    let audit_record = mutation_audit(
        &actor,
        role,
        "queue.replay",
        &id,
        Some(item.destination.clone()),
        "Manual replay confirmed by operator",
        at,
    );
    match store.replay_queue_item(&id, at, &audit_record).await {
        Ok(updated) => admin_response(
            202,
            ReplayDto {
                queue_id: updated.id,
                status: updated.status.as_str().to_owned(),
                enqueued_at: format_rfc3339(updated.enqueued_at),
            },
        ),
        Err(error) => store_error_response(&error),
    }
}

/// `POST /v1/admin/queue/{id}/replay` — operator+ with `history` scope,
/// only for destinations in the actor's allowlist. No body is read.
pub async fn replay_queue_item(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> Response {
    replay_response(&auth, &audit, &store, request.headers(), request.uri()).await
}

// ---------------------------------------------------------------- PUT parsers

fn parse_provider_update(fields: &[(String, StrictJson)]) -> Result<ProviderUpdate, Response> {
    reject_unknown_fields(fields, &["name", "kind", "credential_ref", "enabled"])?;
    reject_null_fields(fields)?;
    require_fields(fields, &["name", "kind", "credential_ref", "enabled"])?;
    let kind_value = field_string(fields, "kind")?;
    let kind = DriverKind::parse(&kind_value).ok_or_else(|| validation("kind"))?;
    Ok(ProviderUpdate {
        name: validate_display_name(&field_string(fields, "name")?, "name")?,
        kind,
        credential_ref: validate_named_reference(
            &field_string(fields, "credential_ref")?,
            "credential_ref",
        )?,
        enabled: field_bool(fields, "enabled")?,
    })
}

fn parse_destination_update(
    fields: &[(String, StrictJson)],
) -> Result<DestinationUpdate, Response> {
    reject_unknown_fields(
        fields,
        &["name", "kind", "provider_id", "routing_ref", "enabled"],
    )?;
    reject_null_fields(fields)?;
    require_fields(
        fields,
        &["name", "kind", "provider_id", "routing_ref", "enabled"],
    )?;
    let name = field_string(fields, "name")?;
    if !is_valid_destination_name(&name) {
        return Err(validation("name"));
    }
    let kind_value = field_string(fields, "kind")?;
    let kind = DriverKind::parse(&kind_value).ok_or_else(|| validation("kind"))?;
    let provider_id = field_string(fields, "provider_id")?;
    if !is_valid_resource_id(&provider_id) {
        return Err(validation("provider_id"));
    }
    Ok(DestinationUpdate {
        name,
        kind,
        provider_id,
        routing_ref: validate_named_reference(
            &field_string(fields, "routing_ref")?,
            "routing_ref",
        )?,
        enabled: field_bool(fields, "enabled")?,
    })
}

fn parse_template_update(fields: &[(String, StrictJson)]) -> Result<TemplateUpdate, Response> {
    reject_unknown_fields(fields, &["name", "format", "subject", "body", "variables"])?;
    reject_null_fields(fields)?;
    require_fields(fields, &["name", "format", "body", "variables"])?;
    let format_value = field_string(fields, "format")?;
    let format = TemplateFormat::parse(&format_value).ok_or_else(|| validation("format"))?;
    let subject = match get_field(fields, "subject") {
        Some(_) => Some(validate_template_text(
            &field_string(fields, "subject")?,
            "subject",
            256,
            false,
        )?),
        None => None,
    };
    let body = validate_template_text(&field_string(fields, "body")?, "body", 16_000, true)?;
    let variables = field_string_vec(fields, "variables")?;
    if variables.len() > 32 {
        return Err(validation("variables"));
    }
    let mut declared: HashSet<&str> = HashSet::new();
    for variable in &variables {
        if !is_valid_placeholder_name(variable) || !declared.insert(variable.as_str()) {
            return Err(validation("variables"));
        }
    }
    let mut used: HashSet<String> = HashSet::new();
    for name in template_placeholders(&body, "body")? {
        used.insert(name);
    }
    if let Some(subject) = &subject {
        for name in template_placeholders(subject, "subject")? {
            used.insert(name);
        }
    }
    if used.len() != declared.len() || !used.iter().all(|name| declared.contains(name.as_str())) {
        return Err(validation("variables"));
    }
    Ok(TemplateUpdate {
        name: validate_display_name(&field_string(fields, "name")?, "name")?,
        format,
        subject,
        body,
        variables,
    })
}

fn parse_retention_update(fields: &[(String, StrictJson)]) -> Result<RetentionUpdate, Response> {
    reject_unknown_fields(
        fields,
        &[
            "history_retention_days",
            "audit_retention_days",
            "archive_enabled",
            "archive_ref",
            "updated_at",
        ],
    )?;
    reject_null_fields(fields)?;
    require_fields(
        fields,
        &[
            "history_retention_days",
            "audit_retention_days",
            "archive_enabled",
            "archive_ref",
        ],
    )?;
    // `updated_at` is accepted for client compatibility and ignored:
    // the server stamps its own.
    if get_field(fields, "updated_at").is_some() {
        let _ = field_string(fields, "updated_at")?;
    }
    let days = |name: &str| -> Result<u32, Response> {
        let value = field_u64(fields, name)?;
        u32::try_from(value)
            .ok()
            .filter(|value| *value <= MAX_RETENTION_DAYS)
            .ok_or_else(|| validation(name))
    };
    let archive_enabled = field_bool(fields, "archive_enabled")?;
    let archive_ref_raw = field_string(fields, "archive_ref")?;
    let archive_ref = if archive_enabled {
        validate_named_reference(&archive_ref_raw, "archive_ref")?
    } else if archive_ref_raw.is_empty() {
        String::new()
    } else {
        validate_named_reference(&archive_ref_raw, "archive_ref")?
    };
    Ok(RetentionUpdate {
        history_retention_days: days("history_retention_days")?,
        audit_retention_days: days("audit_retention_days")?,
        archive_enabled,
        archive_ref,
    })
}

// ------------------------------------------------------------- PUT handlers

/// `PUT /v1/admin/providers/{id}` — admin role + admin scope.
pub async fn update_provider(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> Response {
    let (actor, store) = match authorize_admin(
        &auth,
        &audit,
        &store,
        request.headers(),
        AdminRequirement::Edit,
    ) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let id = match path_resource_id(request.uri(), "providers", false) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let fields = match read_strict_object(request).await {
        Ok(fields) => fields,
        Err(response) => return response,
    };
    let update = match parse_provider_update(&fields) {
        Ok(update) => update,
        Err(response) => return response,
    };
    let at = SystemTime::now();
    let audit_record = mutation_audit(
        &actor,
        AdminRole::Admin,
        "provider.update",
        &id,
        None,
        "Provider updated by administrator",
        at,
    );
    match store.update_provider(&id, &update, at, &audit_record).await {
        Ok(record) => admin_response(200, provider_dto(&record)),
        Err(error) => store_error_response(&error),
    }
}

/// `PUT /v1/admin/destinations/{id}` — admin role + admin scope.
pub async fn update_destination(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> Response {
    let (actor, store) = match authorize_admin(
        &auth,
        &audit,
        &store,
        request.headers(),
        AdminRequirement::Edit,
    ) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let id = match path_resource_id(request.uri(), "destinations", false) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let fields = match read_strict_object(request).await {
        Ok(fields) => fields,
        Err(response) => return response,
    };
    let update = match parse_destination_update(&fields) {
        Ok(update) => update,
        Err(response) => return response,
    };
    match store.provider_item(&update.provider_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return validation_response("provider_id"),
        Err(error) => return store_error_response(&error),
    }
    let at = SystemTime::now();
    let audit_record = mutation_audit(
        &actor,
        AdminRole::Admin,
        "destination.update",
        &id,
        Some(update.name.clone()),
        "Destination updated by administrator",
        at,
    );
    match store
        .update_destination(&id, &update, at, &audit_record)
        .await
    {
        Ok(record) => admin_response(200, destination_dto(&record)),
        Err(error) => store_error_response(&error),
    }
}

/// `PUT /v1/admin/templates/{id}` — admin role + admin scope.
pub async fn update_template(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> Response {
    let (actor, store) = match authorize_admin(
        &auth,
        &audit,
        &store,
        request.headers(),
        AdminRequirement::Edit,
    ) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let id = match path_resource_id(request.uri(), "templates", false) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let fields = match read_strict_object(request).await {
        Ok(fields) => fields,
        Err(response) => return response,
    };
    let update = match parse_template_update(&fields) {
        Ok(update) => update,
        Err(response) => return response,
    };
    let at = SystemTime::now();
    let audit_record = mutation_audit(
        &actor,
        AdminRole::Admin,
        "template.update",
        &id,
        None,
        "Template updated by administrator",
        at,
    );
    match store.update_template(&id, &update, at, &audit_record).await {
        Ok(record) => admin_response(200, template_dto(&record)),
        Err(error) => store_error_response(&error),
    }
}

/// `PUT /v1/admin/retention` — admin role + admin scope.
pub async fn update_retention(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    store: Inject<AdminStoreHandle>,
    request: AxumRequest,
) -> Response {
    let (actor, store) = match authorize_admin(
        &auth,
        &audit,
        &store,
        request.headers(),
        AdminRequirement::Edit,
    ) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let fields = match read_strict_object(request).await {
        Ok(fields) => fields,
        Err(response) => return response,
    };
    let update = match parse_retention_update(&fields) {
        Ok(update) => update,
        Err(response) => return response,
    };
    let at = SystemTime::now();
    let audit_record = mutation_audit(
        &actor,
        AdminRole::Admin,
        "retention.update",
        "retention",
        None,
        "Retention updated by administrator",
        at,
    );
    match store.update_retention(&update, at, &audit_record).await {
        Ok(record) => admin_response(200, retention_dto(&record)),
        Err(error) => store_error_response(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_with_uri(uri: &str) -> AxumRequest {
        AxumRequest::builder()
            .uri(uri)
            .body(laravel::axum::body::Body::empty())
            .unwrap()
    }

    #[test]
    fn window_parsing_is_bounded_and_strict() {
        let default = parse_window(request_with_uri("/v1/admin/history").uri()).unwrap();
        assert_eq!(default.limit, crate::admin_store::DEFAULT_ADMIN_LIST_LIMIT);
        assert_eq!(default.offset, 0);
        let page =
            parse_window(request_with_uri("/v1/admin/history?limit=5&offset=2").uri()).unwrap();
        assert_eq!((page.limit, page.offset), (5, 2));
        for bad in [
            "/v1/admin/history?limit=0",
            "/v1/admin/history?limit=501",
            "/v1/admin/history?limit=abc",
            "/v1/admin/history?offset=-1",
            "/v1/admin/history?bogus=1",
            "/v1/admin/history?limit=1&limit=2",
            "/v1/admin/history?limit",
        ] {
            assert!(parse_window(request_with_uri(bad).uri()).is_err(), "{bad}");
        }
    }

    #[test]
    fn named_references_accept_names_and_reject_urls_and_secrets() {
        for valid in [
            "vault:providers/slack-ops",
            "vault:destinations/ops-alerts",
            "vaelkeep:ci-token",
            "providers/slack-ops",
            "single-name",
            "vault:archives/vaelsend-history",
        ] {
            assert!(validate_named_reference(valid, "ref").is_ok(), "{valid}");
        }
        for invalid in [
            "",
            "https://hooks.example.com/secret",
            "http://127.0.0.1:18081/ok",
            "//hooks.example.com/secret",
            "Bearer synthetic-token-value",
            "vault:providers/slack ops",
            "vault:../outside",
            "vault:providers//double",
            "sk_live_syntheticvalue",
            "vault:sk_live_syntheticvalue",
            "ghp_syntheticvalue",
            "vault:token?x=1",
            "vault:token#frag",
            "user@host/path",
            "ftp:providers/x",
        ] {
            let e = validate_named_reference(invalid, "credential_ref").unwrap_err();
            let rendered = format!("{e:?}");
            assert!(
                !rendered.contains(invalid) || invalid.is_empty(),
                "{rendered}"
            );
        }
    }

    #[test]
    fn template_placeholders_are_extracted_and_balanced() {
        assert_eq!(
            template_placeholders("Hi {{title}} — {{body}} {{title}}", "body").unwrap(),
            ["title", "body", "title"]
        );
        assert_eq!(
            template_placeholders("no placeholders", "body").unwrap(),
            [] as [String; 0]
        );
        for bad in [
            "{{unclosed",
            "stray}}",
            "{{}}",
            "{{1bad}}",
            "{{{nested}}}",
            "{{bad-name}}",
        ] {
            assert!(template_placeholders(bad, "body").is_err(), "{bad}");
        }
    }

    #[test]
    fn resource_ids_follow_the_proxy_shape() {
        assert!(is_valid_resource_id("queue-310"));
        assert!(is_valid_resource_id("a.b_c~d-1"));
        assert!(!is_valid_resource_id("-leading"));
        assert!(!is_valid_resource_id("has/slash"));
        assert!(!is_valid_resource_id("has%20space"));
        assert!(!is_valid_resource_id(""));
        assert!(!is_valid_resource_id(&"a".repeat(129)));
    }

    #[test]
    fn strict_json_rejects_duplicate_keys() {
        let duplicate: Result<StrictJson, _> = serde_json::from_str(r#"{"name":"a","name":"b"}"#);
        assert!(duplicate.is_err());
        let nested: Result<StrictJson, _> = serde_json::from_str(r#"{"outer":{"x":1,"x":2}}"#);
        assert!(nested.is_err());
        let ok: StrictJson = serde_json::from_str(r#"{"a":[1,true,null]}"#).unwrap();
        assert!(matches!(ok, StrictJson::Object(_)));
    }
}
