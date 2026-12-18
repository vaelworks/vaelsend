//! `POST /v1/notifications` handler.
//!
//! A thin Laravel handler: when bearer auth is configured, the
//! `Authorization` gate runs first — before the content-type check and
//! before the body is read at all, so oversized or malformed bodies from
//! unauthenticated callers still get the uniform `401` and send nothing.
//! Then: content-type gate, strict parsing/validation via
//! `vaelsend-core` (before any send), then one bounded dispatch batch.
//! Validation failures return the stable error envelope; a completed
//! batch always returns `200` with per-destination results, even when
//! every delivery failed.
//!
//! The handler takes the raw Axum request (re-exported by laravel-rust)
//! rather than Laravel's `Request`, whose body preload would parse the
//! JSON itself and answer malformed bodies with framework error pages
//! before strict validation could run. Reading the raw body here keeps
//! every rejection in `VaelSend`'s stable envelope.

use std::time::SystemTime;

use laravel::axum::body::to_bytes;
use laravel::axum::extract::Request as AxumRequest;
use laravel::container::Inject;
use laravel::prelude::*;
use serde::Serialize;
use vaelsend_core::{
    DestinationResult, DispatchPlan, Dispatcher, Notification, parse_notification,
};

use crate::audit::{AuditEvent, AuditSinkHandle};
use crate::auth::{Actor, AuthConfig, AuthenticationFailure, Scope};
use crate::durable::DurableRuntimeHandle;

/// Error envelope: `{"error": {"code", "message", "field"?, "destination"?}}`.
#[derive(Debug, Serialize)]
struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Debug, Serialize)]
struct ErrorDetail {
    code: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    destination: Option<String>,
}

/// Success/batch envelope: `{"results": [...]}` in request order.
#[derive(Debug, Serialize)]
struct BatchBody {
    results: Vec<DestinationResult>,
}

fn status(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST)
}

pub(crate) fn error_response(
    http_status: u16,
    code: &'static str,
    message: &str,
    field: Option<String>,
    destination: Option<String>,
) -> Response {
    (
        status(http_status),
        Json(ErrorBody {
            error: ErrorDetail {
                code,
                message: message.to_owned(),
                field,
                destination,
            },
        }),
    )
        .into_response()
}

/// The single uniform authentication-failure response: every failure
/// mode (absent, wrong, malformed, or duplicate credentials) returns
/// exactly this, so responses reveal nothing about which check failed.
pub(crate) fn unauthorized_response() -> Response {
    let mut response = error_response(401, "unauthorized", "unauthorized", None, None);
    response.headers_mut().insert(
        laravel::axum::http::header::WWW_AUTHENTICATE,
        laravel::axum::http::HeaderValue::from_static("Bearer"),
    );
    response
}

/// Extracts the token from one `Authorization` header value of the exact
/// shape `Bearer <token>`: the scheme is case-insensitive, followed by
/// exactly one space and a non-empty run of visible ASCII other than
/// space. Anything else (another scheme, missing or extra words, a tab
/// separator, leading or doubled spaces) is malformed.
fn extract_bearer_token(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    if token.is_empty() || !token.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return None;
    }
    Some(token)
}

/// The single uniform authorization-failure response for an
/// authenticated actor that may not do what it asked (missing `send`
/// scope, or a destination outside its allowlist): `403` with no
/// challenge header — the credential was accepted, the action was not.
pub(crate) fn forbidden_response() -> Response {
    error_response(403, "forbidden", "forbidden", None, None)
}

/// What credential (if any) a request presented, classified for audit.
/// Every non-token outcome is the same uniform `401` on the wire;
/// duplicates are a failure even if one header carries the right token.
enum PresentedCredential {
    Absent,
    Malformed,
    Duplicate,
    Token(String),
}

fn presented_credential(headers: &laravel::axum::http::HeaderMap) -> PresentedCredential {
    let mut values = headers.get_all("authorization").iter();
    let Some(first) = values.next() else {
        return PresentedCredential::Absent;
    };
    if values.next().is_some() {
        return PresentedCredential::Duplicate;
    }
    let Ok(value) = first.to_str() else {
        return PresentedCredential::Malformed;
    };
    match extract_bearer_token(value) {
        Some(token) => PresentedCredential::Token(token.to_owned()),
        None => PresentedCredential::Malformed,
    }
}

pub(crate) fn is_json_content_type(value: Option<&str>) -> bool {
    let Some(value) = value else { return false };
    let essence = value.split(';').next().unwrap_or_default().trim();
    essence.eq_ignore_ascii_case("application/json")
}

/// Authenticates the request's bearer credential (if any) into an
/// actor, without any endpoint-specific scope decision or auditing.
/// Shared by the notification handler and the admin handlers, which map
/// failures to their own uniform `401` shapes. Local trust examines no
/// headers and yields the send-only local-trust actor.
pub(crate) fn authenticate_actor_from_request(
    auth: &AuthConfig,
    headers: &laravel::axum::http::HeaderMap,
) -> Result<Actor, AuthenticationFailure> {
    if auth.is_enabled() {
        match presented_credential(headers) {
            PresentedCredential::Absent => Err(AuthenticationFailure::Missing),
            PresentedCredential::Malformed => Err(AuthenticationFailure::Malformed),
            PresentedCredential::Duplicate => Err(AuthenticationFailure::Duplicate),
            PresentedCredential::Token(token) => {
                auth.authenticate_at(Some(&token), SystemTime::now())
            }
        }
    } else {
        auth.authenticate_at(None, SystemTime::now())
    }
}

/// Authenticates the request and requires the `send` scope, emitting
/// sanitized audit events along the way. On failure returns the
/// response to send back: the uniform `401` for any authentication
/// failure, or `403` when an authenticated actor lacks `send`. Runs
/// before the body is read. Local trust examines no headers at all
/// (duplicates and malformed values included); its actor is send-only
/// by construction in `AuthConfig::authenticate_at`.
fn authenticate_request(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    request: &AxumRequest,
) -> Result<Actor, Response> {
    let authentication = authenticate_actor_from_request(auth, request.headers());
    let actor = match authentication {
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
    if let Err(error) = actor.require_scope(Scope::Send) {
        audit.emit(&AuditEvent::AuthorizationDenied {
            application_id: actor.application_id().to_owned(),
            role: actor.role(),
            required_scope: error.required_scope(),
        });
        return Err(forbidden_response());
    }
    Ok(actor)
}

/// Captures every `Idempotency-Key` header value (validated only on
/// the durable path; duplicates are rejected there).
fn capture_idempotency_values(request: &AxumRequest) -> Vec<String> {
    request
        .headers()
        .get_all("idempotency-key")
        .iter()
        .map(|value| value.to_str().map_or_default(ToOwned::to_owned))
        .collect()
}

/// Reads the request body under the 1 MiB transport cap (the 16 KiB
/// notification bound is enforced later by `parse_notification`).
async fn read_request_body(request: AxumRequest) -> Result<Vec<u8>, Response> {
    // 1 MiB transport cap; the 16 KiB notification bound is enforced by
    // parse_notification with its own stable code.
    match to_bytes(request.into_body(), 1024 * 1024).await {
        Ok(bytes) => Ok(bytes.to_vec()),
        Err(error) if error.to_string().contains("length limit") => Err(error_response(
            413,
            "payload_too_large",
            "request body exceeds the maximum size",
            None,
            None,
        )),
        Err(_) => Err(error_response(
            400,
            "invalid_json",
            "request body is not valid JSON for a notification",
            None,
            None,
        )),
    }
}

/// Durable sync dispatch for one authenticated, preflighted request:
/// transactional admission, then leased dispatch. Wire shape and
/// destination order match the legacy path exactly.
async fn durable_create_response(
    runtime: std::sync::Arc<crate::durable::DurableRuntime>,
    actor: &Actor,
    notification: &Notification,
    plan: &DispatchPlan,
    content: &[u8],
    idempotency_values: Vec<String>,
) -> Response {
    // Durable path: transactional admission + leased dispatch. The
    // wire shape and destination order are identical to the legacy
    // path below; admission/rate/circuit failures surface as their
    // stable ledger codes (429 carries Retry-After).
    if idempotency_values.len() > 1 {
        return error_response(
            400,
            "invalid_idempotency_key",
            "duplicate Idempotency-Key header",
            Some("idempotency-key".to_owned()),
            None,
        );
    }
    let idempotency_key = idempotency_values.into_iter().next();
    match runtime
        .dispatch_sync(actor, notification, plan, content, idempotency_key)
        .await
    {
        Ok(results) => {
            let accepted = results
                .iter()
                .filter(|r| r.status == vaelsend_core::DeliveryStatus::Accepted)
                .count();
            tracing::info!(
                destinations = results.len(),
                accepted,
                rejected = results.len() - accepted,
                "notification batch completed"
            );
            (StatusCode::OK, Json(BatchBody { results })).into_response()
        }
        Err(error) => crate::durable::handlers::ledger_error_response(&error),
    }
}

/// Validates and fans out one notification batch.
///
/// When credentials are configured, this first requires exactly one
/// well-formed `Authorization: Bearer <token>` header matching a usable
/// (unexpired, unrevoked) credential (constant-time comparison).
/// Absent, wrong, malformed, duplicate, expired, and revoked credentials
/// all get the same `401` `unauthorized` envelope with
/// `WWW-Authenticate: Bearer`, before the body is read — including for
/// oversized bodies — and nothing is sent. An authenticated actor
/// without the `send` scope gets `403` at the same pre-body point, and
/// one naming a destination outside its per-application allowlist gets
/// `403` after strict parsing but before preflight or dispatch; both
/// send nothing. With local trust (the default) no credential is
/// checked and the send-only local-trust actor applies.
///
/// Request body (JSON, at most 16 KiB): the paired non-blank `title`/
/// `body` text fallback and/or typed variants (`markdown`, `html`,
/// `card`, `message`, `email`, `push`, `webhook.payload`); 1–16 distinct
/// preconfigured `destinations`; optional `severity` (`info` default,
/// `warning`, `error`, `critical`) and `tags`. Unknown fields, malformed
/// JSON, duplicates, and unknown destination names are rejected before
/// any send, as is a destination that cannot represent any supplied
/// format (`incompatible_destination`, after preflight selects a format
/// per destination). A completed batch returns `200` with ordered
/// `accepted`/`rejected`/`unknown` results, each reporting its
/// `selected_format`.
pub async fn create(
    dispatcher: Inject<Dispatcher>,
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    durable: Inject<DurableRuntimeHandle>,
    request: AxumRequest,
) -> Response {
    // Authentication gate, before anything else: no content-type check
    // and no body read (the 1 MiB transport cap below included) happens
    // ahead of it, so an unauthenticated oversized body is a 401, never
    // a 413, and rejected requests send nothing. The framework's
    // `LimitBody` is disabled for this application (see
    // `application.rs`) precisely so its routing-time length check
    // cannot preempt this gate; the transport cap is enforced after
    // authentication, when the body is read.
    let actor = match authenticate_request(&auth, &audit, &request) {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    let content_type = request
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    if !is_json_content_type(content_type.as_deref()) {
        return error_response(
            415,
            "invalid_content_type",
            "content-type must be application/json",
            Some("content-type".to_owned()),
            None,
        );
    }
    let idempotency_values = capture_idempotency_values(&request);
    let content = match read_request_body(request).await {
        Ok(content) => content,
        Err(response) => return response,
    };
    let configured = dispatcher.destination_names();
    let notification = match parse_notification(&content, &configured) {
        Ok(notification) => notification,
        Err(issue) => {
            return error_response(
                issue.http_status,
                issue.code,
                &issue.message,
                issue.field,
                issue.destination,
            );
        }
    };

    // Per-application destination allowlist: checked on the strictly
    // parsed request, before preflight and any dispatch, so a refused
    // batch sends nothing anywhere (roles do not bypass allowlists).
    if let Some(destination) = notification
        .destinations
        .iter()
        .find(|name| !actor.allows_destination(name))
    {
        audit.emit(&AuditEvent::DestinationNotAllowed {
            application_id: actor.application_id().to_owned(),
            destination: destination.clone(),
        });
        return forbidden_response();
    }

    let plan = match dispatcher.preflight(&notification) {
        Ok(plan) => plan,
        Err(incompatible) => {
            let message = format!(
                "destination cannot represent any supplied format (supplied: {}; supported: {})",
                incompatible.available_formats.join(", "),
                incompatible.supported_formats.join(", "),
            );
            return error_response(
                422,
                "incompatible_destination",
                &message,
                Some("destinations".to_owned()),
                Some(incompatible.destination),
            );
        }
    };

    if let Some(runtime) = durable.runtime().cloned() {
        return durable_create_response(
            runtime,
            &actor,
            &notification,
            &plan,
            &content,
            idempotency_values,
        )
        .await;
    }

    let results = dispatcher.send_batch(&notification, &plan).await;
    let accepted = results
        .iter()
        .filter(|r| r.status == vaelsend_core::DeliveryStatus::Accepted)
        .count();
    tracing::info!(
        destinations = results.len(),
        accepted,
        rejected = results.len() - accepted,
        "notification batch completed"
    );
    (StatusCode::OK, Json(BatchBody { results })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_extraction_accepts_only_well_formed_headers() {
        assert_eq!(
            extract_bearer_token("Bearer synthetic-token"),
            Some("synthetic-token")
        );
        assert_eq!(
            extract_bearer_token("bearer synthetic-token"),
            Some("synthetic-token")
        );
        assert_eq!(
            extract_bearer_token("BEARER synthetic-token"),
            Some("synthetic-token")
        );

        for malformed in [
            "",
            "Bearer",
            "Bearer ",
            "Bearer  synthetic-token",
            "Bearer synthetic-token extra",
            "Bearer\tsynthetic-token",
            "Basic synthetic-token",
            "synthetic-token",
            "Bearer synthetic token",
            " Bearer synthetic-token",
        ] {
            assert_eq!(extract_bearer_token(malformed), None, "{malformed:?}");
        }
    }

    #[test]
    fn presented_credential_classifies_absent_duplicate_and_token() {
        let build = |values: &[&str]| {
            let mut builder = AxumRequest::builder().uri("/v1/notifications");
            for value in values {
                builder = builder.header("authorization", *value);
            }
            builder.body(laravel::axum::body::Body::empty()).unwrap()
        };
        assert!(matches!(
            presented_credential(build(&[]).headers()),
            PresentedCredential::Absent
        ));
        assert!(matches!(
            presented_credential(build(&["Bearer synthetic-token"]).headers()),
            PresentedCredential::Token(_)
        ));
        assert!(matches!(
            presented_credential(build(&["Bearer a", "Bearer a"]).headers()),
            PresentedCredential::Duplicate
        ));
        assert!(matches!(
            presented_credential(build(&["Basic synthetic-token"]).headers()),
            PresentedCredential::Malformed
        ));
    }

    #[test]
    fn forbidden_response_is_the_uniform_403() {
        let response = forbidden_response();
        assert_eq!(response.status().as_u16(), 403);
        assert!(response.headers().get("www-authenticate").is_none());
    }

    #[test]
    fn unauthorized_response_is_uniform() {
        let response = unauthorized_response();
        assert_eq!(response.status().as_u16(), 401);
        assert_eq!(
            response.headers()["www-authenticate"],
            laravel::axum::http::HeaderValue::from_static("Bearer")
        );
    }
}
