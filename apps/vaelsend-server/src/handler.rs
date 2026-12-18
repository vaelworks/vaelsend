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

use laravel::axum::body::to_bytes;
use laravel::axum::extract::Request as AxumRequest;
use laravel::container::Inject;
use laravel::prelude::*;
use serde::Serialize;
use vaelsend_core::{DestinationResult, Dispatcher, parse_notification};

use crate::config_file::AuthConfig;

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

fn error_response(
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
fn unauthorized_response() -> Response {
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

/// Returns the token presented by the request's single `Authorization`
/// header, or `None` when the header is absent, duplicated, not valid
/// header text, or malformed. Duplicate headers are an authentication
/// failure even if one of them carries the right token.
fn presented_bearer_token(request: &AxumRequest) -> Option<String> {
    let mut values = request.headers().get_all("authorization").iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let value = first.to_str().ok()?;
    extract_bearer_token(value).map(ToOwned::to_owned)
}

fn is_json_content_type(value: Option<&str>) -> bool {
    let Some(value) = value else { return false };
    let essence = value.split(';').next().unwrap_or_default().trim();
    essence.eq_ignore_ascii_case("application/json")
}

/// Validates and fans out one notification batch.
///
/// When bearer auth is configured, this first requires exactly one
/// well-formed `Authorization: Bearer <token>` header matching the
/// configured token (constant-time comparison). Absent, wrong,
/// malformed, or duplicate credentials all get the same `401`
/// `unauthorized` envelope with `WWW-Authenticate: Bearer`, before the
/// body is read — including for oversized bodies — and nothing is sent.
/// With local-trust auth (the default) no credential is checked.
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
    if auth.is_enabled() && !auth.authorizes(presented_bearer_token(&request).as_deref()) {
        return unauthorized_response();
    }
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
    // 1 MiB transport cap; the 16 KiB notification bound is enforced by
    // parse_notification with its own stable code.
    let content = match to_bytes(request.into_body(), 1024 * 1024).await {
        Ok(bytes) => bytes,
        Err(error) if error.to_string().contains("length limit") => {
            return error_response(
                413,
                "payload_too_large",
                "request body exceeds the maximum size",
                None,
                None,
            );
        }
        Err(_) => {
            return error_response(
                400,
                "invalid_json",
                "request body is not valid JSON for a notification",
                None,
                None,
            );
        }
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
    fn unauthorized_response_is_uniform() {
        let response = unauthorized_response();
        assert_eq!(response.status().as_u16(), 401);
        assert_eq!(
            response.headers()["www-authenticate"],
            laravel::axum::http::HeaderValue::from_static("Bearer")
        );
    }
}
