//! `POST /v1/notifications` handler.
//!
//! A thin Laravel handler: content-type gate, strict parsing/validation
//! via `vaelsend-core` (before any send), then one bounded dispatch
//! batch. Validation failures return the stable error envelope; a
//! completed batch always returns `200` with per-destination results,
//! even when every delivery failed.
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

fn is_json_content_type(value: Option<&str>) -> bool {
    let Some(value) = value else { return false };
    let essence = value.split(';').next().unwrap_or_default().trim();
    essence.eq_ignore_ascii_case("application/json")
}

/// Validates and fans out one notification batch.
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
pub async fn create(dispatcher: Inject<Dispatcher>, request: AxumRequest) -> Response {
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
