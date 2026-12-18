//! Durable HTTP endpoints: async scheduling and status lookup.
//!
//! `POST /v1/notifications/async` schedules an encrypted-at-rest job
//! for an authenticated **named application** with `send` scope.
//! Local-trust/legacy-bearer synthetic actors are refused (`403`):
//! async scheduling is an application capability. Optional per-request
//! failover mappings additionally require the `admin` scope (the
//! operator approval is the actor itself, recorded in the ledger) and
//! failover to be enabled; every target must be in the actor's
//! allowlist. Success is `202` with the admitted notification.
//!
//! `GET /v1/notifications/{id}` lets an actor with `history` scope
//! read its own notification's status plus ordered
//! deliveries/attempts. Other applications' ids answer the same `404`
//! as missing ids.
//!
//! Both endpoints authenticate before reading any body (uniform `401`,
//! then `403`), fail closed `503` when storage/async is not enabled,
//! and map ledger errors through their stable codes (including
//! `429` + `Retry-After`).

use std::collections::{BTreeMap, HashSet};

use laravel::axum::body::to_bytes;
use laravel::axum::extract::Request as AxumRequest;
use laravel::container::Inject;
use laravel::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use vaelsend_core::{Dispatcher, Notification, parse_notification};
use vaelsend_ledger::{DeliveryRecord, LedgerError};

use crate::audit::{AuditEvent, AuditSinkHandle};
use crate::auth::{Actor, AuthConfig, Scope};
use crate::durable::runtime::{DurableRuntime, DurableRuntimeHandle};
use crate::handler::{
    authenticate_actor_from_request, error_response, forbidden_response, is_json_content_type,
    unauthorized_response,
};

/// Maps a ledger error to the stable error envelope, adding a
/// `Retry-After` header (whole seconds, rounded up) for rate-limit and
/// circuit errors carrying a retry delay. Used by the sync handler's
/// durable branch as well as these endpoints.
pub(crate) fn ledger_error_response(error: &LedgerError) -> Response {
    let mut response = error_response(
        error.http_status(),
        error.code(),
        &error.to_string(),
        None,
        None,
    );
    if let Some(delay_ms) = error.retry_after_ms() {
        let seconds = delay_ms.saturating_add(999) / 1_000;
        if let Ok(value) = laravel::axum::http::HeaderValue::from_str(&seconds.to_string()) {
            response
                .headers_mut()
                .insert(laravel::axum::http::header::RETRY_AFTER, value);
        }
    }
    response
}

fn durable_disabled_response() -> Response {
    error_response(
        503,
        "durable_disabled",
        "durable storage is not enabled",
        None,
        None,
    )
}

/// Authenticates like the sync handler (uniform `401`, audited) but
/// without presuming any particular scope; callers check scopes.
fn authenticate(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    request: &AxumRequest,
) -> Result<Actor, Response> {
    match authenticate_actor_from_request(auth, request.headers()) {
        Ok(actor) => {
            audit.emit(&AuditEvent::AuthenticationSucceeded {
                application_id: actor.application_id().to_owned(),
                role: actor.role(),
                scopes: actor.scopes().to_vec(),
            });
            Ok(actor)
        }
        Err(reason) => {
            audit.emit(&AuditEvent::AuthenticationFailed { reason });
            Err(unauthorized_response())
        }
    }
}

fn require_named_application(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    actor: &Actor,
) -> Result<(), Response> {
    if auth.actor_for_application(actor.application_id()).is_some() {
        return Ok(());
    }
    audit.emit(&AuditEvent::AuthorizationDenied {
        application_id: actor.application_id().to_owned(),
        role: actor.role(),
        required_scope: Scope::Send,
    });
    Err(forbidden_response())
}

fn require_scope(audit: &AuditSinkHandle, actor: &Actor, scope: Scope) -> Result<(), Response> {
    if let Err(error) = actor.require_scope(scope) {
        audit.emit(&AuditEvent::AuthorizationDenied {
            application_id: actor.application_id().to_owned(),
            role: actor.role(),
            required_scope: error.required_scope(),
        });
        return Err(forbidden_response());
    }
    Ok(())
}

async fn read_json_body(request: AxumRequest) -> Result<Vec<u8>, Response> {
    let content_type = request
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    if !is_json_content_type(content_type.as_deref()) {
        return Err(error_response(
            415,
            "invalid_content_type",
            "content-type must be application/json",
            Some("content-type".to_owned()),
            None,
        ));
    }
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
            "request body is not valid JSON",
            None,
            None,
        )),
    }
}

/// Async scheduling wrapper: the strict notification object (kept as
/// raw JSON so `parse_notification` still sees duplicate keys and
/// validates byte-for-byte), an idempotency key, optional schedule /
/// expiry instants, and optional operator-approved failover mappings
/// (primary destination -> fallback destination).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AsyncScheduleRequest {
    notification: Box<RawValue>,
    idempotency_key: String,
    #[serde(default)]
    scheduled_at_ms: Option<i64>,
    #[serde(default)]
    expires_at_ms: Option<i64>,
    #[serde(default)]
    failover: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Serialize)]
struct DeliveryDto {
    delivery_id: String,
    destination: String,
    planned_destination: String,
    driver_kind: String,
    selected_format: String,
    status: String,
}

#[derive(Debug, Serialize)]
struct AsyncAcceptedBody {
    notification_id: String,
    status: String,
    mode: String,
    scheduled_at_ms: Option<i64>,
    expires_at_ms: Option<i64>,
    deliveries: Vec<DeliveryDto>,
}

/// Validates optional per-request failover mappings for async
/// scheduling: admin scope required, failover must be enabled, keys
/// must name planned destinations, targets must differ, be configured,
/// and be actor-allowed. Returns the effective mapping to apply.
fn validate_async_failover(
    actor: &Actor,
    audit: &AuditSinkHandle,
    runtime: &DurableRuntime,
    dispatcher: &Dispatcher,
    notification: &Notification,
    configured: &HashSet<String>,
    failover: Option<BTreeMap<String, String>>,
) -> Result<Option<BTreeMap<String, String>>, Response> {
    if let Some(map) = &failover {
        if let Err(error) = actor.require_admin() {
            audit.emit(&AuditEvent::AuthorizationDenied {
                application_id: actor.application_id().to_owned(),
                role: actor.role(),
                required_scope: error.required_scope(),
            });
            return Err(forbidden_response());
        }
        if !runtime.storage.failover_enabled {
            return Err(forbidden_response());
        }
        for (from, to) in map {
            let invalid = || {
                error_response(
                    422,
                    "validation_failed",
                    "failover mapping does not name distinct planned and fallback destinations",
                    Some("failover".to_owned()),
                    Some(from.clone()),
                )
            };
            if !notification.destinations.contains(from)
                || to == from
                || !configured.contains(to)
                || notification.destinations.contains(to)
            {
                return Err(invalid());
            }
            // The fallback must be able to represent this notification:
            // an incompatible explicit mapping is rejected here, before
            // admission, never silently dropped later.
            let mut clone = notification.clone();
            clone.destinations = vec![to.clone()];
            if dispatcher.preflight(&clone).is_err() {
                let message = error_response(
                    422,
                    "validation_failed",
                    "failover destination cannot represent any supplied format",
                    Some("failover".to_owned()),
                    Some(from.clone()),
                );
                return Err(message);
            }
            if !actor.allows_destination(to) {
                audit.emit(&AuditEvent::DestinationNotAllowed {
                    application_id: actor.application_id().to_owned(),
                    destination: to.clone(),
                });
                return Err(forbidden_response());
            }
        }
    }

    Ok(failover)
}

/// Authentication + authorization + enablement gate for async
/// scheduling, run before any body is read.
fn async_gate(
    auth: &AuthConfig,
    audit: &AuditSinkHandle,
    runtime: &DurableRuntimeHandle,
    request: &AxumRequest,
) -> Result<(Actor, std::sync::Arc<DurableRuntime>), Response> {
    let actor = authenticate(auth, audit, request)?;
    require_scope(audit, &actor, Scope::Send)?;
    require_named_application(auth, audit, &actor)?;
    let Some(runtime) = runtime.runtime().cloned() else {
        return Err(durable_disabled_response());
    };
    if !runtime.storage.async_enabled {
        return Err(error_response(
            503,
            "async_disabled",
            "async scheduling is not enabled",
            None,
            None,
        ));
    }

    Ok((actor, runtime))
}

/// Parses the scheduling wrapper, strictly parses the embedded
/// notification, and enforces the actor destination allowlist.
fn parse_async_schedule(
    content: &[u8],
    actor: &Actor,
    audit: &AuditSinkHandle,
    configured: &HashSet<String>,
) -> Result<(AsyncScheduleRequest, Notification), Response> {
    let wrapper: AsyncScheduleRequest = match serde_json::from_slice(content) {
        Ok(wrapper) => wrapper,
        Err(_) => {
            return Err(error_response(
                400,
                "invalid_json",
                "request body is not valid JSON for a scheduling request",
                None,
                None,
            ));
        }
    };
    let notification_raw = wrapper.notification.get().as_bytes();
    let notification = match parse_notification(notification_raw, configured) {
        Ok(notification) => notification,
        Err(issue) => {
            return Err(error_response(
                issue.http_status,
                issue.code,
                &issue.message,
                issue.field,
                issue.destination,
            ));
        }
    };
    for destination in &notification.destinations {
        if !actor.allows_destination(destination) {
            audit.emit(&AuditEvent::DestinationNotAllowed {
                application_id: actor.application_id().to_owned(),
                destination: destination.clone(),
            });
            return Err(forbidden_response());
        }
    }

    Ok((wrapper, notification))
}

/// Schedules an encrypted-at-rest notification job. See the module
/// docs for the authorization and enablement rules. Success is `202`
/// with the admitted (not yet dispatched) notification.
pub async fn create_async(
    dispatcher: Inject<Dispatcher>,
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    runtime: Inject<DurableRuntimeHandle>,
    request: AxumRequest,
) -> Response {
    let (actor, runtime) = match async_gate(&auth, &audit, &runtime, &request) {
        Ok(value) => value,
        Err(response) => return response,
    };

    let content = match read_json_body(request).await {
        Ok(content) => content,
        Err(response) => return response,
    };
    let configured = dispatcher.destination_names();
    let (wrapper, notification) = match parse_async_schedule(&content, &actor, &audit, &configured)
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    let notification_raw = wrapper.notification.get().as_bytes();

    let failover = match validate_async_failover(
        &actor,
        &audit,
        &runtime,
        &dispatcher,
        &notification,
        &configured,
        wrapper.failover.filter(|map| !map.is_empty()),
    ) {
        Ok(failover) => failover,
        Err(response) => return response,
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

    match runtime
        .schedule_async(crate::durable::coordinator::ScheduleAsyncRequest {
            actor: &actor,
            notification: &notification,
            plan: &plan,
            canonical_request: &content,
            idempotency_key: wrapper.idempotency_key,
            notification_raw,
            scheduled_at_ms: wrapper.scheduled_at_ms,
            expires_at_ms: wrapper.expires_at_ms,
            failover_overrides: failover.as_ref(),
        })
        .await
    {
        Ok(outcome) => (
            StatusCode::ACCEPTED,
            Json(AsyncAcceptedBody {
                notification_id: outcome.notification_id,
                status: outcome.status.as_str().to_owned(),
                mode: outcome.mode.as_str().to_owned(),
                scheduled_at_ms: outcome.scheduled_at_ms,
                expires_at_ms: outcome.expires_at_ms,
                deliveries: outcome
                    .deliveries
                    .iter()
                    .map(|delivery| DeliveryDto {
                        delivery_id: delivery.id.clone(),
                        destination: delivery.destination.clone(),
                        planned_destination: delivery.planned_destination.clone(),
                        driver_kind: delivery.driver_kind.clone(),
                        selected_format: delivery.selected_format.clone(),
                        status: delivery.status.as_str().to_owned(),
                    })
                    .collect(),
            }),
        )
            .into_response(),
        Err(error) => ledger_error_response(&error),
    }
}

#[derive(Debug, Serialize)]
struct NotificationDto {
    id: String,
    app_id: String,
    mode: String,
    status: String,
    severity: Option<String>,
    destination_count: usize,
    created_at_ms: i64,
    updated_at_ms: i64,
    completed_at_ms: Option<i64>,
    scheduled_at_ms: Option<i64>,
    expires_at_ms: Option<i64>,
    has_payload: bool,
}

#[derive(Debug, Serialize)]
struct StatusBody {
    notification: NotificationDto,
    deliveries: Vec<DeliveryRecord>,
    attempts: Vec<vaelsend_ledger::AttemptRecord>,
}

fn not_found_response() -> Response {
    error_response(404, "not_found", "notification not found", None, None)
}

fn path_notification_id(request: &AxumRequest) -> Option<String> {
    let mut segments = request.uri().path().trim_matches('/').split('/');
    match (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) {
        (Some("v1"), Some("notifications"), Some(id), None) if !id.is_empty() => {
            Some(id.to_owned())
        }
        _ => None,
    }
}

/// `GET /v1/notifications/{id}` — own-notification status lookup with
/// ordered deliveries and attempts. Requires `history` scope.
pub async fn get_status(
    auth: Inject<AuthConfig>,
    audit: Inject<AuditSinkHandle>,
    runtime: Inject<DurableRuntimeHandle>,
    request: AxumRequest,
) -> Response {
    let actor = match authenticate(&auth, &audit, &request) {
        Ok(actor) => actor,
        Err(response) => return response,
    };
    if let Err(response) = require_scope(&audit, &actor, Scope::History) {
        return response;
    }
    let Some(runtime) = runtime.runtime().cloned() else {
        return durable_disabled_response();
    };
    let Some(id) = path_notification_id(&request) else {
        return not_found_response();
    };
    // One consistent snapshot (single ledger transaction): a worker
    // committing concurrently cannot tear notification/deliveries/
    // attempts across different points in time.
    let (notification, outcome, attempts) =
        match runtime.ledger().get_notification_snapshot(&id).await {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return not_found_response(),
            Err(error) => return ledger_error_response(&error),
        };
    // Actor-scoped: another application's notification is
    // indistinguishable from a missing one.
    if notification.app_id != actor.application_id() {
        return not_found_response();
    }
    (
        StatusCode::OK,
        Json(StatusBody {
            notification: NotificationDto {
                id: notification.id,
                app_id: notification.app_id,
                mode: notification.mode.as_str().to_owned(),
                status: notification.status.as_str().to_owned(),
                severity: notification.severity,
                destination_count: notification.destination_count,
                created_at_ms: notification.created_at_ms,
                updated_at_ms: notification.updated_at_ms,
                completed_at_ms: notification.completed_at_ms,
                scheduled_at_ms: notification.scheduled_at_ms,
                expires_at_ms: notification.expires_at_ms,
                has_payload: notification.has_payload,
            },
            deliveries: outcome.deliveries,
            attempts,
        }),
    )
        .into_response()
}
