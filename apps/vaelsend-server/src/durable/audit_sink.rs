//! Durable [`AuditSink`]: persists server [`AuditEvent`]s into the
//! ledger's append-only audit log.
//!
//! `AuditSink::emit` is synchronous, while ledger writes are async, so
//! this sink owns a single background writer task fed by an unbounded
//! channel: events are enqueued in order and appended sequentially.
//! Enqueue-only emission means request handling never blocks on SQLite
//! and never holds a database transaction across the sink. If the
//! writer cannot append (ledger closed/unavailable), the event is
//! dropped after a secret-free `tracing` warning naming only the ledger
//! error code — the HTTP path is never failed by auditing.
//!
//! Construction spawns the writer task and therefore must happen inside
//! a Tokio runtime (the server binary and tests both run in one).

use std::sync::Arc;

use serde_json::json;
use tokio::sync::mpsc;
use vaelsend_ledger::Ledger;

use crate::audit::{AuditEvent, AuditSink};

/// Queue bound signalling writer-task shutdown is unnecessary: the
/// channel is unbounded because audit volume is bounded by request rate
/// and the writer drains continuously; producers never block.
const QUEUE_HINT: usize = 1024;

/// An [`AuditSink`] that durably appends events to a [`Ledger`].
pub struct DurableAuditSink {
    sender: mpsc::UnboundedSender<AuditEvent>,
}

impl DurableAuditSink {
    /// Creates the sink and spawns its writer task for `ledger`.
    /// Must be called within a Tokio runtime.
    #[must_use]
    pub fn new(ledger: Arc<Ledger>) -> Self {
        let (sender, mut receiver) = mpsc::unbounded_channel::<AuditEvent>();
        tokio::spawn(async move {
            while let Some(event) = receiver.recv().await {
                let (event_type, actor, metadata) = map_event(&event);
                if let Err(error) = ledger
                    .append_audit_event(&actor, &event_type, None, metadata)
                    .await
                {
                    tracing::warn!(
                        error_code = error.code(),
                        queued_hint = QUEUE_HINT,
                        "durable audit sink could not persist an event; dropping it"
                    );
                }
            }
        });
        Self { sender }
    }

    /// Returns this sink as a shared [`AuditSink`] for
    /// `build_application_with_audit`-style wiring.
    #[must_use]
    pub fn as_arc(self: &Arc<Self>) -> Arc<dyn AuditSink> {
        let cloned: Arc<Self> = Arc::clone(self);
        cloned
    }
}

impl AuditSink for DurableAuditSink {
    fn emit(&self, event: &AuditEvent) {
        // Never panic and never block the emitter: a closed channel
        // (writer task gone at shutdown) simply drops the event.
        let _ = self.sender.send(event.clone());
    }
}

/// Maps a server audit event to the ledger's `(event_type, actor,
/// metadata)` triple. Metadata keys are fixed and safe (ids, roles,
/// scopes, categories, destination names, expiries) — no secrets, paths,
/// URLs, or bodies, matching the ledger audit guardrails.
fn map_event(event: &AuditEvent) -> (String, String, serde_json::Value) {
    match event {
        AuditEvent::CredentialLoaded {
            application_id,
            credential_index,
            expires_at_unix,
        } => (
            "credential_loaded".to_owned(),
            application_id.clone(),
            json!({
                "credential_index": credential_index,
                "expires_at_unix": expires_at_unix,
            }),
        ),
        AuditEvent::CredentialExpired {
            application_id,
            credential_index,
            expires_at_unix,
        } => (
            "credential_expired".to_owned(),
            application_id.clone(),
            json!({
                "credential_index": credential_index,
                "expires_at_unix": expires_at_unix,
            }),
        ),
        AuditEvent::CredentialRevoked {
            application_id,
            credential_index,
        } => (
            "credential_revoked".to_owned(),
            application_id.clone(),
            json!({"credential_index": credential_index}),
        ),
        AuditEvent::AuthenticationSucceeded {
            application_id,
            role,
            scopes,
        } => (
            "authentication_succeeded".to_owned(),
            application_id.clone(),
            json!({
                "role": role.as_str(),
                "scopes": scopes.iter().map(|scope| scope.as_str()).collect::<Vec<_>>(),
            }),
        ),
        AuditEvent::AuthenticationFailed { reason } => (
            "authentication_failed".to_owned(),
            "system".to_owned(),
            json!({"reason": reason.as_str()}),
        ),
        AuditEvent::AuthorizationDenied {
            application_id,
            role,
            required_scope,
        } => (
            "authorization_denied".to_owned(),
            application_id.clone(),
            json!({
                "role": role.as_str(),
                "required_scope": required_scope.as_str(),
            }),
        ),
        AuditEvent::DestinationNotAllowed {
            application_id,
            destination,
        } => (
            "destination_not_allowed".to_owned(),
            application_id.clone(),
            json!({"destination": destination}),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthenticationFailure, Role, Scope};

    #[test]
    fn events_map_to_safe_ledger_shapes() {
        let (kind, actor, metadata) = map_event(&AuditEvent::AuthenticationFailed {
            reason: AuthenticationFailure::ExpiredCredential,
        });
        assert_eq!(kind, "authentication_failed");
        assert_eq!(actor, "system");
        assert_eq!(metadata["reason"], "expired_credential");

        let (kind, actor, metadata) = map_event(&AuditEvent::AuthenticationSucceeded {
            application_id: "app-1".to_owned(),
            role: Role::Operator,
            scopes: vec![Scope::Send, Scope::History],
        });
        assert_eq!(kind, "authentication_succeeded");
        assert_eq!(actor, "app-1");
        assert_eq!(metadata["role"], "operator");
        assert_eq!(metadata["scopes"], json!(["send", "history"]));
    }
}
