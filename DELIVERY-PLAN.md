# VaelSend delivery and reporting plan

Proposed milestones, not current API guarantees. Keep the synchronous loopback
endpoint and its ordered results. Review wire changes before implementation.

## 1. Record what was sent

After strict validation, freeze the destination order and selected formats.
Use a Laravel coordinator and a separate persistence adapter. Verify transaction
support in `neotales-dbapi` and version migrations with `neotales-migration`.
Reserve the notification, deliveries, optional idempotency key and rate capacity
atomically. Fail closed before dispatch if storage is unavailable.

Record attempt intent before network I/O and each result independently afterward.
Never hold transactions across network calls. An interrupted attempt is unknown,
not safe to replay. Keep notification ID, destination alias, driver, configuration
revision, format, safe outcome, timestamps and provider IDs, not raw requests,
provider responses, recipient addresses, URLs or credentials.

Test storage failure, crash recovery, concurrent identical keys, conflicting
reuse and partial provider failure. A repeated key within its retention window
must never start a second dispatch. Use a keyed fingerprint of the request.

## 2. Reconcile and report

Distinguish attempts, provider acceptance, confirmed delivery and later events.
Deduplicate events by account and provider event ID; reconcile late, unmatched
and out-of-order events without discarding contradictory evidence. Keep provider
account totals separate from traffic correlated to VaelSend. Never add the two.

Start with SendGrid and Resend. Verify API availability, plan restrictions and
history windows per account. Checkpoint bounded incremental imports; isolate their
quota from delivery. Require verified signatures and replay protection before
enabling callbacks. Do not expose the loopback relay.

Authenticated views: searchable notification timeline, provider volume and
rejections by reason, suppressions, quotas and import health. Show source, time
range, last successful sync and gaps. Distinguish unavailable from zero.

Provider constraints from documentation (2026-12-17; verify at onboarding):

- SendGrid: [aggregate stats](https://www.twilio.com/docs/sendgrid/api-reference/stats/retrieve-global-email-statistics)
  are distinct from [paid Activity API access](https://www.twilio.com/docs/sendgrid/for-developers/sending-email/getting-started-email-activity-api).
  Read endpoint-specific rate headers. Deduplicate batched events by `sg_event_id`.
  Keep temporary blocks distinct from lasting suppressions.
- Resend: [metrics](https://resend.com/docs/api-reference/emails/get-metrics)
  can lag 15 minutes. Standard retention is 30 days. Polling a message gives
  `last_event`, not a timeline. Deduplicate signed events by `svix-id`.
  The [default team budget](https://resend.com/docs/api-reference/rate-limit)
  is 10 requests per second across keys; give sends priority over imports.

## 3. Control load and retries

Charge by destination against global, shared provider account and destination
budgets. Reject an over-budget batch before sending, with a retry delay. Bound
concurrency separately. Keep automatic retries disabled. A future opt-in worker
must respect provider retry delays, bounded backoff with jitter and expiry,
never resend accepted siblings and reconcile ambiguous outcomes first.

## 4. Retention and secrets

Default to metadata only. If replay requires content, encrypt it separately and
expire it early. Archive only completed records after reconciliation; verify
integrity and restoration before pruning. Test purge across live data, archives
and restored backups. Set retention windows by operator policy.

Prefer VaelKeep (formerly VaelGuard) references after verifying its interface.
Offer explicit operator-managed local references for standalone deployments.
Resolve all required references before dispatch, including webhook URLs. Never
fall back silently or store resolved values in history, logs or archives.
