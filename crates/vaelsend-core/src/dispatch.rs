//! Bounded fan-out dispatch to configured destinations.
//!
//! One batch makes at most one delivery attempt per destination — there is
//! no automatic retry, so a caller retrying a whole batch may duplicate
//! deliveries that actually succeeded (see the server README). Sends run
//! with bounded concurrency, but results are always returned in the
//! caller's destination order.
//!
//! Before any send, [`Dispatcher::preflight`] selects a format per
//! destination from each driver's deterministic preference list
//! (first preferred format the notification supplies and the driver can
//! represent without loss; `text` last). If any destination cannot
//! represent any supplied format, the whole batch is rejected before a
//! single request is made.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::config::{DeliveryConfig, DestinationConfig, validate_destinations};
use crate::driver::{DriverKind, NotificationDriver, default_drivers};
use crate::notification::{Notification, NotificationFormat};

/// Outcome of one destination delivery within a completed batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeliveryStatus {
    /// The destination answered a 2xx status.
    Accepted,
    /// The destination answered a non-2xx status (redirects included:
    /// they are never followed).
    Rejected,
    /// No usable answer arrived (timeout or transport failure), so the
    /// destination may or may not have received the notification.
    Unknown,
}

impl DeliveryStatus {
    /// Returns the lowercase wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Unknown => "unknown",
        }
    }
}

/// Per-destination result in a batch response, in request order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DestinationResult {
    /// The destination name from the request.
    pub destination: String,
    /// The configured driver kind (`webhook`, `slack`, `teams`, `discord`).
    pub kind: String,
    /// Delivery outcome.
    pub status: DeliveryStatus,
    /// Format selected for this destination (`webhook`, `message`,
    /// `card`, `markdown`, or the legacy `text` fallback).
    pub selected_format: String,
    /// HTTP status returned by the destination, when one was received.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// Stable failure code for `unknown` results (`timeout` or
    /// `transport`); never contains URLs, headers, or response bodies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<&'static str>,
}

/// One delivery result plus side-channel response metadata that is
/// deliberately **not** part of the wire/result JSON: the provider's
/// `Retry-After` hint in milliseconds, when the destination sent a
/// parseable one. Returned only by [`Dispatcher::send_batch_detailed`];
/// [`Dispatcher::send_batch`] projects these to plain
/// [`DestinationResult`]s, so existing callers and JSON are unchanged.
/// The value is captured from response headers only — response bodies
/// are never read — and is saturated (never wrapped) on overflow;
/// downstream policy decides how long a delay is acceptable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchOutcome {
    /// The per-destination result (identical to what `send_batch`
    /// returns for this destination).
    pub result: DestinationResult,
    /// Provider `Retry-After` delay in milliseconds, when a valid
    /// delta-seconds or HTTP-date value was received.
    pub retry_after_ms: Option<i64>,
}

/// Current Unix epoch seconds (0 before the epoch).
fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Parses a `Retry-After` header value into a delay in milliseconds
/// relative to `now_epoch_secs`. Accepts delta-seconds (digits only)
/// and IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) only; anything
/// else (including obsolete RFC 850/asctime formats, negative or
/// fractional deltas) is ignored (`None`). Dates in the past yield
/// `Some(0)`. Overlong deltas saturate to `i64::MAX` rather than
/// wrapping, so callers can bound them safely downstream. The header
/// value is never echoed anywhere.
#[must_use]
pub fn parse_retry_after_ms(value: &str, now_epoch_secs: i64) -> Option<i64> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        // Delta-seconds. Digit strings that overflow u64 saturate.
        let seconds: i64 = value
            .parse::<u64>()
            .map_or(i64::MAX, |secs| i64::try_from(secs).unwrap_or(i64::MAX));
        return Some(seconds.saturating_mul(1_000));
    }
    let target = parse_imf_fixdate_epoch_secs(value)?;
    Some(
        target
            .saturating_sub(now_epoch_secs)
            .max(0)
            .saturating_mul(1_000),
    )
}

/// Builds the static request headers for a destination, or `None` if
/// any configured header name/value fails to parse.
fn build_request_headers(destination: &DestinationConfig) -> Option<HeaderMap> {
    let mut headers = HeaderMap::new();
    for (header_name, value) in destination.headers() {
        let parsed_name = HeaderName::from_bytes(header_name.as_bytes()).ok()?;
        let parsed_value = HeaderValue::from_str(value).ok()?;
        headers.insert(parsed_name, parsed_value);
    }
    Some(headers)
}

/// Captures a parsed `Retry-After` hint from response headers only.
/// The response body is never read, so nothing downstream (URLs,
/// bodies, header values) can leak through this path.
fn capture_retry_after_ms(response: &reqwest::Response) -> Option<i64> {
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| parse_retry_after_ms(value, now_epoch_secs()))
}

/// Parses an IMF-fixdate (`Wed, 01 Jan 2025 00:00:00 GMT`) to epoch
/// seconds. The weekday name is token-validated but not cross-checked
/// against the date (matching common parser behaviour).
fn parse_imf_fixdate_epoch_secs(value: &str) -> Option<i64> {
    let mut parts = value.split_whitespace();
    let weekday = parts.next()?;
    if !(weekday.ends_with(',') && weekday.len() == 4) {
        return None;
    }
    match &weekday[..3] {
        "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun" => {}
        _ => return None,
    }
    let day: i64 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    if parts.next() != Some("GMT") || parts.next().is_some() {
        return None;
    }
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some()
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..60).contains(&second)
    {
        return None;
    }
    if !(1..=31).contains(&day) || year < 1970 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ][usize::try_from(month - 1).ok()?];
    if day > days_in_month {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days.saturating_mul(86_400) + hour * 3_600 + minute * 60 + second)
}

/// Days since 1970-01-01 for a proleptic Gregorian date
/// (Howard Hinnant's days-from-civil algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let shifted_month = (month + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// A destination that cannot represent any supplied format. The caller
/// (HTTP handler) turns the first such destination, in request order,
/// into a `422 incompatible_destination` response before any send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompatibleDestination {
    /// The first destination (in request order) with no usable format.
    pub destination: String,
    /// That destination's driver kind, when it is configured.
    pub kind: String,
    /// Formats the notification supplied, in canonical order.
    pub available_formats: Vec<String>,
    /// Formats the destination's driver supports, in preference order.
    pub supported_formats: Vec<String>,
}

/// Opaque result of a successful [`Dispatcher::preflight`]: the format
/// selected for every destination, in request order.
///
/// A plan is the *only* way to dispatch: [`Dispatcher::send_batch`]
/// requires one, verifying it still matches the notification (same
/// destinations, every planned format representable) before sending, so
/// an incompatible batch can never partially dispatch through the public
/// API — with or without a plan built for a different notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchPlan {
    destinations: Vec<String>,
    selections: HashMap<String, NotificationFormat>,
}

impl DispatchPlan {
    /// Returns the planned format for `destination`, if any.
    #[must_use]
    pub fn selected_format(&self, destination: &str) -> Option<NotificationFormat> {
        self.selections.get(destination).copied()
    }

    /// Returns the destinations this plan covers, in request order.
    #[must_use]
    pub fn destinations(&self) -> &[String] {
        &self.destinations
    }
}

/// Failure to build a dispatcher. Messages are static and secret-free.
#[derive(Debug)]
pub struct DispatchError {
    message: &'static str,
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for DispatchError {}

struct Inner {
    client: reqwest::Client,
    destinations: HashMap<String, DestinationConfig>,
    drivers: HashMap<DriverKind, Arc<dyn NotificationDriver>>,
    semaphore: Arc<Semaphore>,
}

/// Sends validated notifications to preconfigured destinations.
///
/// The HTTP client never follows redirects and never retries: every batch
/// performs at most one request per destination.
#[derive(Clone)]
pub struct Dispatcher {
    inner: Arc<Inner>,
}

impl fmt::Debug for Dispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dispatcher")
            .field("destinations", &self.inner.destinations.len())
            .finish_non_exhaustive()
    }
}

/// Selects the format for one destination: the first entry of the
/// driver's preference list that the notification supplies and the
/// driver can represent without loss. `None` means incompatible.
#[must_use]
pub fn select_format(
    driver: &dyn NotificationDriver,
    notification: &Notification,
) -> Option<NotificationFormat> {
    driver
        .supported_formats()
        .iter()
        .copied()
        .find(|format| driver.can_represent(notification, *format))
}

impl Dispatcher {
    /// Builds a dispatcher with the built-in drivers.
    pub fn new(
        destinations: Vec<DestinationConfig>,
        delivery: &DeliveryConfig,
    ) -> Result<Self, DispatchError> {
        Self::with_drivers(destinations, delivery, default_drivers())
    }

    /// Builds a dispatcher with caller-provided drivers (pluggability
    /// point for tests and future kinds). Kinds without a registered
    /// driver report `unknown` with `error_code: "no_driver"`, and fail
    /// preflight as incompatible.
    pub fn with_drivers(
        destinations: Vec<DestinationConfig>,
        delivery: &DeliveryConfig,
        drivers: Vec<(DriverKind, Arc<dyn NotificationDriver>)>,
    ) -> Result<Self, DispatchError> {
        validate_destinations(&destinations).map_err(|_| DispatchError {
            message: "invalid destination configuration",
        })?;
        let timeout = Duration::from_millis(u64::from(delivery.timeout_ms()));
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            // Explicitly disable reqwest's implicit protocol-nack
            // retries: one batch makes at most one attempt per
            // destination, so callers never get duplicate deliveries
            // from a transport-level retry they did not ask for.
            .retry(reqwest::retry::never())
            .timeout(timeout)
            .connect_timeout(timeout)
            .user_agent("vaelsend/0.1")
            .build()
            .map_err(|_| DispatchError {
                message: "could not build HTTP client",
            })?;
        let destinations = destinations
            .into_iter()
            .map(|d| (d.name().to_owned(), d))
            .collect();
        Ok(Self {
            inner: Arc::new(Inner {
                client,
                destinations,
                drivers: drivers.into_iter().collect(),
                semaphore: Arc::new(Semaphore::new(delivery.max_concurrency())),
            }),
        })
    }

    /// Returns the set of configured destination names (for request
    /// validation before any send).
    #[must_use]
    pub fn destination_names(&self) -> HashSet<String> {
        self.inner.destinations.keys().cloned().collect()
    }

    /// Selects a format for every destination in `notification`, in
    /// request order, without sending anything.
    ///
    /// On success returns an opaque [`DispatchPlan`] that
    /// [`Self::send_batch`] requires; on failure returns the first
    /// incompatible destination. An incompatible notification can
    /// therefore never reach dispatch through the public API.
    pub fn preflight(
        &self,
        notification: &Notification,
    ) -> Result<DispatchPlan, IncompatibleDestination> {
        let available: Vec<String> = notification
            .available_formats()
            .iter()
            .map(|f| f.as_str().to_owned())
            .collect();
        let mut selected = HashMap::new();
        for name in &notification.destinations {
            let (kind, supported, format) = match self.inner.destinations.get(name) {
                Some(destination) => {
                    let kind = destination.kind();
                    match self.inner.drivers.get(&kind) {
                        Some(driver) => {
                            let supported: Vec<String> = driver
                                .supported_formats()
                                .iter()
                                .map(|f| f.as_str().to_owned())
                                .collect();
                            (
                                kind.as_str().to_owned(),
                                supported,
                                select_format(driver.as_ref(), notification),
                            )
                        }
                        None => (kind.as_str().to_owned(), Vec::new(), None),
                    }
                }
                None => (String::new(), Vec::new(), None),
            };
            match format {
                Some(format) => {
                    selected.insert(name.clone(), format);
                }
                None => {
                    return Err(IncompatibleDestination {
                        destination: name.clone(),
                        kind,
                        available_formats: available,
                        supported_formats: supported,
                    });
                }
            }
        }
        Ok(DispatchPlan {
            destinations: notification.destinations.clone(),
            selections: selected,
        })
    }

    /// Whether `plan` still authorizes sending `notification`: same
    /// destinations in the same order, every destination configured
    /// with a driver, and every planned format representable for this
    /// notification. Checked for the whole batch before any send.
    fn plan_authorizes(&self, notification: &Notification, plan: &DispatchPlan) -> bool {
        plan.destinations == notification.destinations
            && notification.destinations.iter().all(|name| {
                let Some(destination) = self.inner.destinations.get(name) else {
                    return false;
                };
                let Some(driver) = self.inner.drivers.get(&destination.kind()) else {
                    return false;
                };
                let Some(format) = plan.selected_format(name) else {
                    return false;
                };
                driver.can_represent(notification, format)
            })
    }

    fn incompatible_result(&self, name: &str) -> DestinationResult {
        DestinationResult {
            destination: name.to_owned(),
            kind: self
                .inner
                .destinations
                .get(name)
                .map_or_else(String::new, |d| d.kind().as_str().to_owned()),
            status: DeliveryStatus::Unknown,
            selected_format: "none".to_owned(),
            http_status: None,
            error_code: Some("incompatible"),
        }
    }

    /// Makes at most one delivery attempt per destination, using the
    /// formats from `plan`. No delivery is guaranteed.
    ///
    /// `plan` must come from [`Self::preflight`] for this notification
    /// (see [`crate::parse_notification`] for request validation). The
    /// plan is re-verified for the whole batch before anything is sent;
    /// a mismatched or incompatible plan yields per-destination
    /// `unknown`/`incompatible` results and zero sends. Concurrency is
    /// bounded by the delivery config; result order matches
    /// `notification.destinations` regardless of completion order, and
    /// every result reports its `selected_format`.
    #[must_use]
    pub async fn send_batch(
        &self,
        notification: &Notification,
        plan: &DispatchPlan,
    ) -> Vec<DestinationResult> {
        self.send_batch_detailed(notification, plan)
            .await
            .into_iter()
            .map(|outcome| outcome.result)
            .collect()
    }

    /// Like [`Self::send_batch`], but also surfaces each destination's
    /// parsed `Retry-After` hint (milliseconds) captured from response
    /// headers. Results and ordering are identical; the hint is
    /// side-channel metadata for retry schedulers and never appears in
    /// `DestinationResult` JSON. No automatic retry is performed.
    #[must_use]
    pub async fn send_batch_detailed(
        &self,
        notification: &Notification,
        plan: &DispatchPlan,
    ) -> Vec<DispatchOutcome> {
        if !self.plan_authorizes(notification, plan) {
            return notification
                .destinations
                .iter()
                .map(|name| DispatchOutcome {
                    result: self.incompatible_result(name),
                    retry_after_ms: None,
                })
                .collect();
        }
        let mut handles = Vec::with_capacity(notification.destinations.len());
        for name in &notification.destinations {
            let dispatcher = self.clone();
            let notification = notification.clone();
            let name = name.clone();
            let format = plan
                .selected_format(&name)
                .unwrap_or(NotificationFormat::Text);
            handles.push(tokio::spawn(async move {
                dispatcher.send_one(&notification, &name, format).await
            }));
        }
        let mut results = Vec::with_capacity(handles.len());
        for (handle, name) in handles.into_iter().zip(notification.destinations.iter()) {
            results.push(handle.await.unwrap_or_else(|_| {
                DispatchOutcome {
                    retry_after_ms: None,
                    result: DestinationResult {
                        destination: name.clone(),
                        kind: self
                            .inner
                            .destinations
                            .get(name)
                            .map_or_else(String::new, |d| d.kind().as_str().to_owned()),
                        status: DeliveryStatus::Unknown,
                        selected_format: "none".to_owned(),
                        http_status: None,
                        error_code: Some("transport"),
                    },
                }
            }));
        }
        results
    }

    async fn send_one(
        &self,
        notification: &Notification,
        name: &str,
        format: NotificationFormat,
    ) -> DispatchOutcome {
        let destination = match self.inner.destinations.get(name) {
            Some(destination) => destination.clone(),
            None => {
                return DispatchOutcome {
                    retry_after_ms: None,
                    result: DestinationResult {
                        destination: name.to_owned(),
                        kind: String::new(),
                        status: DeliveryStatus::Unknown,
                        selected_format: "none".to_owned(),
                        http_status: None,
                        error_code: Some("no_driver"),
                    },
                };
            }
        };
        let kind = destination.kind();
        let driver = match self.inner.drivers.get(&kind) {
            Some(driver) => driver.clone(),
            None => {
                return DispatchOutcome {
                    retry_after_ms: None,
                    result: DestinationResult {
                        destination: name.to_owned(),
                        kind: kind.as_str().to_owned(),
                        status: DeliveryStatus::Unknown,
                        selected_format: "none".to_owned(),
                        http_status: None,
                        error_code: Some("no_driver"),
                    },
                };
            }
        };
        let mut result = DestinationResult {
            destination: name.to_owned(),
            kind: kind.as_str().to_owned(),
            status: DeliveryStatus::Unknown,
            selected_format: format.as_str().to_owned(),
            http_status: None,
            error_code: Some("transport"),
        };

        let Ok(permit) = self.inner.semaphore.clone().acquire_owned().await else {
            return DispatchOutcome {
                result,
                retry_after_ms: None,
            };
        };
        let payload = driver.payload(notification, format);

        let Some(headers) = build_request_headers(&destination) else {
            return DispatchOutcome {
                result,
                retry_after_ms: None,
            };
        };

        let mut captured_retry_after_ms: Option<i64> = None;
        match self
            .inner
            .client
            .post(destination.url().clone())
            .headers(headers)
            .json(&payload)
            .send()
            .await
        {
            Ok(response) => {
                captured_retry_after_ms = capture_retry_after_ms(&response);
                let status = response.status().as_u16();
                result.http_status = Some(status);
                result.error_code = None;
                result.status = if response.status().is_success() {
                    DeliveryStatus::Accepted
                } else {
                    DeliveryStatus::Rejected
                };
            }
            Err(error) if error.is_timeout() => {
                result.error_code = Some("timeout");
            }
            Err(_) => {
                result.error_code = Some("transport");
            }
        }
        drop(permit);
        DispatchOutcome {
            result,
            retry_after_ms: captured_retry_after_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;
    use crate::config::DestinationConfig;
    use crate::notification::Severity;

    #[test]
    fn status_wire_values() {
        assert_eq!(DeliveryStatus::Accepted.as_str(), "accepted");
        assert_eq!(DeliveryStatus::Rejected.as_str(), "rejected");
        assert_eq!(DeliveryStatus::Unknown.as_str(), "unknown");
        let v = serde_json::to_value(DestinationResult {
            destination: "d".to_owned(),
            kind: "webhook".to_owned(),
            status: DeliveryStatus::Accepted,
            selected_format: "text".to_owned(),
            http_status: Some(200),
            error_code: None,
        })
        .unwrap();
        assert_eq!(v["status"], "accepted");
        assert_eq!(v["selected_format"], "text");
        assert!(v.get("error_code").is_none());
    }

    #[test]
    fn retry_after_parses_delta_seconds_safely() {
        let now = 1_735_689_600; // 2025-01-01T00:00:00Z
        assert_eq!(parse_retry_after_ms("120", now), Some(120_000));
        assert_eq!(parse_retry_after_ms(" 45 ", now), Some(45_000));
        assert_eq!(parse_retry_after_ms("0", now), Some(0));
        assert_eq!(parse_retry_after_ms("-5", now), None);
        assert_eq!(parse_retry_after_ms("1.5", now), None);
        assert_eq!(parse_retry_after_ms("", now), None);
        assert_eq!(parse_retry_after_ms("soon", now), None);
        // Overflow saturates instead of wrapping to a small/negative delay.
        assert_eq!(
            parse_retry_after_ms("99999999999999999999999", now),
            Some(i64::MAX)
        );
    }

    #[test]
    fn retry_after_parses_http_dates() {
        let now = 1_735_689_600; // 2025-01-01T00:00:00Z
        assert_eq!(
            parse_retry_after_ms("Wed, 01 Jan 2025 00:01:00 GMT", now),
            Some(60_000)
        );
        assert_eq!(
            parse_retry_after_ms("Wed, 01 Jan 2025 00:00:30 GMT", now),
            Some(30_000)
        );
        // Past dates clamp to zero, never negative.
        assert_eq!(
            parse_retry_after_ms("Tue, 31 Dec 2024 23:59:00 GMT", now),
            Some(0)
        );
        // Obsolete formats and malformed values are ignored.
        assert_eq!(
            parse_retry_after_ms("Wednesday, 01-Jan-25 00:00:00 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after_ms("Wed, 01 Foo 2025 00:00:00 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after_ms("Wed, 32 Jan 2025 00:00:00 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after_ms("Wed, 30 Feb 2025 00:00:00 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after_ms("Wed, 01 Jan 2025 25:00:00 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after_ms("Wed, 01 Jan 2025 00:00:00 UTC", now),
            None
        );
        assert_eq!(
            parse_retry_after_ms("Xyz, 01 Jan 2025 00:00:00 GMT", now),
            None
        );
    }

    #[test]
    fn dispatcher_rejects_empty_destinations() {
        assert!(Dispatcher::new(vec![], &DeliveryConfig::default()).is_err());
    }

    fn dest(name: &str, kind: &str) -> DestinationConfig {
        DestinationConfig::new(name, kind, "http://127.0.0.1:9/hook", BTreeMap::new()).unwrap()
    }

    fn html_only() -> Notification {
        Notification {
            title: None,
            body: None,
            severity: Severity::Info,
            tags: vec![],
            destinations: vec!["s".to_owned()],
            markdown: None,
            html: Some("<p>hi</p>".to_owned()),
            card: None,
            message: None,
            email: None,
            push: None,
            webhook_payload: None,
        }
    }

    #[tokio::test]
    async fn preflight_rejects_unsupported_formats_per_destination() {
        let dispatcher =
            Dispatcher::new(vec![dest("s", "slack")], &DeliveryConfig::default()).unwrap();
        let err = dispatcher.preflight(&html_only()).unwrap_err();
        assert_eq!(err.destination, "s");
        assert_eq!(err.kind, "slack");
        assert_eq!(err.available_formats, vec!["html"]);
        assert_eq!(
            err.supported_formats,
            vec!["message", "card", "markdown", "text"]
        );

        let mut mixed = html_only();
        mixed.destinations = vec!["w".to_owned()];
        mixed.webhook_payload = Some(json!({"a": 1}));
        let webhook_dispatcher =
            Dispatcher::new(vec![dest("w", "webhook")], &DeliveryConfig::default()).unwrap();
        let plan = webhook_dispatcher.preflight(&mixed).unwrap();
        assert_eq!(plan.selected_format("w"), Some(NotificationFormat::Webhook));
        assert_eq!(plan.destinations(), ["w"]);
    }
}
