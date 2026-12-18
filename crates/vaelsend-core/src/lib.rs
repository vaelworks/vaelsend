//! `vaelsend-core` — transport-independent `VaelSend` domain logic.
//!
//! Strict notification validation (paired text fallback plus typed
//! variants), operator destination configuration, pluggable per-kind
//! payload drivers with deterministic format preference lists, and
//! bounded, ordered, no-retry dispatch. The HTTP server crate is a thin
//! adapter over this API.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod dispatch;
pub mod driver;
pub mod notification;

pub use config::{
    ConfigError, DeliveryConfig, DestinationConfig, MAX_CONCURRENCY, MAX_DESTINATION_HEADERS,
    MAX_DESTINATIONS_CONFIGURED, MAX_HEADER_VALUE_BYTES, MAX_TIMEOUT_MS, MIN_CONCURRENCY,
    MIN_TIMEOUT_MS, is_loopback_ip, validate_destinations,
};
pub use dispatch::{
    DeliveryStatus, DestinationResult, DispatchError, DispatchOutcome, DispatchPlan, Dispatcher,
    IncompatibleDestination, select_format,
};
pub use driver::{
    DISCORD_CONTENT_MAX_CHARS, DISCORD_EMBED_AUTHOR_MAX_CHARS, DISCORD_EMBED_DESCRIPTION_MAX_CHARS,
    DISCORD_EMBED_FIELDS_MAX, DISCORD_EMBED_FOOTER_MAX_CHARS, DISCORD_EMBED_TITLE_MAX_CHARS,
    DISCORD_EMBEDS_TOTAL_MAX_CHARS, DISCORD_FIELD_NAME_MAX_CHARS, DISCORD_FIELD_VALUE_MAX_CHARS,
    DISCORD_MAX_EMBEDS, DiscordDriver, DriverKind, GenericWebhookDriver, NotificationDriver,
    SLACK_HEADER_TEXT_MAX_CHARS, SLACK_MAX_BLOCKS, SLACK_SECTION_FIELD_MAX_CHARS,
    SLACK_SECTION_FIELDS_MAX, SLACK_SECTION_TEXT_MAX_CHARS, SlackDriver, TeamsDriver,
    default_drivers,
};
pub use notification::{
    CardFact, CardVariant, EmailVariant, MAX_BODY_CHARS, MAX_CARD_FACT_NAME_CHARS,
    MAX_CARD_FACT_VALUE_CHARS, MAX_CARD_FACTS, MAX_CARD_TEXT_CHARS, MAX_CARD_TITLE_CHARS,
    MAX_DESTINATIONS, MAX_EMAIL_SUBJECT_CHARS, MAX_HTML_CHARS, MAX_JSON_DEPTH, MAX_JSON_NODES,
    MAX_MARKDOWN_CHARS, MAX_MESSAGE_BLOCKS, MAX_MESSAGE_EMBEDS, MAX_MESSAGE_TEXT_CHARS,
    MAX_PUSH_TITLE_CHARS, MAX_REQUEST_BYTES, MAX_TAG_CHARS, MAX_TAGS, MAX_TITLE_CHARS,
    MessageVariant, Notification, NotificationFormat, PushVariant, Severity, ValidationIssue,
    is_valid_destination_name, parse_notification,
};
