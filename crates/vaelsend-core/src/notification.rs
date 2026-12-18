//! Notification request shape: strict JSON parsing and semantic validation.
//!
//! The wire format accepted by `POST /v1/notifications` is defined here so
//! the HTTP layer stays a thin adapter. Parsing is strict: unknown fields,
//! duplicate fields, wrong types, trailing data, and explicit `null` for
//! any known field outside an arbitrary-JSON payload are all rejected
//! before any destination is contacted.
//!
//! Content is either the legacy paired `title`/`body` text fallback
//! (both fields together, or neither), typed variants
//! (`markdown`, `html`, `card`, `message`, `email`, `push`,
//! `webhook.payload`), or a mix of both. Supplying a variant always
//! validates it — even when no destination ends up selecting it.

use std::collections::HashSet;

use serde::Deserialize;
use serde_json::Value;

/// Maximum size, in bytes, of one JSON notification request body.
pub const MAX_REQUEST_BYTES: usize = 16_384;
/// Maximum number of characters in `title`.
pub const MAX_TITLE_CHARS: usize = 200;
/// Maximum number of characters in `body`.
pub const MAX_BODY_CHARS: usize = 4_000;
/// Maximum number of destination names in one request.
pub const MAX_DESTINATIONS: usize = 16;
/// Maximum number of tags in one request.
pub const MAX_TAGS: usize = 8;
/// Maximum number of characters in one tag.
pub const MAX_TAG_CHARS: usize = 32;
/// Maximum number of characters in the `markdown` variant.
pub const MAX_MARKDOWN_CHARS: usize = 8_000;
/// Maximum number of characters in the `html` variant (and email `html`).
pub const MAX_HTML_CHARS: usize = 16_000;
/// Maximum number of characters in a card `title`.
pub const MAX_CARD_TITLE_CHARS: usize = 200;
/// Maximum number of characters in a card `text`.
pub const MAX_CARD_TEXT_CHARS: usize = 4_000;
/// Maximum number of facts in a card.
pub const MAX_CARD_FACTS: usize = 8;
/// Maximum number of characters in a card fact `name`.
pub const MAX_CARD_FACT_NAME_CHARS: usize = 64;
/// Maximum number of characters in a card fact `value`.
pub const MAX_CARD_FACT_VALUE_CHARS: usize = 256;
/// Maximum number of characters in a message `text`.
pub const MAX_MESSAGE_TEXT_CHARS: usize = 4_000;
/// Maximum number of entries in a message `blocks` array.
pub const MAX_MESSAGE_BLOCKS: usize = 8;
/// Maximum number of entries in a message `embeds` array.
pub const MAX_MESSAGE_EMBEDS: usize = 8;
/// Maximum nesting depth of arbitrary JSON (webhook payload, blocks,
/// embeds). A scalar has depth 1; each containing array/object adds 1.
pub const MAX_JSON_DEPTH: usize = 8;
/// Maximum number of JSON values (nodes) in arbitrary JSON (payload,
/// blocks, embeds), counting every scalar, array, and object.
pub const MAX_JSON_NODES: usize = 256;
/// Maximum number of characters in an email variant `subject`.
pub const MAX_EMAIL_SUBJECT_CHARS: usize = 200;
/// Maximum number of characters in a push variant `title`.
pub const MAX_PUSH_TITLE_CHARS: usize = 128;

/// Severity of a notification. Sent as a lowercase string on the wire;
/// omitted severity defaults to [`Severity::Info`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    /// Informational notification (the default when `severity` is omitted).
    Info,
    /// A warning that does not need immediate action.
    Warning,
    /// An error that needs attention.
    Error,
    /// A critical failure needing immediate attention.
    Critical,
}

impl Severity {
    /// Parses the wire value (`info`, `warning`, `error`, or `critical`).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    /// Returns the lowercase wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }

    /// Returns the uppercase label used in text-based payloads.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warning => "WARNING",
            Self::Error => "ERROR",
            Self::Critical => "CRITICAL",
        }
    }
}

/// A content format a notification can supply and a driver can select.
///
/// `Text` is the legacy paired `title`/`body` fallback. Every driver's
/// preference list ends with `Text` (see `driver.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationFormat {
    /// Legacy paired `title`/`body` text fallback.
    Text,
    /// `markdown` string variant.
    Markdown,
    /// `html` string variant.
    Html,
    /// `card` structured variant.
    Card,
    /// `message` structured variant.
    Message,
    /// `email` structured variant.
    Email,
    /// `push` structured variant.
    Push,
    /// `webhook.payload` arbitrary-JSON variant.
    Webhook,
}

impl NotificationFormat {
    /// Returns the lowercase wire/reporting name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Markdown => "markdown",
            Self::Html => "html",
            Self::Card => "card",
            Self::Message => "message",
            Self::Email => "email",
            Self::Push => "push",
            Self::Webhook => "webhook",
        }
    }

    /// All formats in canonical (reporting) order; `text` is last.
    pub const ALL: [Self; 8] = [
        Self::Markdown,
        Self::Html,
        Self::Card,
        Self::Message,
        Self::Email,
        Self::Push,
        Self::Webhook,
        Self::Text,
    ];
}

/// One `name`/`value` fact inside a [`CardVariant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardFact {
    /// Non-blank fact name, at most [`MAX_CARD_FACT_NAME_CHARS`] chars.
    pub name: String,
    /// Non-blank fact value, at most [`MAX_CARD_FACT_VALUE_CHARS`] chars.
    pub value: String,
}

/// Structured card variant: `{"title","text","facts"?}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardVariant {
    /// Non-blank card title, at most [`MAX_CARD_TITLE_CHARS`] chars.
    pub title: String,
    /// Non-blank card text, at most [`MAX_CARD_TEXT_CHARS`] chars.
    pub text: String,
    /// Up to [`MAX_CARD_FACTS`] facts with distinct names.
    pub facts: Vec<CardFact>,
}

/// Structured chat-message variant.
///
/// `text` is the plain/markdown message text. `blocks` is bounded
/// arbitrary JSON for drivers that carry blocks (Slack); `embeds` is
/// bounded arbitrary JSON for drivers that carry embeds (Discord). A
/// driver that cannot carry a present part does not select `message`
/// (see each driver's `can_represent`).
#[derive(Debug, Clone, PartialEq)]
pub struct MessageVariant {
    /// Optional message text, at most [`MAX_MESSAGE_TEXT_CHARS`] chars.
    pub text: Option<String>,
    /// Optional bounded arbitrary-JSON blocks array.
    pub blocks: Option<Value>,
    /// Optional bounded arbitrary-JSON embeds array.
    pub embeds: Option<Value>,
}

/// Structured email variant: `{"subject","text"?,"html"?}` with at
/// least one of `text`/`html`. No built-in driver supports `email` yet;
/// it exists so future email destinations can select it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailVariant {
    /// Non-blank subject, at most [`MAX_EMAIL_SUBJECT_CHARS`] chars.
    pub subject: String,
    /// Optional plain-text body, at most [`MAX_BODY_CHARS`] chars.
    pub text: Option<String>,
    /// Optional HTML body, at most [`MAX_HTML_CHARS`] chars.
    pub html: Option<String>,
}

/// Structured push variant: `{"title","body"}`. No built-in driver
/// supports `push` yet; it exists for future push destinations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushVariant {
    /// Non-blank push title, at most [`MAX_PUSH_TITLE_CHARS`] chars.
    pub title: String,
    /// Non-blank push body, at most [`MAX_BODY_CHARS`] chars.
    pub body: String,
}

/// A single validation failure with a stable, safe error contract.
///
/// `code` and `http_status` are part of the public API: clients may switch
/// on them. `message` never contains configured URLs, header values, or
/// other secrets; it may name the offending field and, for destination
/// errors, the caller-supplied destination name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    /// Stable machine-readable error code (see the server README table).
    pub code: &'static str,
    /// HTTP status the server should return for this issue.
    pub http_status: u16,
    /// Name of the offending request field, when one applies.
    pub field: Option<String>,
    /// Caller-supplied destination name for destination errors, if any.
    pub destination: Option<String>,
    /// Human-readable, secret-free explanation.
    pub message: String,
}

impl ValidationIssue {
    fn new(code: &'static str, http_status: u16, field: Option<&str>, message: &str) -> Self {
        Self {
            code,
            http_status,
            field: field.map(ToOwned::to_owned),
            destination: None,
            message: message.to_owned(),
        }
    }

    fn for_destination(
        code: &'static str,
        http_status: u16,
        destination: &str,
        message: &str,
    ) -> Self {
        Self {
            code,
            http_status,
            field: Some("destinations".to_owned()),
            destination: Some(destination.to_owned()),
            message: message.to_owned(),
        }
    }

    fn null_field(field: &str) -> Self {
        Self::new(
            "validation_failed",
            422,
            Some(field),
            "fields must not be null; omit the field instead",
        )
    }
}

/// A validated notification, ready to fan out to its destinations.
///
/// `title`/`body` are both present (non-blank) or both absent: the pair
/// is the optional text fallback, and a variants-only notification has
/// neither. Values are preserved exactly as sent. `destinations`
/// preserves the caller's order and result reporting follows it.
#[derive(Debug, Clone, PartialEq)]
pub struct Notification {
    /// Non-blank fallback `title` (present iff `body` is present).
    pub title: Option<String>,
    /// Non-blank fallback `body` (present iff `title` is present).
    pub body: Option<String>,
    /// Severity, defaulting to [`Severity::Info`] when omitted.
    pub severity: Severity,
    /// Tags, at most [`MAX_TAGS`] distinct values.
    pub tags: Vec<String>,
    /// 1–16 distinct, preconfigured destination names, in request order.
    pub destinations: Vec<String>,
    /// Optional `markdown` variant string.
    pub markdown: Option<String>,
    /// Optional `html` variant string.
    pub html: Option<String>,
    /// Optional `card` variant.
    pub card: Option<CardVariant>,
    /// Optional `message` variant.
    pub message: Option<MessageVariant>,
    /// Optional `email` variant.
    pub email: Option<EmailVariant>,
    /// Optional `push` variant.
    pub push: Option<PushVariant>,
    /// Optional `webhook.payload` arbitrary JSON object, sent verbatim
    /// to generic-webhook destinations.
    pub webhook_payload: Option<Value>,
}

impl Notification {
    /// Whether the paired `title`/`body` text fallback was supplied.
    #[must_use]
    pub fn has_text_fallback(&self) -> bool {
        self.title.is_some() && self.body.is_some()
    }

    /// Lists the formats this notification actually supplies, in
    /// canonical reporting order ([`NotificationFormat::ALL`]).
    #[must_use]
    pub fn available_formats(&self) -> Vec<NotificationFormat> {
        NotificationFormat::ALL
            .into_iter()
            .filter(|format| self.has_format(*format))
            .collect()
    }

    /// Whether this notification supplies `format`.
    #[must_use]
    pub fn has_format(&self, format: NotificationFormat) -> bool {
        match format {
            NotificationFormat::Text => self.has_text_fallback(),
            NotificationFormat::Markdown => self.markdown.is_some(),
            NotificationFormat::Html => self.html.is_some(),
            NotificationFormat::Card => self.card.is_some(),
            NotificationFormat::Message => self.message.is_some(),
            NotificationFormat::Email => self.email.is_some(),
            NotificationFormat::Push => self.push.is_some(),
            NotificationFormat::Webhook => self.webhook_payload.is_some(),
        }
    }
}

/// Raw wire shape. `deny_unknown_fields` makes any extra key a parse error.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNotification {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    body: Option<String>,
    destinations: Vec<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    markdown: Option<String>,
    #[serde(default)]
    html: Option<String>,
    #[serde(default)]
    card: Option<RawCard>,
    #[serde(default)]
    message: Option<RawMessage>,
    #[serde(default)]
    email: Option<RawEmail>,
    #[serde(default)]
    push: Option<RawPush>,
    #[serde(default)]
    webhook: Option<RawWebhook>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCard {
    title: String,
    text: String,
    #[serde(default)]
    facts: Vec<RawCardFact>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCardFact {
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMessage {
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    blocks: Option<Value>,
    #[serde(default)]
    embeds: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEmail {
    subject: String,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    html: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPush {
    title: String,
    body: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWebhook {
    payload: Value,
}

/// Whether `name` is a syntactically valid destination name: 1–64 ASCII
/// lowercase letters, digits, `-`, or `_`, starting with a letter or digit.
#[must_use]
pub fn is_valid_destination_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    name.len() <= 64
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        && !name.is_empty()
}

/// Extracts the first backtick-quoted token from a `serde_json` message
/// (for example the field name in ``unknown field `url` ``).
fn backtick_token(message: &str) -> Option<String> {
    let start = message.find('`')? + 1;
    let end = message[start..].find('`')? + start;
    let token = &message[start..end];
    if token.is_empty() || token.len() > 64 {
        return None;
    }
    Some(token.to_owned())
}

/// Classifies a deserialization failure without echoing request values.
fn classify_parse_error(error: &serde_json::Error) -> ValidationIssue {
    let message = error.to_string();
    if message.contains("unknown field") {
        let field = backtick_token(&message);
        return ValidationIssue {
            code: "unknown_field",
            http_status: 400,
            field,
            destination: None,
            message: "request body contains an unknown field".to_owned(),
        };
    }
    if message.contains("missing field") {
        let field = backtick_token(&message);
        return ValidationIssue {
            code: "validation_failed",
            http_status: 422,
            field,
            destination: None,
            message: "a required field is missing".to_owned(),
        };
    }
    if message.contains("duplicate field") {
        return ValidationIssue::new(
            "invalid_json",
            400,
            None,
            "request body contains a duplicate field",
        );
    }
    if message.contains("invalid type") {
        return ValidationIssue::new(
            "invalid_type",
            400,
            None,
            "request fields have incorrect types",
        );
    }
    ValidationIssue::new(
        "invalid_json",
        400,
        None,
        "request body is not valid JSON for a notification",
    )
}

fn is_blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn has_forbidden_control(value: &str, allow_newlines: bool) -> bool {
    value
        .chars()
        .any(|c| c.is_control() && !(allow_newlines && (c == '\n' || c == '\r' || c == '\t')))
}

fn check_text(
    value: &str,
    max_chars: usize,
    allow_newlines: bool,
    field: &str,
) -> Result<(), ValidationIssue> {
    if is_blank(value) || value.chars().count() > max_chars {
        return Err(ValidationIssue::new(
            "validation_failed",
            422,
            Some(field),
            "text must be non-blank and within the length limit",
        ));
    }
    if has_forbidden_control(value, allow_newlines) {
        return Err(ValidationIssue::new(
            "validation_failed",
            422,
            Some(field),
            "text contains control characters",
        ));
    }
    Ok(())
}

const KNOWN_FIELDS: [&str; 12] = [
    "title",
    "body",
    "destinations",
    "severity",
    "tags",
    "markdown",
    "html",
    "card",
    "message",
    "email",
    "push",
    "webhook",
];

/// Rejects explicit `null` for known fields outside arbitrary-JSON
/// regions (`webhook.payload`, message `blocks`/`embeds` contents).
/// Deterministic: fields are checked in [`KNOWN_FIELDS`] order.
fn reject_null_fields(value: &Value) -> Result<(), ValidationIssue> {
    let Some(object) = value.as_object() else {
        return Ok(());
    };
    for field in KNOWN_FIELDS {
        if object.get(field) == Some(&Value::Null) {
            return Err(ValidationIssue::null_field(field));
        }
    }
    if let Some(card) = object.get("card").and_then(Value::as_object) {
        for field in ["title", "text", "facts"] {
            if card.get(field) == Some(&Value::Null) {
                return Err(ValidationIssue::null_field("card"));
            }
        }
        if let Some(facts) = card.get("facts").and_then(Value::as_array) {
            for fact in facts {
                if let Some(fact) = fact.as_object() {
                    for field in ["name", "value"] {
                        if fact.get(field) == Some(&Value::Null) {
                            return Err(ValidationIssue::null_field("card"));
                        }
                    }
                }
            }
        }
    }
    if let Some(message) = object.get("message").and_then(Value::as_object) {
        for field in ["text", "blocks", "embeds"] {
            if message.get(field) == Some(&Value::Null) {
                return Err(ValidationIssue::null_field("message"));
            }
        }
    }
    if let Some(email) = object.get("email").and_then(Value::as_object) {
        for field in ["subject", "text", "html"] {
            if email.get(field) == Some(&Value::Null) {
                return Err(ValidationIssue::null_field("email"));
            }
        }
    }
    if let Some(push) = object.get("push").and_then(Value::as_object) {
        for field in ["title", "body"] {
            if push.get(field) == Some(&Value::Null) {
                return Err(ValidationIssue::null_field("push"));
            }
        }
    }
    if let Some(webhook) = object.get("webhook").and_then(Value::as_object)
        && webhook.get("payload") == Some(&Value::Null)
    {
        return Err(ValidationIssue::null_field("webhook"));
    }
    Ok(())
}

fn json_nodes(value: &Value, depth: usize, nodes: &mut usize) -> Result<(), ValidationIssue> {
    *nodes += 1;
    if depth > MAX_JSON_DEPTH || *nodes > MAX_JSON_NODES {
        return Err(ValidationIssue::new(
            "validation_failed",
            422,
            None,
            "arbitrary JSON exceeds the depth or node limit",
        ));
    }
    match value {
        Value::Array(items) => {
            for item in items {
                json_nodes(item, depth + 1, nodes)?;
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                json_nodes(item, depth + 1, nodes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn check_bounded_json(value: &Value, field: &str) -> Result<(), ValidationIssue> {
    let mut nodes = 0_usize;
    json_nodes(value, 1, &mut nodes).map_err(|mut issue| {
        issue.field = Some(field.to_owned());
        issue
    })
}

/// Minimal structural JSON scanner used only to detect duplicate object
/// keys *anywhere* in the body — including inside arbitrary-JSON regions
/// (`webhook.payload`, message `blocks`/`embeds`) where a later
/// `serde_json::Value` parse would silently keep the last value. The
/// scanner is lenient about malformed input (it stops and lets the typed
/// `serde_json` pass classify syntax errors); it only reports duplicates.
struct KeyScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl KeyScanner<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
    }

    fn hex4(&mut self) -> Result<u32, ()> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let byte = self.peek().ok_or(())?;
            self.pos += 1;
            let digit = match byte {
                b'0'..=b'9' => u32::from(byte - b'0'),
                b'a'..=b'f' => u32::from(byte - b'a') + 10,
                b'A'..=b'F' => u32::from(byte - b'A') + 10,
                _ => return Err(()),
            };
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or(())?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let escaped = self.peek().ok_or(())?;
                    self.pos += 1;
                    match escaped {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            if (0xD800..0xDC00).contains(&first)
                                && self.peek() == Some(b'\\')
                                && self.bytes.get(self.pos + 1) == Some(&b'u')
                            {
                                self.pos += 2;
                                let second = self.hex4()?;
                                let codepoint = 0x1_0000
                                    + (((first - 0xD800) << 10) | second.saturating_sub(0xDC00));
                                out.push(char::from_u32(codepoint).unwrap_or('\u{FFFD}'));
                            } else {
                                out.push(char::from_u32(first).unwrap_or('\u{FFFD}'));
                            }
                        }
                        _ => return Err(()),
                    }
                }
                _ if byte < 0x80 => {
                    out.push(char::from(byte));
                    self.pos += 1;
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| ())?;
                    let ch = rest.chars().next().ok_or(())?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    /// Parses one value; `Ok(true)` means a duplicate key was found.
    fn parse_value(&mut self, depth: usize) -> Result<bool, ()> {
        if depth > 128 {
            return Err(());
        }
        self.skip_ws();
        match self.peek().ok_or(())? {
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(false);
                }
                let mut seen: HashSet<String> = HashSet::new();
                loop {
                    self.skip_ws();
                    let key = self.parse_string()?;
                    if !seen.insert(key) {
                        return Ok(true);
                    }
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err(());
                    }
                    self.pos += 1;
                    if self.parse_value(depth + 1)? {
                        return Ok(true);
                    }
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(false);
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(false);
                }
                loop {
                    if self.parse_value(depth + 1)? {
                        return Ok(true);
                    }
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(false);
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'"' => {
                self.parse_string()?;
                Ok(false)
            }
            b't' | b'f' | b'n' => {
                while matches!(self.peek(), Some(b'a'..=b'z')) {
                    self.pos += 1;
                }
                Ok(false)
            }
            _ => {
                let start = self.pos;
                while matches!(
                    self.peek(),
                    Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                ) {
                    self.pos += 1;
                }
                if self.pos == start {
                    Err(())
                } else {
                    Ok(false)
                }
            }
        }
    }
}

/// Rejects any duplicate JSON object key in the raw body, at any depth,
/// before `serde_json::Value` parsing can overwrite earlier values in
/// arbitrary-JSON regions (`webhook.payload`, `message.blocks`,
/// `message.embeds`). Malformed JSON is left for the typed pass to
/// classify as `invalid_json`.
fn reject_duplicate_json_keys(bytes: &[u8]) -> Result<(), ValidationIssue> {
    let mut scanner = KeyScanner { bytes, pos: 0 };
    if scanner.parse_value(0) == Ok(true) {
        return Err(ValidationIssue::new(
            "invalid_json",
            400,
            None,
            "request body contains duplicate keys in a JSON object",
        ));
    }
    Ok(())
}

/// Parses and validates one notification request body.
///
/// `configured` is the set of preconfigured destination names. Validation
/// runs entirely before any send and validates every supplied variant,
/// selected or not: field bounds first, then destination count,
/// duplicates, and finally unknown names. On failure the returned
/// [`ValidationIssue`] carries the stable `code`/`http_status` contract.
#[allow(clippy::too_many_lines)]
pub fn parse_notification<S: std::hash::BuildHasher>(
    bytes: &[u8],
    configured: &HashSet<String, S>,
) -> Result<Notification, ValidationIssue> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(ValidationIssue::new(
            "payload_too_large",
            413,
            None,
            "request body exceeds the maximum size",
        ));
    }
    // Duplicate keys (top level and recursively inside arbitrary JSON)
    // must be rejected from the raw bytes before any Value parse can
    // overwrite earlier values.
    reject_duplicate_json_keys(bytes)?;
    // Pass 1 (untyped): syntax + explicit-null rejection.
    let untyped: Value = serde_json::from_slice(bytes).map_err(|e| classify_parse_error(&e))?;
    if !untyped.is_object() {
        return Err(ValidationIssue::new(
            "invalid_json",
            400,
            None,
            "request body must be a JSON object",
        ));
    }
    reject_null_fields(&untyped)?;
    // Pass 2 (typed): unknown/duplicate fields and field types.
    let raw: RawNotification =
        serde_json::from_slice(bytes).map_err(|e| classify_parse_error(&e))?;

    // Paired text fallback: both fields together, or neither.
    match (&raw.title, &raw.body) {
        (Some(title), Some(body)) => {
            check_text(title, MAX_TITLE_CHARS, false, "title")?;
            check_text(body, MAX_BODY_CHARS, true, "body")?;
        }
        (Some(_), None) => {
            return Err(ValidationIssue::new(
                "validation_failed",
                422,
                Some("body"),
                "title and body must be provided together",
            ));
        }
        (None, Some(_)) => {
            return Err(ValidationIssue::new(
                "validation_failed",
                422,
                Some("title"),
                "title and body must be provided together",
            ));
        }
        (None, None) => {}
    }

    if let Some(markdown) = &raw.markdown {
        check_text(markdown, MAX_MARKDOWN_CHARS, true, "markdown")?;
    }
    if let Some(html) = &raw.html {
        check_text(html, MAX_HTML_CHARS, true, "html")?;
    }

    let card = match &raw.card {
        Some(card) => {
            check_text(&card.title, MAX_CARD_TITLE_CHARS, false, "card")?;
            check_text(&card.text, MAX_CARD_TEXT_CHARS, true, "card")?;
            if card.facts.len() > MAX_CARD_FACTS {
                return Err(ValidationIssue::new(
                    "validation_failed",
                    422,
                    Some("card"),
                    "card facts exceeds the maximum count",
                ));
            }
            let mut seen: HashSet<&str> = HashSet::new();
            let mut facts = Vec::with_capacity(card.facts.len());
            for fact in &card.facts {
                if is_blank(&fact.name)
                    || fact.name.trim() != fact.name.as_str()
                    || fact.name.chars().count() > MAX_CARD_FACT_NAME_CHARS
                    || has_forbidden_control(&fact.name, false)
                {
                    return Err(ValidationIssue::new(
                        "validation_failed",
                        422,
                        Some("card"),
                        "card fact names must be non-blank, trimmed, and within the length limit",
                    ));
                }
                if is_blank(&fact.value)
                    || fact.value.chars().count() > MAX_CARD_FACT_VALUE_CHARS
                    || has_forbidden_control(&fact.value, true)
                {
                    return Err(ValidationIssue::new(
                        "validation_failed",
                        422,
                        Some("card"),
                        "card fact values must be non-blank and within the length limit",
                    ));
                }
                if !seen.insert(fact.name.as_str()) {
                    return Err(ValidationIssue::new(
                        "validation_failed",
                        422,
                        Some("card"),
                        "card fact names must be distinct",
                    ));
                }
                facts.push(CardFact {
                    name: fact.name.clone(),
                    value: fact.value.clone(),
                });
            }
            Some(CardVariant {
                title: card.title.clone(),
                text: card.text.clone(),
                facts,
            })
        }
        None => None,
    };

    let message = match &raw.message {
        Some(message) => {
            if let Some(text) = &message.text {
                check_text(text, MAX_MESSAGE_TEXT_CHARS, true, "message")?;
            }
            if let Some(blocks) = &message.blocks {
                let Some(items) = blocks.as_array() else {
                    return Err(ValidationIssue::new(
                        "invalid_type",
                        400,
                        Some("message"),
                        "message blocks must be an array",
                    ));
                };
                if items.len() > MAX_MESSAGE_BLOCKS {
                    return Err(ValidationIssue::new(
                        "validation_failed",
                        422,
                        Some("message"),
                        "message blocks exceeds the maximum count",
                    ));
                }
                check_bounded_json(blocks, "message")?;
            }
            if let Some(embeds) = &message.embeds {
                let Some(items) = embeds.as_array() else {
                    return Err(ValidationIssue::new(
                        "invalid_type",
                        400,
                        Some("message"),
                        "message embeds must be an array",
                    ));
                };
                if items.len() > MAX_MESSAGE_EMBEDS {
                    return Err(ValidationIssue::new(
                        "validation_failed",
                        422,
                        Some("message"),
                        "message embeds exceeds the maximum count",
                    ));
                }
                check_bounded_json(embeds, "message")?;
            }
            if message.text.is_none() && message.blocks.is_none() && message.embeds.is_none() {
                return Err(ValidationIssue::new(
                    "validation_failed",
                    422,
                    Some("message"),
                    "message must contain at least one of text, blocks, embeds",
                ));
            }
            Some(MessageVariant {
                text: message.text.clone(),
                blocks: message.blocks.clone(),
                embeds: message.embeds.clone(),
            })
        }
        None => None,
    };

    let email = match &raw.email {
        Some(email) => {
            check_text(&email.subject, MAX_EMAIL_SUBJECT_CHARS, false, "email")?;
            if let Some(text) = &email.text {
                check_text(text, MAX_BODY_CHARS, true, "email")?;
            }
            if let Some(html) = &email.html {
                check_text(html, MAX_HTML_CHARS, true, "email")?;
            }
            if email.text.is_none() && email.html.is_none() {
                return Err(ValidationIssue::new(
                    "validation_failed",
                    422,
                    Some("email"),
                    "email must contain at least one of text, html",
                ));
            }
            Some(EmailVariant {
                subject: email.subject.clone(),
                text: email.text.clone(),
                html: email.html.clone(),
            })
        }
        None => None,
    };

    let push = match &raw.push {
        Some(push) => {
            check_text(&push.title, MAX_PUSH_TITLE_CHARS, false, "push")?;
            check_text(&push.body, MAX_BODY_CHARS, true, "push")?;
            Some(PushVariant {
                title: push.title.clone(),
                body: push.body.clone(),
            })
        }
        None => None,
    };

    let webhook_payload = match &raw.webhook {
        Some(webhook) => {
            if !webhook.payload.is_object() {
                return Err(ValidationIssue::new(
                    "validation_failed",
                    422,
                    Some("webhook"),
                    "webhook.payload must be a JSON object",
                ));
            }
            check_bounded_json(&webhook.payload, "webhook")?;
            Some(webhook.payload.clone())
        }
        None => None,
    };

    let has_any_content = raw.title.is_some()
        || raw.markdown.is_some()
        || raw.html.is_some()
        || raw.card.is_some()
        || raw.message.is_some()
        || raw.email.is_some()
        || raw.push.is_some()
        || raw.webhook.is_some();
    if !has_any_content {
        return Err(ValidationIssue::new(
            "validation_failed",
            422,
            Some("title"),
            "provide the title/body pair or at least one variant (markdown, html, card, message, email, push, webhook)",
        ));
    }

    let severity = match raw.severity.as_deref() {
        None => Severity::Info,
        Some(value) => Severity::parse(value).ok_or_else(|| {
            ValidationIssue::new(
                "validation_failed",
                422,
                Some("severity"),
                "severity must be one of info, warning, error, critical",
            )
        })?,
    };

    let tags = raw.tags.unwrap_or_default();
    if tags.len() > MAX_TAGS {
        return Err(ValidationIssue::new(
            "validation_failed",
            422,
            Some("tags"),
            "tags exceeds the maximum count",
        ));
    }
    let mut seen_tags: HashSet<&str> = HashSet::new();
    for tag in &tags {
        if is_blank(tag)
            || tag.trim() != tag.as_str()
            || tag.chars().count() > MAX_TAG_CHARS
            || has_forbidden_control(tag, false)
        {
            return Err(ValidationIssue::new(
                "validation_failed",
                422,
                Some("tags"),
                "each tag must be non-blank, trimmed, and within the length limit",
            ));
        }
        if !seen_tags.insert(tag.as_str()) {
            return Err(ValidationIssue::new(
                "validation_failed",
                422,
                Some("tags"),
                "tags must be distinct",
            ));
        }
    }

    if raw.destinations.is_empty() || raw.destinations.len() > MAX_DESTINATIONS {
        return Err(ValidationIssue::new(
            "validation_failed",
            422,
            Some("destinations"),
            "destinations must contain between 1 and 16 names",
        ));
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for name in &raw.destinations {
        if is_blank(name) {
            return Err(ValidationIssue::new(
                "validation_failed",
                422,
                Some("destinations"),
                "destination names must be non-blank",
            ));
        }
        if !seen.insert(name.as_str()) {
            return Err(ValidationIssue::for_destination(
                "duplicate_destination",
                422,
                name,
                "destinations contains a duplicate name",
            ));
        }
    }
    for name in &raw.destinations {
        if !configured.contains(name) {
            return Err(ValidationIssue::for_destination(
                "unknown_destination",
                422,
                name,
                "destinations contains a name that is not configured",
            ));
        }
    }

    Ok(Notification {
        title: raw.title,
        body: raw.body,
        severity,
        tags,
        destinations: raw.destinations,
        markdown: raw.markdown,
        html: raw.html,
        card,
        message,
        email,
        push,
        webhook_payload,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn configured() -> HashSet<String> {
        ["ops-webhook", "alerts-slack"]
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    fn parse(body: &str) -> Result<Notification, ValidationIssue> {
        parse_notification(body.as_bytes(), &configured())
    }

    #[test]
    fn valid_minimal_request_defaults_severity_and_tags() {
        let n =
            parse(r#"{"title":"Deploy","body":"done","destinations":["ops-webhook"]}"#).unwrap();
        assert_eq!(n.severity, Severity::Info);
        assert_eq!(n.tags, Vec::<String>::new());
        assert!(n.has_text_fallback());
        assert_eq!(n.available_formats(), vec![NotificationFormat::Text]);
    }

    #[test]
    fn valid_full_request() {
        let n = parse(
            r#"{"title":"t","body":"b","destinations":["ops-webhook","alerts-slack"],"severity":"critical","tags":["prod","db"]}"#,
        )
        .unwrap();
        assert_eq!(n.severity, Severity::Critical);
        assert_eq!(n.tags, ["prod", "db"]);
        assert_eq!(n.destinations.len(), 2);
    }

    #[test]
    fn variants_only_request_without_text_pair() {
        let n = parse(
            r#"{"destinations":["ops-webhook"],"markdown":"**hi**","card":{"title":"T","text":"C"},"webhook":{"payload":{"x":1}}}"#,
        )
        .unwrap();
        assert!(!n.has_text_fallback());
        assert_eq!(
            n.available_formats(),
            vec![
                NotificationFormat::Markdown,
                NotificationFormat::Card,
                NotificationFormat::Webhook
            ]
        );
        assert_eq!(n.webhook_payload, Some(json!({"x": 1})));
    }

    #[test]
    fn title_and_body_must_be_paired() {
        let e = parse(r#"{"title":"t","destinations":["ops-webhook"]}"#).unwrap_err();
        assert_eq!(e.field.as_deref(), Some("body"));
        let e = parse(r#"{"body":"b","destinations":["ops-webhook"]}"#).unwrap_err();
        assert_eq!(e.field.as_deref(), Some("title"));
        let e = parse(r#"{"destinations":["ops-webhook"]}"#).unwrap_err();
        assert_eq!(e.code, "validation_failed");
        assert_eq!(e.field.as_deref(), Some("title"));
    }

    #[test]
    fn explicit_nulls_outside_payload_are_rejected() {
        for (raw, field) in [
            (
                r#"{"title":null,"body":"b","destinations":["ops-webhook"]}"#,
                "title",
            ),
            (
                r#"{"title":"t","body":"b","destinations":["ops-webhook"],"severity":null}"#,
                "severity",
            ),
            (
                r#"{"title":"t","body":"b","destinations":["ops-webhook"],"tags":null}"#,
                "tags",
            ),
            (
                r#"{"markdown":null,"destinations":["ops-webhook"]}"#,
                "markdown",
            ),
            (r#"{"card":null,"destinations":["ops-webhook"]}"#, "card"),
            (
                r#"{"card":{"title":null,"text":"x"},"destinations":["ops-webhook"]}"#,
                "card",
            ),
            (
                r#"{"message":{"text":null},"destinations":["ops-webhook"]}"#,
                "message",
            ),
            (
                r#"{"email":{"subject":null,"text":"x"},"destinations":["ops-webhook"]}"#,
                "email",
            ),
            (
                r#"{"push":{"title":"t","body":null},"destinations":["ops-webhook"]}"#,
                "push",
            ),
            (
                r#"{"webhook":{"payload":null},"destinations":["ops-webhook"]}"#,
                "webhook",
            ),
        ] {
            let e = parse(raw).unwrap_err();
            assert_eq!(e.code, "validation_failed", "{raw}");
            assert_eq!(e.field.as_deref(), Some(field), "{raw}");
        }
        // Nulls inside the arbitrary payload are fine.
        let n = parse(
            r#"{"destinations":["ops-webhook"],"webhook":{"payload":{"x":null,"arr":[null]}}}"#,
        )
        .unwrap();
        assert_eq!(n.webhook_payload, Some(json!({"x": null, "arr": [null]})));
    }

    #[test]
    fn unknown_fields_inside_variants_are_rejected() {
        let e =
            parse(r#"{"card":{"title":"T","text":"C","bogus":1},"destinations":["ops-webhook"]}"#)
                .unwrap_err();
        assert_eq!(e.code, "unknown_field");
        // webhook variant object may only carry `payload` (no transport overrides).
        let e = parse(r#"{"webhook":{"payload":{},"url":"http://127.0.0.1/x"},"destinations":["ops-webhook"]}"#).unwrap_err();
        assert_eq!(e.code, "unknown_field");
        assert!(!e.message.contains("127.0.0.1"), "{}", e.message);
    }

    #[test]
    fn invalid_variants_fail_even_when_text_fallback_is_valid() {
        let e = parse(&format!(
            r#"{{"title":"t","body":"b","destinations":["ops-webhook"],"markdown":"{}"}}"#,
            "x".repeat(MAX_MARKDOWN_CHARS + 1)
        ))
        .unwrap_err();
        assert_eq!(e.field.as_deref(), Some("markdown"));
        let e = parse(r#"{"title":"t","body":"b","destinations":["ops-webhook"],"html":"  "}"#)
            .unwrap_err();
        assert_eq!(e.field.as_deref(), Some("html"));
        let e = parse(
            r#"{"title":"t","body":"b","destinations":["ops-webhook"],"email":{"subject":"s"}}"#,
        )
        .unwrap_err();
        assert_eq!(e.field.as_deref(), Some("email"));
        let e = parse(r#"{"title":"t","body":"b","destinations":["ops-webhook"],"message":{}}"#)
            .unwrap_err();
        assert_eq!(e.field.as_deref(), Some("message"));
    }

    #[test]
    fn arbitrary_json_bounds_are_enforced() {
        // Payload must be an object.
        let e =
            parse(r#"{"destinations":["ops-webhook"],"webhook":{"payload":[1,2]}}"#).unwrap_err();
        assert_eq!(e.field.as_deref(), Some("webhook"));
        // Depth: 9 nested arrays exceed MAX_JSON_DEPTH=8.
        let deep = format!(
            r#"{{"destinations":["ops-webhook"],"webhook":{{"payload":{{"x":{}}}}}}}"#,
            "[".repeat(9) + &"]".repeat(9)
        );
        assert_eq!(parse(&deep).unwrap_err().field.as_deref(), Some("webhook"));
        // Nodes: 300-element array exceeds MAX_JSON_NODES=256.
        let wide = format!(
            r#"{{"destinations":["ops-webhook"],"webhook":{{"payload":{{"x":{}}}}}}}"#,
            json!((0..300).collect::<Vec<_>>())
        );
        assert_eq!(parse(&wide).unwrap_err().field.as_deref(), Some("webhook"));
        // Message blocks node bound applies too.
        let blocks = format!(
            r#"{{"destinations":["ops-webhook"],"message":{{"blocks":{}}}}}"#,
            json!((0..300).collect::<Vec<_>>())
        );
        assert_eq!(
            parse(&blocks).unwrap_err().field.as_deref(),
            Some("message")
        );
        // Message blocks must be an array.
        let e =
            parse(r#"{"destinations":["ops-webhook"],"message":{"blocks":{"a":1}}}"#).unwrap_err();
        assert_eq!(e.code, "invalid_type");
    }

    #[test]
    fn card_fact_rules() {
        let ok = parse(r#"{"destinations":["ops-webhook"],"card":{"title":"T","text":"C","facts":[{"name":"Region","value":"eu"}]}}"#).unwrap();
        assert_eq!(ok.card.unwrap().facts.len(), 1);
        let dup = parse(r#"{"destinations":["ops-webhook"],"card":{"title":"T","text":"C","facts":[{"name":"A","value":"1"},{"name":"A","value":"2"}]}}"#).unwrap_err();
        assert_eq!(dup.field.as_deref(), Some("card"));
    }

    #[test]
    fn duplicate_keys_inside_arbitrary_json_are_rejected_recursively() {
        for raw in [
            // webhook.payload, top object and nested object
            r#"{"destinations":["ops-webhook"],"webhook":{"payload":{"a":1,"a":2}}}"#,
            r#"{"destinations":["ops-webhook"],"webhook":{"payload":{"x":{"y":1,"y":2}}}}"#,
            // deep inside an array in the payload
            r#"{"destinations":["ops-webhook"],"webhook":{"payload":{"arr":[{"k":1,"k":2}]}}}"#,
            // escaped key spelling duplicates the plain one
            r#"{"destinations":["ops-webhook"],"webhook":{"payload":{"a":1,"a":2}}}"#,
            // message blocks / embeds objects
            r#"{"destinations":["ops-webhook"],"message":{"blocks":[{"type":"section","type":"header"}]}}"#,
            r#"{"destinations":["ops-webhook"],"message":{"embeds":[{"title":"a","title":"b"}]}}"#,
        ] {
            let e = parse(raw).unwrap_err();
            assert_eq!(e.code, "invalid_json", "{raw}");
            assert_eq!(e.http_status, 400, "{raw}");
        }
        // The escaped-spelling duplicate written with a unicode escape.
        let escaped = "{\"destinations\":[\"ops-webhook\"],\"webhook\":{\"payload\":{\"a\":1,\"\\u0061\":2}}}";
        assert_eq!(parse(escaped).unwrap_err().code, "invalid_json");
        // Same keys in *different* objects are fine.
        let ok = parse(
            r#"{"destinations":["ops-webhook"],"webhook":{"payload":{"a":{"a":1},"b":{"a":2}}}}"#,
        )
        .unwrap();
        assert_eq!(
            ok.webhook_payload,
            Some(json!({"a": {"a": 1}, "b": {"a": 2}}))
        );
    }

    #[test]
    fn unknown_field_is_rejected_with_field_name() {
        let e = parse(
            r#"{"title":"t","body":"b","destinations":["ops-webhook"],"url":"http://127.0.0.1/x"}"#,
        )
        .unwrap_err();
        assert_eq!(e.code, "unknown_field");
        assert_eq!(e.http_status, 400);
        assert_eq!(e.field.as_deref(), Some("url"));
    }

    #[test]
    fn malformed_and_duplicate_keys_are_invalid_json() {
        assert_eq!(parse("{not json").unwrap_err().code, "invalid_json");
        assert_eq!(
            parse(r#"{"title":"a","title":"b","body":"b","destinations":["ops-webhook"]}"#)
                .unwrap_err()
                .code,
            "invalid_json"
        );
        assert_eq!(parse("").unwrap_err().code, "invalid_json");
        assert_eq!(
            parse(r#"{"title":"t","body":"b","destinations":["ops-webhook"]} trailing"#)
                .unwrap_err()
                .code,
            "invalid_json"
        );
        assert_eq!(
            parse(r#"[{"title":"t"}]"#).unwrap_err().code,
            "invalid_json"
        );
    }

    #[test]
    fn wrong_types_are_invalid_type() {
        let e = parse(r#"{"title":42,"body":"b","destinations":["ops-webhook"]}"#).unwrap_err();
        assert_eq!(e.code, "invalid_type");
        assert_eq!(e.http_status, 400);
    }

    #[test]
    fn missing_required_field_is_validation_failed() {
        let e = parse(r#"{"body":"b","destinations":["ops-webhook"]}"#).unwrap_err();
        // body without title: pairing error names the missing partner.
        assert_eq!(e.code, "validation_failed");
        assert_eq!(e.field.as_deref(), Some("title"));
        let e = parse(r#"{"title":"t","body":"b"}"#).unwrap_err();
        assert_eq!(e.code, "validation_failed");
        assert_eq!(e.field.as_deref(), Some("destinations"));
    }

    #[test]
    fn blank_and_oversized_text_is_rejected() {
        assert_eq!(
            parse(r#"{"title":"  ","body":"b","destinations":["ops-webhook"]}"#)
                .unwrap_err()
                .field
                .as_deref(),
            Some("title")
        );
        let long_title = format!(
            r#"{{"title":"{}","body":"b","destinations":["ops-webhook"]}}"#,
            "x".repeat(MAX_TITLE_CHARS + 1)
        );
        assert_eq!(parse(&long_title).unwrap_err().code, "validation_failed");
        let long_body = format!(
            r#"{{"title":"t","body":"{}","destinations":["ops-webhook"]}}"#,
            "x".repeat(MAX_BODY_CHARS + 1)
        );
        assert_eq!(parse(&long_body).unwrap_err().code, "validation_failed");
    }

    #[test]
    fn oversized_payload_is_payload_too_large() {
        let big = format!(
            r#"{{"title":"t","body":"{}","destinations":["ops-webhook"]}}"#,
            "x".repeat(MAX_REQUEST_BYTES)
        );
        let e = parse(&big).unwrap_err();
        assert_eq!(e.code, "payload_too_large");
        assert_eq!(e.http_status, 413);
    }

    #[test]
    fn invalid_severity_and_tag_rules_are_rejected() {
        assert_eq!(
            parse(r#"{"title":"t","body":"b","destinations":["ops-webhook"],"severity":"urgent"}"#)
                .unwrap_err()
                .field
                .as_deref(),
            Some("severity")
        );
        assert_eq!(
            parse(r#"{"title":"t","body":"b","destinations":["ops-webhook"],"tags":["a","a"]}"#)
                .unwrap_err()
                .code,
            "validation_failed"
        );
        assert_eq!(
            parse(r#"{"title":"t","body":"b","destinations":["ops-webhook"],"tags":[" a"]}"#)
                .unwrap_err()
                .field
                .as_deref(),
            Some("tags")
        );
    }

    #[test]
    fn destination_count_duplicate_and_unknown_are_distinct() {
        assert_eq!(
            parse(r#"{"title":"t","body":"b","destinations":[]}"#)
                .unwrap_err()
                .code,
            "validation_failed"
        );
        let dup = parse(r#"{"title":"t","body":"b","destinations":["ops-webhook","ops-webhook"]}"#)
            .unwrap_err();
        assert_eq!(dup.code, "duplicate_destination");
        assert_eq!(dup.destination.as_deref(), Some("ops-webhook"));
        let unknown = parse(r#"{"title":"t","body":"b","destinations":["nope"]}"#).unwrap_err();
        assert_eq!(unknown.code, "unknown_destination");
        assert_eq!(unknown.destination.as_deref(), Some("nope"));
    }

    #[test]
    fn destination_names_pattern() {
        assert!(is_valid_destination_name("ops-slack_1"));
        assert!(!is_valid_destination_name(""));
        assert!(!is_valid_destination_name("-starts-dash"));
        assert!(!is_valid_destination_name("Has Upper"));
        assert!(!is_valid_destination_name(&"a".repeat(65)));
    }
}
