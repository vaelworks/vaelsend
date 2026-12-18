//! Pluggable delivery drivers: one payload shape per destination kind
//! and per selected content format.
//!
//! Each driver publishes a deterministic preference list
//! ([`NotificationDriver::supported_formats`], `text` always last). For a
//! destination, the dispatcher selects the first preferred format the
//! notification supplies and the driver can represent without loss
//! ([`NotificationDriver::can_represent`]) — see `dispatch.rs`
//! preflight. Formats no built-in driver supports (`html`, `email`,
//! `push`) are validated but never silently converted; they exist for
//! future driver kinds. Transport (timeout, no redirects, no retry,
//! bounded concurrency) lives in [`crate::dispatch`].

use std::fmt::Write as _;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::notification::{
    CardVariant, MAX_BODY_CHARS, MAX_CARD_FACT_NAME_CHARS, MAX_CARD_FACT_VALUE_CHARS,
    MAX_CARD_FACTS, MAX_CARD_TEXT_CHARS, MAX_CARD_TITLE_CHARS, MAX_MARKDOWN_CHARS,
    MAX_MESSAGE_TEXT_CHARS, MAX_TAG_CHARS, MAX_TAGS, MAX_TITLE_CHARS, Notification,
    NotificationFormat, Severity,
};

/// Slack Block Kit header-block text limit (characters).
pub const SLACK_HEADER_TEXT_MAX_CHARS: usize = 150;
/// Slack Block Kit section-block text limit (characters).
pub const SLACK_SECTION_TEXT_MAX_CHARS: usize = 3_000;
/// Slack Block Kit section field text limit (characters).
pub const SLACK_SECTION_FIELD_MAX_CHARS: usize = 2_000;
/// Slack Block Kit maximum fields in one section.
pub const SLACK_SECTION_FIELDS_MAX: usize = 10;
/// Slack Block Kit maximum blocks per message.
pub const SLACK_MAX_BLOCKS: usize = 50;
/// Discord message `content` limit (characters).
pub const DISCORD_CONTENT_MAX_CHARS: usize = 2_000;
/// Discord maximum embeds per message.
pub const DISCORD_MAX_EMBEDS: usize = 10;
/// Discord embed title limit (characters).
pub const DISCORD_EMBED_TITLE_MAX_CHARS: usize = 256;
/// Discord embed description limit (characters).
pub const DISCORD_EMBED_DESCRIPTION_MAX_CHARS: usize = 4_096;
/// Discord embed maximum fields.
pub const DISCORD_EMBED_FIELDS_MAX: usize = 25;
/// Discord embed field name limit (characters).
pub const DISCORD_FIELD_NAME_MAX_CHARS: usize = 256;
/// Discord embed field value limit (characters).
pub const DISCORD_FIELD_VALUE_MAX_CHARS: usize = 1_024;
/// Discord embed footer text limit (characters).
pub const DISCORD_EMBED_FOOTER_MAX_CHARS: usize = 2_048;
/// Discord embed author name limit (characters).
pub const DISCORD_EMBED_AUTHOR_MAX_CHARS: usize = 256;
/// Discord total characters across all embeds in one message.
pub const DISCORD_EMBEDS_TOTAL_MAX_CHARS: usize = 6_000;

/// Kind of a configured destination, selecting its payload driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DriverKind {
    /// Generic JSON webhook.
    Webhook,
    /// Slack incoming webhook.
    Slack,
    /// Microsoft Teams (`MessageCard`) webhook.
    Teams,
    /// Discord webhook.
    Discord,
}

impl DriverKind {
    /// Parses a config value: `webhook` (alias `generic`), `slack`,
    /// `teams`, or `discord`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "webhook" | "generic" => Some(Self::Webhook),
            "slack" => Some(Self::Slack),
            "teams" => Some(Self::Teams),
            "discord" => Some(Self::Discord),
            _ => None,
        }
    }

    /// Returns the canonical lowercase config/reporting name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Slack => "slack",
            Self::Teams => "teams",
            Self::Discord => "discord",
        }
    }
}

/// Builds the JSON payload for one destination kind and selected format.
pub trait NotificationDriver: Send + Sync {
    /// Returns the kind this driver serves.
    fn kind(&self) -> DriverKind;

    /// Returns this driver's deterministic format preference list
    /// (most preferred first; `text` is always last).
    ///
    /// - generic webhook: `webhook`, `text`
    /// - slack:           `message`, `card`, `markdown`, `text`
    /// - discord:         `message`, `card`, `markdown`, `text`
    /// - teams:           `card`, `markdown`, `text`
    fn supported_formats(&self) -> &'static [NotificationFormat];

    /// Whether this driver can represent `format` from `notification`
    /// without dropping content **and** within the provider's limits
    /// for every generated payload field. Drivers override this when a
    /// format's parts are kind-specific (message `blocks` vs `embeds`)
    /// or when generated fields have provider limits stricter than the
    /// variant bounds (e.g. Slack header text, Discord content).
    /// Selection must never truncate to fit; an unrepresentable format
    /// is skipped for the next preference or fails preflight.
    fn can_represent(&self, notification: &Notification, format: NotificationFormat) -> bool {
        self.supported_formats().contains(&format) && notification.has_format(format)
    }

    /// Builds the request body for `notification` in `format`. Callers
    /// must only pass formats [`Self::can_represent`] accepts.
    fn payload(&self, notification: &Notification, format: NotificationFormat) -> Value;
}

fn tags_suffix(tags: &[String]) -> String {
    if tags.is_empty() {
        String::new()
    } else {
        format!("\nTags: {}", tags.join(", "))
    }
}

/// `"<title>\n\n<body>"` — the plain-text rendering of the text fallback.
fn plain_text(notification: &Notification) -> String {
    let title = notification.title.as_deref().unwrap_or_default();
    let body = notification.body.as_deref().unwrap_or_default();
    format!("{title}\n\n{body}")
}

/// `"[SEVERITY] <title>\n<body>"` plus a tags line when tags are present.
fn labelled_text(notification: &Notification) -> String {
    let title = notification.title.as_deref().unwrap_or_default();
    let body = notification.body.as_deref().unwrap_or_default();
    format!(
        "[{}] {}\n{}{}",
        notification.severity.label(),
        title,
        body,
        tags_suffix(&notification.tags)
    )
}

fn chars(value: &str) -> usize {
    value.chars().count()
}

/// Whether the text-fallback components are within the request bounds
/// (parse-time limits restated here so programmatically constructed
/// notifications cannot smuggle oversized generated payloads past
/// selection either).
fn text_within_bounds(notification: &Notification) -> bool {
    let (Some(title), Some(body)) = (&notification.title, &notification.body) else {
        return false;
    };
    chars(title) <= MAX_TITLE_CHARS
        && chars(body) <= MAX_BODY_CHARS
        && notification.tags.len() <= MAX_TAGS
        && notification
            .tags
            .iter()
            .all(|tag| chars(tag) <= MAX_TAG_CHARS)
}

fn string_field_chars(value: &Value, key: &str) -> usize {
    value.get(key).and_then(Value::as_str).map_or(0, chars)
}

/// Whether user-supplied Discord embeds fit every Discord embed limit
/// (count, per-field lengths, total characters). Non-object embeds and
/// non-array `fields` are not representable; non-string fields are left
/// for the provider to reject as a normal delivery failure.
fn discord_embeds_representable(embeds: &Value) -> bool {
    let Some(items) = embeds.as_array() else {
        return false;
    };
    if items.len() > DISCORD_MAX_EMBEDS {
        return false;
    }
    let mut total = 0_usize;
    for embed in items {
        let Some(embed) = embed.as_object() else {
            return false;
        };
        let embed = Value::Object(embed.clone());
        if string_field_chars(&embed, "title") > DISCORD_EMBED_TITLE_MAX_CHARS
            || string_field_chars(&embed, "description") > DISCORD_EMBED_DESCRIPTION_MAX_CHARS
        {
            return false;
        }
        if let Some(footer) = embed.get("footer")
            && string_field_chars(footer, "text") > DISCORD_EMBED_FOOTER_MAX_CHARS
        {
            return false;
        }
        if let Some(author) = embed.get("author")
            && string_field_chars(author, "name") > DISCORD_EMBED_AUTHOR_MAX_CHARS
        {
            return false;
        }
        total += string_field_chars(&embed, "title")
            + string_field_chars(&embed, "description")
            + embed
                .get("footer")
                .map_or(0, |footer| string_field_chars(footer, "text"))
            + embed
                .get("author")
                .map_or(0, |author| string_field_chars(author, "name"));
        if let Some(fields) = embed.get("fields") {
            let Some(fields) = fields.as_array() else {
                return false;
            };
            if fields.len() > DISCORD_EMBED_FIELDS_MAX {
                return false;
            }
            for field in fields {
                if string_field_chars(field, "name") > DISCORD_FIELD_NAME_MAX_CHARS
                    || string_field_chars(field, "value") > DISCORD_FIELD_VALUE_MAX_CHARS
                {
                    return false;
                }
                total += string_field_chars(field, "name") + string_field_chars(field, "value");
            }
        }
        if total > DISCORD_EMBEDS_TOTAL_MAX_CHARS {
            return false;
        }
    }
    total <= DISCORD_EMBEDS_TOTAL_MAX_CHARS
}

fn teams_theme_color(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "0076D7",
        Severity::Warning => "FF8C00",
        Severity::Error => "D13438",
        Severity::Critical => "A4262C",
    }
}

fn discord_color(severity: Severity) -> u32 {
    match severity {
        Severity::Info => 0x34_98_DB,
        Severity::Warning => 0xF3_9C_12,
        Severity::Error => 0xE7_4C_3C,
        Severity::Critical => 0x99_19_63,
    }
}

fn teams_card(
    severity: Severity,
    summary: &str,
    title: Option<&str>,
    text: &str,
    facts: &Value,
) -> Value {
    let mut section = json!({ "text": text });
    if let Some(title) = title {
        section["activityTitle"] = json!(title);
    }
    section["activitySubtitle"] = json!(format!("Severity: {}", severity.as_str()));
    section["facts"] = facts.clone();
    json!({
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": teams_theme_color(severity),
        "summary": summary,
        "sections": [section],
    })
}

fn card_facts_value(card: &CardVariant) -> Value {
    json!(
        card.facts
            .iter()
            .map(|fact| json!({ "name": fact.name, "value": fact.value }))
            .collect::<Vec<_>>()
    )
}

/// Driver for generic JSON webhooks.
///
/// Formats: `webhook` (the caller's `webhook.payload` object sent
/// verbatim — no envelope is added) and the legacy `text` envelope
/// `{"title","body","text","severity","tags"}`.
#[derive(Debug, Default)]
pub struct GenericWebhookDriver;

const WEBHOOK_FORMATS: &[NotificationFormat] =
    &[NotificationFormat::Webhook, NotificationFormat::Text];

impl NotificationDriver for GenericWebhookDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Webhook
    }

    fn supported_formats(&self) -> &'static [NotificationFormat] {
        WEBHOOK_FORMATS
    }

    fn can_represent(&self, notification: &Notification, format: NotificationFormat) -> bool {
        match format {
            NotificationFormat::Webhook => notification
                .webhook_payload
                .as_ref()
                .is_some_and(Value::is_object),
            NotificationFormat::Text => text_within_bounds(notification),
            _ => false,
        }
    }

    fn payload(&self, notification: &Notification, format: NotificationFormat) -> Value {
        match format {
            NotificationFormat::Webhook => notification
                .webhook_payload
                .clone()
                .unwrap_or_else(|| json!({})),
            _ => json!({
                "title": notification.title,
                "body": notification.body,
                "text": plain_text(notification),
                "severity": notification.severity.as_str(),
                "tags": notification.tags,
            }),
        }
    }
}

/// Driver for Slack incoming webhooks.
///
/// Formats, in preference order: `message` (native `text`/`blocks`
/// object sent directly; not representable when it carries `embeds`),
/// `card` (Block Kit header/section/facts blocks with a text fallback),
/// `markdown` (verbatim `text`, Slack mrkdwn), legacy `text`.
#[derive(Debug, Default)]
pub struct SlackDriver;

const SLACK_FORMATS: &[NotificationFormat] = &[
    NotificationFormat::Message,
    NotificationFormat::Card,
    NotificationFormat::Markdown,
    NotificationFormat::Text,
];

impl NotificationDriver for SlackDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Slack
    }

    fn supported_formats(&self) -> &'static [NotificationFormat] {
        SLACK_FORMATS
    }

    fn can_represent(&self, notification: &Notification, format: NotificationFormat) -> bool {
        match format {
            NotificationFormat::Message => {
                let Some(message) = &notification.message else {
                    return false;
                };
                if message.embeds.is_some() {
                    return false;
                }
                if message
                    .text
                    .as_ref()
                    .is_some_and(|text| chars(text) > MAX_MESSAGE_TEXT_CHARS)
                {
                    return false;
                }
                match &message.blocks {
                    None => true,
                    Some(blocks) => blocks.as_array().is_some_and(|items| {
                        items.len() <= SLACK_MAX_BLOCKS && items.iter().all(Value::is_object)
                    }),
                }
            }
            NotificationFormat::Card => {
                let Some(card) = &notification.card else {
                    return false;
                };
                // Generated Block Kit: header text is card.title (≤150),
                // section text is card.text (≤3000), one section field
                // per fact ("*{name}*\n{value}", ≤2000 each, ≤10 fields).
                // The text fallback is derived from the same bounded
                // inputs (<6,000 chars worst case), below any Slack
                // top-level text limit; variant bounds govern it.
                chars(&card.title) <= SLACK_HEADER_TEXT_MAX_CHARS
                    && chars(&card.text) <= SLACK_SECTION_TEXT_MAX_CHARS
                    && card.facts.len() <= SLACK_SECTION_FIELDS_MAX
                    && card.facts.iter().all(|fact| {
                        chars(&fact.name) + chars(&fact.value) + 3 <= SLACK_SECTION_FIELD_MAX_CHARS
                    })
            }
            NotificationFormat::Markdown => notification
                .markdown
                .as_ref()
                .is_some_and(|markdown| chars(markdown) <= MAX_MARKDOWN_CHARS),
            NotificationFormat::Text => text_within_bounds(notification),
            _ => false,
        }
    }

    fn payload(&self, notification: &Notification, format: NotificationFormat) -> Value {
        match format {
            NotificationFormat::Message => {
                let message = notification.message.as_ref().unwrap();
                let mut body = json!({});
                if let Some(text) = &message.text {
                    body["text"] = json!(text);
                }
                if let Some(blocks) = &message.blocks {
                    body["blocks"] = blocks.clone();
                }
                body
            }
            NotificationFormat::Card => {
                let card = notification.card.as_ref().unwrap();
                let mut blocks = json!([
                    {
                        "type": "header",
                        "text": { "type": "plain_text", "text": card.title }
                    },
                    {
                        "type": "section",
                        "text": { "type": "mrkdwn", "text": card.text }
                    }
                ]);
                if !card.facts.is_empty() {
                    let fields: Vec<Value> = card
                        .facts
                        .iter()
                        .map(|fact| json!({ "type": "mrkdwn", "text": format!("*{}*\n{}", fact.name, fact.value) }))
                        .collect();
                    blocks
                        .as_array_mut()
                        .unwrap()
                        .push(json!({ "type": "section", "fields": fields }));
                }
                let mut fallback = format!(
                    "[{}] {}\n{}",
                    notification.severity.label(),
                    card.title,
                    card.text
                );
                for fact in &card.facts {
                    let _ = write!(fallback, "\n{}: {}", fact.name, fact.value);
                }
                json!({ "text": fallback, "blocks": blocks })
            }
            NotificationFormat::Markdown => json!({ "text": notification.markdown }),
            _ => json!({ "text": labelled_text(notification) }),
        }
    }
}

/// Driver for Discord webhooks.
///
/// Formats, in preference order: `message` (native `content`/`embeds`
/// object; not representable when it carries `blocks`), `card` (one
/// embed with fact fields), `markdown` (verbatim `content`, Discord
/// markdown), legacy `text` (`content` plus one embed).
#[derive(Debug, Default)]
pub struct DiscordDriver;

const DISCORD_FORMATS: &[NotificationFormat] = &[
    NotificationFormat::Message,
    NotificationFormat::Card,
    NotificationFormat::Markdown,
    NotificationFormat::Text,
];

impl NotificationDriver for DiscordDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Discord
    }

    fn supported_formats(&self) -> &'static [NotificationFormat] {
        DISCORD_FORMATS
    }

    fn can_represent(&self, notification: &Notification, format: NotificationFormat) -> bool {
        match format {
            NotificationFormat::Message => {
                let Some(message) = &notification.message else {
                    return false;
                };
                if message.blocks.is_some() {
                    return false;
                }
                if message
                    .text
                    .as_ref()
                    .is_some_and(|text| chars(text) > DISCORD_CONTENT_MAX_CHARS)
                {
                    return false;
                }
                message
                    .embeds
                    .as_ref()
                    .is_none_or(discord_embeds_representable)
            }
            NotificationFormat::Card => {
                let Some(card) = &notification.card else {
                    return false;
                };
                let total = chars(&card.title)
                    + chars(&card.text)
                    + card
                        .facts
                        .iter()
                        .map(|fact| chars(&fact.name) + chars(&fact.value))
                        .sum::<usize>();
                chars(&card.title) <= DISCORD_EMBED_TITLE_MAX_CHARS
                    && chars(&card.text) <= DISCORD_EMBED_DESCRIPTION_MAX_CHARS
                    && card.facts.len() <= DISCORD_EMBED_FIELDS_MAX
                    && card.facts.iter().all(|fact| {
                        chars(&fact.name) <= DISCORD_FIELD_NAME_MAX_CHARS
                            && chars(&fact.value) <= DISCORD_FIELD_VALUE_MAX_CHARS
                    })
                    && total <= DISCORD_EMBEDS_TOTAL_MAX_CHARS
            }
            NotificationFormat::Markdown => notification
                .markdown
                .as_ref()
                .is_some_and(|markdown| chars(markdown) <= DISCORD_CONTENT_MAX_CHARS),
            NotificationFormat::Text => {
                text_within_bounds(notification)
                    && chars(&labelled_text(notification)) <= DISCORD_CONTENT_MAX_CHARS
            }
            _ => false,
        }
    }

    fn payload(&self, notification: &Notification, format: NotificationFormat) -> Value {
        match format {
            NotificationFormat::Message => {
                let message = notification.message.as_ref().unwrap();
                let mut body = json!({});
                if let Some(text) = &message.text {
                    body["content"] = json!(text);
                }
                if let Some(embeds) = &message.embeds {
                    body["embeds"] = embeds.clone();
                }
                body
            }
            NotificationFormat::Card => {
                let card = notification.card.as_ref().unwrap();
                let fields: Vec<Value> = card
                    .facts
                    .iter()
                    .map(|fact| json!({ "name": fact.name, "value": fact.value, "inline": false }))
                    .collect();
                let mut embed = json!({
                    "title": card.title,
                    "description": card.text,
                    "color": discord_color(notification.severity),
                });
                if !fields.is_empty() {
                    embed["fields"] = json!(fields);
                }
                json!({ "embeds": [embed] })
            }
            NotificationFormat::Markdown => json!({ "content": notification.markdown }),
            _ => json!({
                "content": labelled_text(notification),
                "embeds": [{
                    "title": notification.title,
                    "description": notification.body,
                    "color": discord_color(notification.severity),
                }],
            }),
        }
    }
}

/// Driver for Microsoft Teams webhooks (legacy `MessageCard` shape).
///
/// Formats, in preference order: `card` (`MessageCard` built from the
/// card variant), `markdown` (verbatim markdown in the section text;
/// first line reused as the card summary), legacy `text` (`MessageCard`
/// from the title/body pair). `message` is not supported: Teams'
/// native shape is the card.
#[derive(Debug, Default)]
pub struct TeamsDriver;

const TEAMS_FORMATS: &[NotificationFormat] = &[
    NotificationFormat::Card,
    NotificationFormat::Markdown,
    NotificationFormat::Text,
];

impl NotificationDriver for TeamsDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Teams
    }

    fn supported_formats(&self) -> &'static [NotificationFormat] {
        TEAMS_FORMATS
    }

    fn can_represent(&self, notification: &Notification, format: NotificationFormat) -> bool {
        // The legacy `MessageCard` reference publishes no per-field
        // character limits for summary/title/text/facts, so the variant
        // bounds themselves are the binding generated-payload limits
        // (restated here for programmatically built notifications).
        // For markdown the full text rides in the section; the summary
        // is only its first line, duplicated, never the sole carrier.
        match format {
            NotificationFormat::Card => notification.card.as_ref().is_some_and(|card| {
                chars(&card.title) <= MAX_CARD_TITLE_CHARS
                    && chars(&card.text) <= MAX_CARD_TEXT_CHARS
                    && card.facts.len() <= MAX_CARD_FACTS
                    && card.facts.iter().all(|fact| {
                        chars(&fact.name) <= MAX_CARD_FACT_NAME_CHARS
                            && chars(&fact.value) <= MAX_CARD_FACT_VALUE_CHARS
                    })
            }),
            NotificationFormat::Markdown => notification
                .markdown
                .as_ref()
                .is_some_and(|markdown| chars(markdown) <= MAX_MARKDOWN_CHARS),
            NotificationFormat::Text => text_within_bounds(notification),
            _ => false,
        }
    }

    fn payload(&self, notification: &Notification, format: NotificationFormat) -> Value {
        match format {
            NotificationFormat::Card => {
                let card = notification.card.as_ref().unwrap();
                teams_card(
                    notification.severity,
                    &card.title,
                    Some(&card.title),
                    &card.text,
                    &card_facts_value(card),
                )
            }
            NotificationFormat::Markdown => {
                let markdown = notification.markdown.as_deref().unwrap_or_default();
                let summary = markdown.lines().next().unwrap_or_default();
                teams_card(notification.severity, summary, None, markdown, &json!([]))
            }
            _ => {
                let facts = if notification.tags.is_empty() {
                    json!([])
                } else {
                    json!([{ "name": "Tags", "value": notification.tags.join(", ") }])
                };
                teams_card(
                    notification.severity,
                    notification.title.as_deref().unwrap_or_default(),
                    notification.title.as_deref(),
                    notification.body.as_deref().unwrap_or_default(),
                    &facts,
                )
            }
        }
    }
}

/// Returns the built-in driver for every [`DriverKind`], as trait objects.
#[must_use]
pub fn default_drivers() -> Vec<(DriverKind, Arc<dyn NotificationDriver>)> {
    vec![
        (DriverKind::Webhook, Arc::new(GenericWebhookDriver)),
        (DriverKind::Slack, Arc::new(SlackDriver)),
        (DriverKind::Teams, Arc::new(TeamsDriver)),
        (DriverKind::Discord, Arc::new(DiscordDriver)),
    ]
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn legacy() -> Notification {
        Notification {
            title: Some("Deploy finished".to_owned()),
            body: Some("Build 42 is live.".to_owned()),
            severity: Severity::Warning,
            tags: vec!["prod".to_owned(), "ci".to_owned()],
            destinations: vec!["ops".to_owned()],
            markdown: None,
            html: None,
            card: None,
            message: None,
            email: None,
            push: None,
            webhook_payload: None,
        }
    }

    fn variants() -> Notification {
        let mut n = legacy();
        n.markdown = Some("**Deploy** finished".to_owned());
        n.card = Some(CardVariant {
            title: "Deploy finished".to_owned(),
            text: "Build 42 is live.".to_owned(),
            facts: vec![crate::notification::CardFact {
                name: "Region".to_owned(),
                value: "eu".to_owned(),
            }],
        });
        n.webhook_payload = Some(json!({"custom": [1, null, {"deep": true}]}));
        n
    }

    #[test]
    fn preference_lists_end_with_text() {
        for (driver, expected) in [
            (
                GenericWebhookDriver.supported_formats().to_vec(),
                vec![NotificationFormat::Webhook, NotificationFormat::Text],
            ),
            (
                SlackDriver.supported_formats().to_vec(),
                vec![
                    NotificationFormat::Message,
                    NotificationFormat::Card,
                    NotificationFormat::Markdown,
                    NotificationFormat::Text,
                ],
            ),
            (
                DiscordDriver.supported_formats().to_vec(),
                vec![
                    NotificationFormat::Message,
                    NotificationFormat::Card,
                    NotificationFormat::Markdown,
                    NotificationFormat::Text,
                ],
            ),
            (
                TeamsDriver.supported_formats().to_vec(),
                vec![
                    NotificationFormat::Card,
                    NotificationFormat::Markdown,
                    NotificationFormat::Text,
                ],
            ),
        ] {
            assert_eq!(driver, expected);
            assert_eq!(*expected.last().unwrap(), NotificationFormat::Text);
        }
        // html/email/push are claimed by no built-in driver.
        for formats in [
            WEBHOOK_FORMATS,
            SLACK_FORMATS,
            DISCORD_FORMATS,
            TEAMS_FORMATS,
        ] {
            for unsupported in [
                NotificationFormat::Html,
                NotificationFormat::Email,
                NotificationFormat::Push,
            ] {
                assert!(!formats.contains(&unsupported));
            }
        }
    }

    #[test]
    fn generic_webhook_payload_is_sent_verbatim_and_text_is_legacy_envelope() {
        let n = variants();
        let p = GenericWebhookDriver.payload(&n, NotificationFormat::Webhook);
        assert_eq!(p, json!({"custom": [1, null, {"deep": true}]}));
        assert!(p.get("title").is_none(), "no envelope may be added: {p}");

        let p = GenericWebhookDriver.payload(&legacy(), NotificationFormat::Text);
        assert_eq!(p["title"], "Deploy finished");
        assert_eq!(p["text"], "Deploy finished\n\nBuild 42 is live.");
        assert_eq!(p["severity"], "warning");
        assert_eq!(p["tags"], json!(["prod", "ci"]));
    }

    #[test]
    fn slack_card_becomes_block_kit_with_text_fallback() {
        let p = SlackDriver.payload(&variants(), NotificationFormat::Card);
        assert_eq!(p["blocks"][0]["type"], "header");
        assert_eq!(p["blocks"][0]["text"]["text"], "Deploy finished");
        assert_eq!(p["blocks"][1]["text"]["text"], "Build 42 is live.");
        assert_eq!(p["blocks"][2]["fields"][0]["text"], "*Region*\neu");
        assert!(
            p["text"]
                .as_str()
                .unwrap()
                .starts_with("[WARNING] Deploy finished")
        );
        assert!(p["text"].as_str().unwrap().contains("Region: eu"));
    }

    #[test]
    fn slack_markdown_and_legacy_text() {
        let n = variants();
        assert_eq!(
            SlackDriver.payload(&n, NotificationFormat::Markdown)["text"],
            "**Deploy** finished"
        );
        assert_eq!(
            SlackDriver.payload(&legacy(), NotificationFormat::Text)["text"],
            "[WARNING] Deploy finished\nBuild 42 is live.\nTags: prod, ci"
        );
    }

    #[test]
    fn discord_card_becomes_embed_with_fields() {
        let p = DiscordDriver.payload(&variants(), NotificationFormat::Card);
        assert_eq!(p["embeds"][0]["title"], "Deploy finished");
        assert_eq!(p["embeds"][0]["fields"][0]["value"], "eu");
        assert!(p.get("content").is_none());
    }

    #[test]
    fn teams_card_and_markdown() {
        let n = variants();
        let p = TeamsDriver.payload(&n, NotificationFormat::Card);
        assert_eq!(p["@type"], "MessageCard");
        assert_eq!(p["themeColor"], "FF8C00");
        assert_eq!(p["sections"][0]["facts"][0]["value"], "eu");

        let p = TeamsDriver.payload(&n, NotificationFormat::Markdown);
        assert_eq!(p["summary"], "**Deploy** finished");
        assert_eq!(p["sections"][0]["text"], "**Deploy** finished");
        assert!(p["sections"][0].get("activityTitle").is_none());
    }

    #[test]
    fn message_representability_is_part_specific() {
        let mut with_embeds = legacy();
        with_embeds.message = Some(crate::notification::MessageVariant {
            text: Some("hi".to_owned()),
            blocks: None,
            embeds: Some(json!([{"title": "x"}])),
        });
        assert!(!SlackDriver.can_represent(&with_embeds, NotificationFormat::Message));
        assert!(DiscordDriver.can_represent(&with_embeds, NotificationFormat::Message));
        let p = DiscordDriver.payload(&with_embeds, NotificationFormat::Message);
        assert_eq!(p["content"], "hi");
        assert_eq!(p["embeds"][0]["title"], "x");

        let mut with_blocks = legacy();
        with_blocks.message = Some(crate::notification::MessageVariant {
            text: None,
            blocks: Some(json!([{"type": "section"}])),
            embeds: None,
        });
        assert!(SlackDriver.can_represent(&with_blocks, NotificationFormat::Message));
        assert!(!DiscordDriver.can_represent(&with_blocks, NotificationFormat::Message));
        let p = SlackDriver.payload(&with_blocks, NotificationFormat::Message);
        assert_eq!(p, json!({"blocks": [{"type": "section"}]}));
    }

    fn with_card(
        title: String,
        text: String,
        facts: Vec<crate::notification::CardFact>,
    ) -> Notification {
        let mut n = legacy();
        n.card = Some(CardVariant { title, text, facts });
        n
    }

    #[test]
    fn slack_card_provider_limits_are_enforced_at_boundaries() {
        // Header block: card.title becomes the header text (max 150).
        let at = with_card("a".repeat(150), "body".to_owned(), vec![]);
        assert!(SlackDriver.can_represent(&at, NotificationFormat::Card));
        let over = with_card("a".repeat(151), "body".to_owned(), vec![]);
        assert!(!SlackDriver.can_represent(&over, NotificationFormat::Card));
        // Section text: card.text (max 3000).
        let at = with_card("t".to_owned(), "b".repeat(3_000), vec![]);
        assert!(SlackDriver.can_represent(&at, NotificationFormat::Card));
        let over = with_card("t".to_owned(), "b".repeat(3_001), vec![]);
        assert!(!SlackDriver.can_represent(&over, NotificationFormat::Card));
        // Section field: generated "*{name}*\n{value}" (max 2000):
        // 1 + 64 + 1 + 1 + 1933 = 2000 exactly; 1934 is over.
        let fact = |value_len: usize| crate::notification::CardFact {
            name: "n".repeat(64),
            value: "v".repeat(value_len),
        };
        let at = with_card("t".to_owned(), "b".to_owned(), vec![fact(1_933)]);
        assert!(SlackDriver.can_represent(&at, NotificationFormat::Card));
        let over = with_card("t".to_owned(), "b".to_owned(), vec![fact(1_934)]);
        assert!(!SlackDriver.can_represent(&over, NotificationFormat::Card));
    }

    #[test]
    fn slack_message_block_count_and_shape_limits() {
        let mut n = legacy();
        let blocks = |count: usize| {
            json!(
                (0..count)
                    .map(|_| json!({"type": "section"}))
                    .collect::<Vec<_>>()
            )
        };
        n.message = Some(crate::notification::MessageVariant {
            text: None,
            blocks: Some(blocks(50)),
            embeds: None,
        });
        assert!(SlackDriver.can_represent(&n, NotificationFormat::Message));
        n.message = Some(crate::notification::MessageVariant {
            text: None,
            blocks: Some(blocks(51)),
            embeds: None,
        });
        assert!(!SlackDriver.can_represent(&n, NotificationFormat::Message));
        n.message = Some(crate::notification::MessageVariant {
            text: None,
            blocks: Some(json!([42])),
            embeds: None,
        });
        assert!(!SlackDriver.can_represent(&n, NotificationFormat::Message));
    }

    #[test]
    fn discord_content_limits_are_enforced_at_boundaries() {
        let mut n = legacy();
        n.markdown = Some("m".repeat(DISCORD_CONTENT_MAX_CHARS));
        assert!(DiscordDriver.can_represent(&n, NotificationFormat::Markdown));
        n.markdown = Some("m".repeat(DISCORD_CONTENT_MAX_CHARS + 1));
        assert!(!DiscordDriver.can_represent(&n, NotificationFormat::Markdown));

        // Legacy text: labelled content is "[INFO] " (7) + title + "\n" + body.
        let mut text_n = legacy();
        text_n.severity = Severity::Info;
        text_n.tags = vec![];
        text_n.title = Some("t".repeat(200));
        text_n.body = Some("b".repeat(1_792));
        assert_eq!(chars(&labelled_text(&text_n)), 2_000);
        assert!(DiscordDriver.can_represent(&text_n, NotificationFormat::Text));
        text_n.body = Some("b".repeat(1_793));
        assert!(!DiscordDriver.can_represent(&text_n, NotificationFormat::Text));

        // Message text becomes content too.
        let mut msg = legacy();
        msg.message = Some(crate::notification::MessageVariant {
            text: Some("x".repeat(2_001)),
            blocks: None,
            embeds: None,
        });
        assert!(!DiscordDriver.can_represent(&msg, NotificationFormat::Message));
    }

    #[test]
    fn discord_card_total_embed_chars_boundary() {
        // title 200 + text 4000 + 8 * (name 64 + value 161) = 6000 exactly.
        let facts = |value_len: usize| {
            (0..8)
                .map(|_| crate::notification::CardFact {
                    name: "n".repeat(64),
                    value: "v".repeat(value_len),
                })
                .collect::<Vec<_>>()
        };
        let at = with_card("t".repeat(200), "b".repeat(4_000), facts(161));
        assert!(DiscordDriver.can_represent(&at, NotificationFormat::Card));
        let over = with_card("t".repeat(200), "b".repeat(4_000), facts(162));
        assert!(!DiscordDriver.can_represent(&over, NotificationFormat::Card));
    }

    #[test]
    fn discord_message_embed_limits() {
        let mut n = legacy();
        let mut with_embeds = |embeds: Value| {
            n.message = Some(crate::notification::MessageVariant {
                text: Some("hi".to_owned()),
                blocks: None,
                embeds: Some(embeds),
            });
            DiscordDriver.can_represent(&n, NotificationFormat::Message)
        };
        assert!(with_embeds(json!([{"title": "t"}])));
        assert!(!with_embeds(json!(
            (0..11).map(|_| json!({"title": "t"})).collect::<Vec<_>>()
        )));
        assert!(!with_embeds(json!([{"title": "t".repeat(257)}])));
        assert!(with_embeds(json!([{"title": "t".repeat(256)}])));
        // Total across embeds: 3001 + 3000 chars of description > 6000.
        assert!(!with_embeds(json!([
            {"description": "d".repeat(3_001)},
            {"description": "d".repeat(3_000)}
        ])));
        assert!(with_embeds(json!([
            {"description": "d".repeat(3_000)},
            {"description": "d".repeat(3_000)}
        ])));
        assert!(!with_embeds(json!(["not-an-object"])));
    }

    #[test]
    fn kinds_parse_and_round_trip() {
        for kind in [
            DriverKind::Webhook,
            DriverKind::Slack,
            DriverKind::Teams,
            DriverKind::Discord,
        ] {
            assert_eq!(DriverKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(DriverKind::parse("generic"), Some(DriverKind::Webhook));
        assert_eq!(DriverKind::parse("email"), None);
    }
}
