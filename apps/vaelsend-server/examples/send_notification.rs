//! Minimal `VaelSend` client example (partial failure included by default).
//!
//! Sends one batch to `local-webhook` (fixture `/ok`) and `local-broken`
//! (fixture `/fail`) and prints the ordered results. Expect HTTP 200 with
//! the first destination `accepted` and the second `rejected`.
//!
//! Prerequisites: run `fixture_receiver` and `vaelsend-server` with
//! `config.example.toml` first.
//!
//! Usage:
//! `cargo run -p vaelsend-server --example send_notification [--base URL] [--destinations a,b] [--title T] [--body B] [--severity S] [--tags a,b] [--bearer-token-file PATH]`
//!
//! A bearer credential is read only from a file — `--bearer-token-file
//! PATH`, or `$VAELSEND_BEARER_TOKEN_FILE` — never from argv, so the
//! secret cannot leak through the process list or shell history. It is
//! only needed when the server was started with credentials configured;
//! with local trust (the sample config) no credential is sent.

use std::path::{Path, PathBuf};
use std::time::Duration;

const USAGE: &str = "usage: send_notification [--base URL] [--destinations a,b] [--title T] [--body B] [--severity S] [--tags a,b] [--bearer-token-file PATH]";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut base = "http://127.0.0.1:8080".to_owned();
    let mut destinations = "local-webhook,local-broken".to_owned();
    let mut title = "Deploy finished".to_owned();
    let mut body = "Build 42 is live.".to_owned();
    let mut severity: Option<String> = None;
    let mut tags: Option<String> = None;
    let mut bearer_token_file: Option<PathBuf> =
        std::env::var_os("VAELSEND_BEARER_TOKEN_FILE").map(PathBuf::from);

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut take = |flag: &str| -> String {
            args.next().unwrap_or_else(|| {
                eprintln!("missing value for {flag}");
                std::process::exit(2);
            })
        };
        match arg.as_str() {
            "--base" => base = take("--base"),
            "--destinations" => destinations = take("--destinations"),
            "--title" => title = take("--title"),
            "--body" => body = take("--body"),
            "--severity" => severity = Some(take("--severity")),
            "--tags" => tags = Some(take("--tags")),
            "--bearer-token-file" => {
                bearer_token_file = Some(PathBuf::from(take("--bearer-token-file")));
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => {
                // Never echo the unknown argument: it might be a
                // credential a caller mistakenly passed on the command line.
                eprintln!("{USAGE}");
                std::process::exit(2);
            }
        }
    }

    let destination_names: Vec<String> = destinations
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let tag_names: Vec<String> = tags
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    let mut payload = serde_json::json!({
        "title": title,
        "body": body,
        "destinations": destination_names,
    });
    if let Some(severity) = severity {
        payload["severity"] = serde_json::Value::String(severity);
    }
    if !tag_names.is_empty() {
        payload["tags"] = serde_json::json!(tag_names);
    }

    // The token comes only from its file (bounded, single-newline
    // stripped, validated like a config token); errors are static and
    // name neither the path nor the contents.
    let bearer_token = match &bearer_token_file {
        Some(path) => {
            let raw = vaelsend_server::read_bounded_secret_file(Path::new(path))
                .map_err(|_| std::io::Error::other("cannot read bearer token file"))?;
            Some(vaelsend_server::BearerToken::new(raw).map_err(|_| {
                std::io::Error::other("bearer token file contains an invalid token")
            })?)
        }
        None => None,
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let url = format!("{}/v1/notifications", base.trim_end_matches('/'));
    let mut request = client.post(&url);
    if let Some(token) = &bearer_token {
        request = request.header("authorization", format!("Bearer {}", token.as_str()));
    }
    let response = request.json(&payload).send().await?;
    let status = response.status();
    let text = response.text().await?;
    println!("POST {url} -> {status}");
    println!("{text}");
    // A completed batch is HTTP 200 even when some destinations failed;
    // only transport/validation failures (non-200) are client errors.
    if status.as_u16() == 200 {
        Ok(())
    } else {
        std::process::exit(1);
    }
}
