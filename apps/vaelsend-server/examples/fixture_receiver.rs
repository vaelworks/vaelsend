//! Fake local destination receiver for runnable `VaelSend` examples.
//!
//! Listens on loopback and answers by path suffix:
//!
//! - `…/ok`        → `200 {"ok":true}`
//! - `…/fail`      → `500`
//! - `…/redirect`  → `302` with `Location: …/ok` (`VaelSend` must not follow)
//! - `…/slow`      → `200` after a 10 second delay (timeout demo)
//! - `…/capture`   → `200`, prints the request body to stdout
//! - `…/drop`      → closes the connection with no response (transport-drop demo)
//! - anything else → `404`
//!
//! Usage: `cargo run -p vaelsend-server --example fixture_receiver [--bind 127.0.0.1:18081]`
//!
//! This is a demo/testing tool, not part of the server.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut bind = "127.0.0.1:18081".to_owned();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bind" => {
                bind = args.next().unwrap_or_else(|| {
                    eprintln!("usage: fixture_receiver [--bind 127.0.0.1:18081]");
                    std::process::exit(2);
                });
            }
            "--help" | "-h" => {
                println!("usage: fixture_receiver [--bind 127.0.0.1:18081]");
                return Ok(());
            }
            _ => {
                eprintln!("usage: fixture_receiver [--bind 127.0.0.1:18081]");
                std::process::exit(2);
            }
        }
    }
    let addr: SocketAddr = bind.parse()?;
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::other("fixture_receiver binds loopback only").into());
    }
    let listener = TcpListener::bind(addr).await?;
    println!(
        "fixture_receiver listening on http://{}",
        listener.local_addr()?
    );
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(async move {
            let _ = handle(stream).await;
        });
    }
}

struct Request {
    path: String,
    body: String,
}

async fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let header_end;
    let content_length;
    loop {
        if let Some(pos) = find_subsequence(&buffer, b"\r\n\r\n") {
            header_end = pos + 4;
            let head = String::from_utf8_lossy(&buffer[..pos]).to_lowercase();
            content_length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            break;
        }
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => return None,
            Ok(Ok(n)) => buffer.extend_from_slice(&chunk[..n]),
        }
        if buffer.len() > 1024 * 1024 {
            return None;
        }
    }
    while buffer.len() < header_end + content_length {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => break,
            Ok(Ok(n)) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
    let head = String::from_utf8_lossy(&buffer[..header_end.min(buffer.len())]).to_string();
    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
    let body = String::from_utf8_lossy(&buffer[header_end.min(buffer.len())..]).to_string();
    Some(Request { path, body })
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn respond(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
    location: Option<&str>,
) {
    let mut response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    if let Some(location) = location {
        let _ = write!(response, "location: {location}\r\n");
    }
    response.push_str("\r\n");
    response.push_str(body);
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn handle(mut stream: TcpStream) -> std::io::Result<()> {
    let Some(request) = read_request(&mut stream).await else {
        return Ok(());
    };
    println!("fixture_receiver {} body={}", request.path, request.body);
    if request.path.ends_with("/drop") {
        // Close with no response: exercises at-most-one-attempt transport
        // behavior (VaelSend must not retry the attempt).
        return Ok(());
    } else if request.path.ends_with("/ok") {
        respond(&mut stream, 200, "OK", r#"{"ok":true}"#, None).await;
    } else if request.path.ends_with("/fail") {
        respond(
            &mut stream,
            500,
            "Internal Server Error",
            r#"{"error":"fixture failure"}"#,
            None,
        )
        .await;
    } else if request.path.ends_with("/redirect") {
        respond(&mut stream, 302, "Found", "{}", Some("/ok")).await;
    } else if request.path.ends_with("/slow") {
        tokio::time::sleep(Duration::from_secs(10)).await;
        respond(&mut stream, 200, "OK", r#"{"ok":true}"#, None).await;
    } else if request.path.ends_with("/capture") {
        respond(&mut stream, 200, "OK", r#"{"ok":true}"#, None).await;
    } else {
        respond(&mut stream, 404, "Not Found", "{}", None).await;
    }
    Ok(())
}
