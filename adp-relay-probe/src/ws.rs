//! Raw NIP-01 relay session over a WebSocket.
//!
//! Every relay message (EVENT, EOSE, CLOSED, OK, AUTH, NOTICE) is observed
//! verbatim; nothing is retried, authenticated or interpreted beyond what the
//! probe needs.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use nostr_sdk::Event;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::classify::{closed_status, AckStatus, MessagePrefix, QueryStatus};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Grace period for the close handshake; never blocks a probe for long.
const CLOSE_GRACE: Duration = Duration::from_millis(500);

pub struct RelaySession {
    socket: Socket,
    auth_challenge: Option<String>,
    notices: Vec<String>,
}

enum RecvError {
    Timeout,
    Disconnected(String),
}

/// Outcome of a `REQ` subscription.
#[derive(Debug, Clone)]
pub struct ReqOutcome {
    pub status: QueryStatus,
    /// Events with valid ids and signatures, deduplicated by id.
    pub events: Vec<Event>,
    /// Events that failed to parse or verify.
    pub invalid_events: usize,
    pub latency_ms: u64,
    /// Whether an `AUTH` challenge was seen on this connection so far.
    pub auth_challenge: bool,
}

/// Outcome of publishing one event.
#[derive(Debug, Clone, Serialize)]
pub struct PublishOutcome {
    pub event_id: String,
    pub kind: u16,
    pub ack: AckStatus,
    pub message: String,
    pub prefix: MessagePrefix,
    pub latency_ms: u64,
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Opens a WebSocket to `url`. Returns the session and connect latency.
pub async fn connect(url: &str, timeout: Duration) -> Result<(RelaySession, u64), String> {
    let start = Instant::now();
    match tokio::time::timeout(timeout, tokio_tungstenite::connect_async(url)).await {
        Err(_) => Err("connect timed out".to_string()),
        Ok(Err(error)) => Err(format!("connect failed: {error}")),
        Ok(Ok((socket, _response))) => Ok((
            RelaySession {
                socket,
                auth_challenge: None,
                notices: Vec::new(),
            },
            elapsed_ms(start),
        )),
    }
}

impl RelaySession {
    pub fn auth_challenge(&self) -> Option<&str> {
        self.auth_challenge.as_deref()
    }

    pub fn notices(&self) -> &[String] {
        &self.notices
    }

    async fn send(&mut self, message: Value) -> Result<(), String> {
        self.socket
            .send(Message::Text(message.to_string().into()))
            .await
            .map_err(|error| format!("send failed: {error}"))
    }

    /// Next NIP-01 message array other than AUTH/NOTICE (which are recorded
    /// on the session).
    async fn next_message(&mut self, deadline: Instant) -> Result<Vec<Value>, RecvError> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(RecvError::Timeout);
            }
            let frame = match tokio::time::timeout(remaining, self.socket.next()).await {
                Err(_) => return Err(RecvError::Timeout),
                Ok(None) => return Err(RecvError::Disconnected("stream ended".into())),
                Ok(Some(Err(error))) => return Err(RecvError::Disconnected(error.to_string())),
                Ok(Some(Ok(frame))) => frame,
            };
            let text = match frame {
                Message::Text(text) => text,
                Message::Close(_) => {
                    return Err(RecvError::Disconnected("closed by relay".into()));
                }
                _ => continue,
            };
            let Ok(Value::Array(items)) = serde_json::from_str::<Value>(text.as_str()) else {
                continue;
            };
            match items.first().and_then(Value::as_str) {
                Some("AUTH") => {
                    let challenge = items.get(1).and_then(Value::as_str).unwrap_or_default();
                    self.auth_challenge = Some(challenge.to_string());
                }
                Some("NOTICE") => {
                    let notice = items.get(1).and_then(Value::as_str).unwrap_or_default();
                    self.notices.push(notice.to_string());
                }
                Some(_) => return Ok(items),
                None => {}
            }
        }
    }

    /// Sends `REQ` and collects events until EOSE, CLOSED, timeout or
    /// disconnect. Sends `CLOSE` afterwards unless the relay closed it.
    pub async fn req(&mut self, sub_id: &str, filter: Value, timeout: Duration) -> ReqOutcome {
        let start = Instant::now();
        let deadline = start + timeout;
        let mut events: Vec<Event> = Vec::new();
        let mut seen = HashSet::new();
        let mut invalid_events = 0usize;
        let mut relay_closed = false;

        if let Err(error) = self.send(json!(["REQ", sub_id, filter])).await {
            return ReqOutcome {
                status: QueryStatus::Disconnected(error),
                events,
                invalid_events,
                latency_ms: elapsed_ms(start),
                auth_challenge: self.auth_challenge.is_some(),
            };
        }

        let status = loop {
            let items = match self.next_message(deadline).await {
                Ok(items) => items,
                Err(RecvError::Timeout) => {
                    break if self.auth_challenge.is_some() {
                        QueryStatus::AuthRequired(
                            "AUTH challenge received and no EOSE before timeout".into(),
                        )
                    } else {
                        QueryStatus::TimedOut
                    };
                }
                Err(RecvError::Disconnected(error)) => break QueryStatus::Disconnected(error),
            };
            if items.get(1).and_then(Value::as_str) != Some(sub_id) {
                continue;
            }
            match items.first().and_then(Value::as_str) {
                Some("EVENT") => {
                    let parsed = items
                        .get(2)
                        .cloned()
                        .and_then(|raw| serde_json::from_value::<Event>(raw).ok())
                        .filter(|event| event.verify().is_ok());
                    match parsed {
                        Some(event) => {
                            if seen.insert(event.id) {
                                events.push(event);
                            }
                        }
                        None => invalid_events += 1,
                    }
                }
                Some("EOSE") => {
                    break if events.is_empty() {
                        QueryStatus::CompletedEmpty
                    } else {
                        QueryStatus::CompletedWithEvents
                    };
                }
                Some("CLOSED") => {
                    let message = items.get(2).and_then(Value::as_str).unwrap_or_default();
                    relay_closed = true;
                    break closed_status(message);
                }
                _ => {}
            }
        };
        let latency_ms = elapsed_ms(start);

        // The subscription is still open unless the relay sent CLOSED or the
        // connection dropped. Best effort; a failed CLOSE does not matter.
        if !relay_closed && !matches!(status, QueryStatus::Disconnected(_)) {
            let _ = self.send(json!(["CLOSE", sub_id])).await;
        }

        ReqOutcome {
            status,
            events,
            invalid_events,
            latency_ms,
            auth_challenge: self.auth_challenge.is_some(),
        }
    }

    /// Sends `EVENT` and waits for the matching `OK`.
    pub async fn publish(&mut self, event: &Event, timeout: Duration) -> PublishOutcome {
        let start = Instant::now();
        let event_id = event.id.to_hex();
        let outcome = |ack, message: String, start: Instant| PublishOutcome {
            event_id: event.id.to_hex(),
            kind: event.kind.as_u16(),
            ack,
            prefix: crate::classify::classify_prefix(&message),
            message,
            latency_ms: elapsed_ms(start),
        };
        let raw = match serde_json::to_value(event) {
            Ok(raw) => raw,
            Err(error) => {
                return outcome(
                    AckStatus::NoAck,
                    format!("serialize failed: {error}"),
                    start,
                )
            }
        };
        if let Err(error) = self.send(json!(["EVENT", raw])).await {
            return outcome(AckStatus::NoAck, error, start);
        }
        let deadline = start + timeout;
        loop {
            let items = match self.next_message(deadline).await {
                Ok(items) => items,
                Err(RecvError::Timeout) => {
                    return outcome(AckStatus::NoAck, "no OK before timeout".into(), start)
                }
                Err(RecvError::Disconnected(error)) => {
                    return outcome(AckStatus::NoAck, format!("disconnected: {error}"), start)
                }
            };
            if items.first().and_then(Value::as_str) != Some("OK")
                || items.get(1).and_then(Value::as_str) != Some(event_id.as_str())
            {
                continue;
            }
            let accepted = items.get(2).and_then(Value::as_bool).unwrap_or(false);
            let message = items
                .get(3)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let ack = if accepted {
                AckStatus::Accepted
            } else {
                AckStatus::Rejected
            };
            return outcome(ack, message, start);
        }
    }

    /// Closes the connection (best effort, bounded).
    pub async fn close(mut self) {
        let _ = tokio::time::timeout(CLOSE_GRACE, self.socket.close(None)).await;
    }
}
