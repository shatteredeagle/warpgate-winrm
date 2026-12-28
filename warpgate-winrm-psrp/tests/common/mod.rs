//! Helpers shared by the integration tests and the `dump` example.
#![allow(dead_code)]

use warpgate_winrm_psrp::{Direction, PayloadKind};

#[derive(Clone, Debug)]
pub struct Payload {
    pub dir: Direction,
    pub kind: PayloadKind,
    pub b64: String,
}

pub fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// Loads a `{"dir":"c2s"|"s2c","kind":"stream"|"plain","b64":".."}` JSON-lines fixture.
pub fn load_fixture(name: &str) -> Vec<Payload> {
    let text = std::fs::read_to_string(fixture_path(name)).expect("fixture");
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).expect("json");
            Payload {
                dir: if v["dir"] == "c2s" {
                    Direction::ClientToServer
                } else {
                    Direction::ServerToClient
                },
                kind: if v["kind"] == "stream" {
                    PayloadKind::Stream
                } else {
                    PayloadKind::Plain
                },
                b64: v["b64"].as_str().expect("b64").to_owned(),
            }
        })
        .collect()
}

/// Pulls the PSRP payloads out of one WS-Man XML document: `rsp:Stream`, `creationXml` and
/// command `Arguments` text, in document order. Plain text scanning is enough for the shapes
/// Windows and pypsrp produce.
pub fn payloads_from_xml(xml: &str, dir: Direction) -> Vec<Payload> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(lt) = rest.find('<') {
        let tail = &rest[lt + 1..];
        let Some(gt) = tail.find('>') else { break };
        let tag = &tail[..gt];
        let name = tag
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        let local = name.rsplit(':').next().unwrap_or("");
        let selfclosing = tag.ends_with('/');
        let kind = match local {
            "Stream" => Some(PayloadKind::Stream),
            "creationXml" | "Arguments" => Some(PayloadKind::Plain),
            _ => None,
        };
        rest = &tail[gt + 1..];
        if let (Some(kind), false) = (kind, selfclosing) {
            if let Some(end) = rest.find('<') {
                let text = rest[..end].trim();
                if text.len() >= 4 {
                    out.push(Payload {
                        dir,
                        kind,
                        b64: text.to_owned(),
                    });
                }
            }
        }
    }
    out
}

/// Reads a Warpgate WinRM recording (`data.ndjson`) into payloads, request before response.
pub fn load_recording(path: &std::path::Path) -> Vec<Payload> {
    let text = std::fs::read_to_string(path).expect("recording");
    let mut out = Vec::new();
    for l in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(l) else {
            continue;
        };
        if let Some(x) = v["request_xml"].as_str() {
            out.extend(payloads_from_xml(x, Direction::ClientToServer));
        }
        if let Some(x) = v["response_xml"].as_str() {
            out.extend(payloads_from_xml(x, Direction::ServerToClient));
        }
    }
    out
}
