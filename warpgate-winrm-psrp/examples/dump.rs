//! Prints what the decoder makes of PSRP traffic.
//!
//! usage: `cargo run -p warpgate-winrm-psrp --example dump -- <fixture.jsonl | recording data.ndjson> [--events]`
//!
//! Fixtures are JSON lines `{"dir","kind","b64"}`; anything whose first line has `request_xml` is
//! read as a Warpgate WinRM recording.

#[path = "../tests/common/mod.rs"]
mod common;

use warpgate_winrm_psrp::{Event, Session, SessionConfig};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(path) = args.first() else {
        eprintln!("usage: dump <fixture.jsonl|data.ndjson> [--events]");
        return;
    };
    let show_events = args.iter().any(|a| a == "--events");
    let p = std::path::Path::new(path);
    let first = std::fs::read_to_string(p).unwrap_or_default();
    let payloads = if first
        .lines()
        .next()
        .is_some_and(|l| l.contains("request_xml"))
    {
        common::load_recording(p)
    } else {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        common::load_fixture(name)
    };
    let mut s = Session::new(SessionConfig::default());
    for pl in payloads {
        for ev in s.feed_base64(pl.dir, pl.kind, &pl.b64) {
            match ev {
                Event::Terminal(t) => print!("{t}"),
                Event::Message(m) if show_events => {
                    println!(
                        "\n[{:?} {} {:?}]",
                        m.direction,
                        m.message.message_type.label(),
                        m.body
                    );
                }
                Event::Problem { direction, problem } => {
                    println!("\n[problem {direction:?}: {problem}]")
                }
                Event::Message(_) => {}
            }
        }
    }
}
