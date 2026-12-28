//! Hostile-input tests: truncations, bit flips, reordering, absurd lengths, decompression bombs,
//! deep nesting. Deterministic (fixed seeds) so failures reproduce. The assertions are "does not
//! panic" (debug builds also trap arithmetic overflow) and "stays within the configured bounds".

mod common;
#[path = "common/xpress_enc.rs"]
mod xpress_enc;

use base64::Engine as _;
use common::{Payload, load_fixture};
use warpgate_winrm_psrp::clixml::{self, Limits};
use warpgate_winrm_psrp::fragment::{
    FragmentDecoder, FragmentEvent, FragmentLimits, encode_fragment, encode_message,
};
use warpgate_winrm_psrp::text::value_to_text;
use warpgate_winrm_psrp::{
    Compression, Direction, Event, PayloadKind, Problem, Session, SessionConfig,
};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() as usize) % n.max(1)
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn raw(p: &Payload) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(&p.b64)
        .unwrap()
}

fn small_cfg() -> SessionConfig {
    let mut c = SessionConfig::default();
    c.fragments = FragmentLimits {
        max_message_bytes: 64 * 1024,
        max_open_objects: 8,
        max_fragment_len: 256 * 1024,
    };
    c.max_decompressed = 2 << 20;
    c.render.max_output_chars_per_pipeline = 64 * 1024;
    c
}

fn feed_all(s: &mut Session, payloads: &[(Direction, PayloadKind, Vec<u8>)]) -> usize {
    let mut events = 0;
    for (d, k, bytes) in payloads {
        events += s.feed_bytes(*d, *k, bytes).len();
    }
    events
}

fn corpus(name: &str, limit: usize) -> Vec<(Direction, PayloadKind, Vec<u8>)> {
    load_fixture(name)
        .iter()
        .take(limit)
        .map(|p| (p.dir, p.kind, raw(p)))
        .collect()
}

fn mutate(rng: &mut Rng, items: &mut Vec<(Direction, PayloadKind, Vec<u8>)>) {
    match rng.below(7) {
        0 | 1 => {
            // bit flips
            for _ in 0..1 + rng.below(8) {
                let i = rng.below(items.len());
                let b = &mut items[i].2;
                if !b.is_empty() {
                    let j = rng.below(b.len());
                    b[j] ^= 1 << rng.below(8);
                }
            }
        }
        2 => {
            // truncate a payload
            let i = rng.below(items.len());
            let n = rng.below(items[i].2.len() + 1);
            items[i].2.truncate(n);
        }
        3 => {
            // drop a payload
            let i = rng.below(items.len());
            items.remove(i);
        }
        4 => {
            // duplicate or swap
            let i = rng.below(items.len());
            let j = rng.below(items.len());
            if rng.below(2) == 0 {
                let c = items[i].clone();
                items.insert(j, c);
            } else {
                items.swap(i, j);
            }
        }
        5 => {
            // overwrite a run with garbage
            let i = rng.below(items.len());
            let b = &mut items[i].2;
            if !b.is_empty() {
                let at = rng.below(b.len());
                for k in at..(at + 1 + rng.below(64)).min(b.len()) {
                    b[k] = rng.next() as u8;
                }
            }
        }
        _ => {
            // flip the direction (client data as server data)
            let i = rng.below(items.len());
            items[i].0 = match items[i].0 {
                Direction::ClientToServer => Direction::ServerToClient,
                Direction::ServerToClient => Direction::ClientToServer,
            };
        }
    }
}

#[test]
fn mutated_real_sessions_never_panic() {
    let sets = [
        ("warpgate_qa_ps51_b.jsonl", 40usize, 300usize),
        ("pypsrp_host_calls.jsonl", 90, 120),
        ("ps51_long_output_prefix.jsonl", 40, 100),
        ("ps51_big_stdin_prefix.jsonl", 4, 25),
    ];
    for (n, (name, limit, iters)) in sets.into_iter().enumerate() {
        let base = corpus(name, limit);
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ (n as u64 + 1));
        for compression in [Compression::Auto, Compression::Xpress, Compression::None] {
            for _ in 0..iters {
                let mut items = base.clone();
                for _ in 0..1 + rng.below(4) {
                    mutate(&mut rng, &mut items);
                }
                if items.is_empty() {
                    continue;
                }
                let mut cfg = small_cfg();
                cfg.compression = compression;
                let mut s = Session::new(cfg);
                let events = feed_all(&mut s, &items);
                let input: usize = items.iter().map(|i| i.2.len()).sum();
                // Output volume is bounded by the caps, whatever the input.
                assert!(events <= input + 100, "{events} events from {input} bytes");
                assert!(s.incomplete_objects(Direction::ServerToClient) <= 8);
            }
        }
    }
}

#[test]
fn truncation_at_every_offset_of_a_payload() {
    let base = corpus("warpgate_qa_ps51_b.jsonl", 40);
    for (i, (d, k, bytes)) in base.iter().enumerate() {
        let step = (bytes.len() / 60).max(1);
        for cut in (0..=bytes.len()).step_by(step) {
            let mut s = Session::new(small_cfg());
            for (j, (d2, k2, b2)) in base.iter().enumerate() {
                if j == i {
                    s.feed_bytes(*d, *k, &bytes[..cut]);
                } else {
                    s.feed_bytes(*d2, *k2, b2);
                }
            }
        }
    }
}

#[test]
fn clixml_mutations_never_panic_and_stay_bounded() {
    // Collect real CLIXML texts from decoded messages.
    let mut texts: Vec<Vec<u8>> = Vec::new();
    for name in [
        "pypsrp_host_calls.jsonl",
        "warpgate_qa_ps51_b.jsonl",
        "ps51_https_session.jsonl",
    ] {
        let mut cfg = SessionConfig::default();
        cfg.keep_payload = true;
        cfg.render_terminal = false;
        let mut s = Session::new(cfg);
        for p in load_fixture(name) {
            for ev in s.feed_base64(p.dir, p.kind, &p.b64) {
                if let Event::Message(m) = ev {
                    if m.message.payload.len() < 20_000 {
                        texts.push(m.message.payload.clone());
                    }
                }
            }
        }
    }
    assert!(texts.len() > 50);
    let limits = Limits {
        max_depth: 16,
        max_nodes: 5_000,
        max_string_chars: 4096,
        max_total_text: 64 * 1024,
        max_type_tables: 64,
    };
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    for _ in 0..3000 {
        let mut t = texts[rng.below(texts.len())].clone();
        for _ in 0..1 + rng.below(6) {
            match rng.below(4) {
                0 => {
                    let i = rng.below(t.len().max(1));
                    t.truncate(i);
                }
                1 => {
                    if !t.is_empty() {
                        let i = rng.below(t.len());
                        t[i] ^= 1 << rng.below(8);
                    }
                }
                2 => {
                    if !t.is_empty() {
                        let i = rng.below(t.len());
                        t.insert(i, b"<>&;\"'_x"[rng.below(8)]);
                    }
                }
                _ => {
                    let i = rng.below(t.len().max(1));
                    let chunk: Vec<u8> = t
                        .iter()
                        .skip(rng.below(t.len().max(1)))
                        .take(200)
                        .copied()
                        .collect();
                    for (k, b) in chunk.into_iter().enumerate() {
                        t.insert((i + k).min(t.len()), b);
                    }
                }
            }
        }
        let p = clixml::parse(&t, &limits);
        for v in &p.values {
            let (s, _) = value_to_text(v, 10_000);
            assert!(s.chars().count() <= 10_000);
        }
    }
}

#[test]
fn clixml_attack_shapes() {
    let l = Limits::default();
    // Very deep nesting of every container kind.
    for open in [
        "<Obj><MS><Obj N=\"a\">",
        "<Obj><LST>",
        "<Obj><DCT><En><Obj N=\"Key\">",
        "<Objs>",
    ] {
        let s = open.repeat(200_000);
        let p = clixml::parse(s.as_bytes(), &l);
        assert!(p.truncated);
        for v in &p.values {
            let _ = value_to_text(v, 1000);
        }
    }
    // A million siblings.
    let s = format!("<Objs>{}</Objs>", "<I32>1</I32>".repeat(1_000_000));
    let p = clixml::parse(s.as_bytes(), &l);
    assert!(p.truncated);
    assert!(p.values.len() <= l.max_nodes);
    // One enormous string and enormous attribute values.
    let s = format!(
        "<S N=\"{}\">{}</S>",
        "n".repeat(5_000_000),
        "x".repeat(20_000_000)
    );
    let p = clixml::parse(s.as_bytes(), &l);
    assert!(p.truncated);
    assert!(p.values[0].as_str().unwrap().chars().count() <= l.max_string_chars);
    // Entity tricks: DOCTYPE bombs and numeric references to control characters.
    let bomb = "<!DOCTYPE lolz [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\">]><S>&b;&b;&b;&b;</S>";
    let p = clixml::parse(bomb.as_bytes(), &l);
    assert!(p.error.is_some());
    let p = clixml::parse(
        b"<S>&#0;&#x1b;&#xD800;&unknown;&amp;_x0000__xZZZZ__x001B_</S>",
        &l,
    );
    let s = p
        .values
        .first()
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();
    assert!(s.contains('&'));
    // Reference cycles are just references.
    let p = clixml::parse(
        b"<Obj RefId=\"1\"><MS><Ref N=\"self\" RefId=\"1\"/></MS></Obj>",
        &l,
    );
    assert_eq!(p.values.len(), 1);
    // Invalid UTF-8 and NULs.
    let p = clixml::parse(b"<S>\xff\xfe\x00abc\xc3</S>", &l);
    assert_eq!(p.values.len(), 1);
    // Unbalanced and mismatched.
    for s in [
        "</S></S></S>",
        "<S><I32></S></I32>",
        "<",
        "<<<>>>",
        "",
        "\u{feff}",
        "<?xml version='1.0' encoding='utf-16'?><S>x</S>",
    ] {
        let _ = clixml::parse(s.as_bytes(), &l);
    }
}

#[test]
fn fragment_layer_with_random_streams() {
    let mut rng = Rng(77);
    let limits = FragmentLimits {
        max_message_bytes: 1024,
        max_open_objects: 4,
        max_fragment_len: 4096,
    };
    for _ in 0..2000 {
        let n = rng.below(3000);
        let mut bytes: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
        // sprinkle in valid-looking headers
        for _ in 0..rng.below(10) {
            if bytes.len() > 40 {
                let at = rng.below(bytes.len() - 30);
                let frag = encode_fragment(
                    rng.next() % 6,
                    rng.next() % 3,
                    rng.below(2) == 0,
                    rng.below(2) == 0,
                    &vec![7u8; rng.below(100)],
                );
                for (k, b) in frag.iter().enumerate() {
                    if at + k < bytes.len() {
                        bytes[at + k] = *b;
                    }
                }
            }
        }
        let mut d = FragmentDecoder::new(limits.clone());
        let mut out = Vec::new();
        // random chunking
        let mut pos = 0;
        while pos < bytes.len() {
            let take = 1 + rng.below(200);
            let end = (pos + take).min(bytes.len());
            d.push(&bytes[pos..end], &mut out);
            pos = end;
            assert!(d.open_objects() <= 4);
        }
        for e in &out {
            if let FragmentEvent::Message { message, .. } = e {
                assert!(message.payload.len() <= 1024);
            }
        }
    }
}

#[test]
fn many_tiny_fragments_and_interleaving_is_linear() {
    let m = encode_message(2, 0x41004, [0; 16], [0; 16], "<S>x</S>");
    let mut wire = Vec::new();
    for i in 0..100_000u64 {
        wire.extend(encode_fragment(i, 0, true, true, &m));
    }
    let mut d = FragmentDecoder::new(FragmentLimits::default());
    let mut out = Vec::new();
    d.push(&wire, &mut out);
    assert_eq!(out.len(), 100_000);
}

#[test]
fn compression_bomb_through_the_session() {
    let one = xpress_enc::compress_stream(&vec![0u8; 65536], usize::MAX);
    let mut bomb = Vec::new();
    for _ in 0..3000 {
        bomb.extend_from_slice(&one);
    }
    let mut cfg = SessionConfig::default();
    cfg.max_decompressed = 4 << 20;
    cfg.compression = Compression::Xpress;
    let mut s = Session::new(cfg);
    let ev = s.feed_bytes(Direction::ServerToClient, PayloadKind::Stream, &bomb);
    assert!(ev.iter().any(|e| matches!(
        e,
        Event::Problem {
            problem: Problem::Decompress(_),
            ..
        }
    )));
    // The decompressed zeros form fragments with a zero blob length: bounded, no blow-up.
    assert!(ev.len() < 10_000_000);
}

#[test]
fn renderer_output_is_bounded_for_a_firehose() {
    // 200k output messages of 1 KB each in one pipeline.
    let line = "y".repeat(1000);
    let m = encode_message(1, 0x41004, [0; 16], [0; 16], &format!("<S>{line}</S>"));
    let mut cfg = SessionConfig::default();
    cfg.render.max_output_chars_per_pipeline = 256 * 1024;
    let mut s = Session::new(cfg);
    let mut total = 0usize;
    for i in 0..20_000u64 {
        let wire = encode_fragment(i, 0, true, true, &m);
        for ev in s.feed_bytes(Direction::ServerToClient, PayloadKind::Stream, &wire) {
            if let Event::Terminal(t) = ev {
                total += t.len();
            }
        }
    }
    assert!(total < 256 * 1024 + 4096, "{total}");
}

#[test]
fn garbage_base64_and_sizes() {
    let mut s = Session::new(SessionConfig::default());
    for t in [
        "",
        "!!!!",
        "AAAA",
        "====",
        "a",
        "AAAA AAAA\nAAAA",
        &"A".repeat(1000),
    ] {
        let _ = s.feed_base64(Direction::ClientToServer, PayloadKind::Stream, t);
        let _ = s.feed_base64(Direction::ServerToClient, PayloadKind::Plain, t);
    }
    let cfg = SessionConfig {
        max_base64_len: 100,
        ..SessionConfig::default()
    };
    let mut s = Session::new(cfg);
    let ev = s.feed_base64(
        Direction::ClientToServer,
        PayloadKind::Stream,
        &"A".repeat(101),
    );
    assert!(matches!(
        ev.as_slice(),
        [Event::Problem {
            problem: Problem::PayloadTooLarge,
            ..
        }]
    ));
    let _ = b64(&[1, 2, 3]);
}
