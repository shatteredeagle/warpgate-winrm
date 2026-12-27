//! Operation timeout parsing and splitting of bodies that hold several documents.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use warpgate_winrm_soap::{
    Limits, ParseError, is_keepalive_message, parse_envelope, parse_operation_timeout,
    split_documents, split_documents_bounded,
};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn load(name: &str) -> Vec<u8> {
    fs::read(fixture_dir().join(name)).unwrap()
}

#[test]
fn operation_timeout_table() {
    let s = Duration::from_secs;
    let cases: [(&str, Option<Duration>); 20] = [
        ("PT20S", Some(s(20))),
        ("PT20.000S", Some(s(20))),
        ("PT180.000S", Some(s(180))),
        ("PT0.5S", Some(Duration::from_millis(500))),
        ("PT1M30S", Some(s(90))),
        ("PT3M", Some(s(180))),
        ("PT1H", Some(s(3600))),
        ("P0DT0H1M30S", Some(s(90))),
        ("P1D", Some(s(86_400))),
        ("P400D", Some(s(86_400))),
        ("PT99999999999S", Some(s(86_400))),
        ("  PT20S ", Some(s(20))),
        ("", None),
        ("Infinite", None),
        ("PT0S", None),
        ("PT-5S", None),
        ("-PT5S", None),
        ("PT", None),
        ("PT1.2.3S", None),
        ("garbage", None),
    ];
    for (input, want) in cases {
        assert_eq!(parse_operation_timeout(input), want, "{input:?}");
    }
    for hostile in [
        "PT1e9S",
        "PTNaNS",
        "PT\u{0}S",
        "P99999999999999999999999999D",
        "PT.S",
        "PT5",
        "PTS",
    ] {
        assert_eq!(parse_operation_timeout(hostile), None, "{hostile:?}");
    }
    let long = format!("PT{}S", "9".repeat(100_000));
    assert!(parse_operation_timeout(&long).is_none_or(|d| d <= s(86_400)));
}

#[test]
fn header_exposes_the_operation_timeout() {
    for (name, want) in [
        ("winrs_create_req.xml", Some(Duration::from_secs(20))),
        ("identify_req.xml", None),
    ] {
        let env = parse_envelope(&load(name), &Limits::default()).unwrap();
        assert_eq!(env.header.operation_timeout_duration(), want, "{name}");
    }
}

#[test]
fn every_request_fixture_timeout_is_a_positive_duration() {
    let mut seen = 0;
    for entry in fs::read_dir(fixture_dir()).unwrap() {
        let path = entry.unwrap().path();
        let bytes = fs::read(&path).unwrap();
        let Ok(env) = parse_envelope(&bytes, &Limits::default()) else {
            continue;
        };
        if let Some(raw) = &env.header.operation_timeout {
            let d = env.header.operation_timeout_duration();
            assert!(d.is_some_and(|d| !d.is_zero()), "{}: {raw}", path.display());
            seen += 1;
        }
    }
    assert!(seen >= 40, "{seen}");
}

#[test]
fn cancel_and_end_split_into_two_documents() {
    let body = load("ps51_cancel_end_req.xml");
    assert!(matches!(
        parse_envelope(&body, &Limits::default()),
        Err(ParseError::Duplicate(_))
    ));
    let parts = split_documents(&body, 4).unwrap();
    assert_eq!(parts.len(), 2);
    let actions: Vec<_> = parts
        .iter()
        .map(|p| {
            parse_envelope(p, &Limits::default())
                .unwrap()
                .header
                .action
                .unwrap()
        })
        .collect();
    assert!(actions[0].ends_with("/wsman/Cancel"), "{actions:?}");
    assert!(actions[1].ends_with("/wsman/End"), "{actions:?}");
    assert_eq!(parts.concat().len(), body.len());
}

#[test]
fn keepalive_then_answer_splits_and_classifies() {
    let body = load("lab_target_receive_keepalive_then_answer_resp.xml");
    assert!(parse_envelope(&body, &Limits::default()).is_err());
    let parts = split_documents(&body, 8).unwrap();
    assert!(parts.len() >= 2);
    let (last, leading) = parts.split_last().unwrap();
    for p in leading {
        assert!(is_keepalive_message(&[p]));
    }
    assert!(!is_keepalive_message(&[last]));
    for p in &parts {
        parse_envelope(p, &Limits::default()).unwrap();
    }
}

#[test]
fn split_caps() {
    let body = load("ps51_cancel_end_req.xml");
    assert!(split_documents(&body, 1).is_none());
    assert!(split_documents(&body, 2).is_some());
    assert!(split_documents_bounded(&body, 2, body.len()).is_some());
    assert!(split_documents_bounded(&body, 2, body.len() - 1).is_none());
    let single = load("winrs_create_req.xml");
    assert!(split_documents(&single, 4).is_none());
}

#[test]
fn split_refuses_hostile_bodies() {
    let doc = b"<a><b/></a>";
    let many = doc.repeat(10_000);
    assert!(split_documents(&many, 4).is_none());
    assert_eq!(split_documents(&many, 10_000).unwrap().len(), 10_000);
    for bad in [
        &b""[..],
        b"<a></a>junk<b></b>",
        b"<a></a><b/>",
        b"<a></a></b>",
        b"<a></a><b>",
        b"<a></a><!DOCTYPE x><b></b>",
        b"<a></a><![CDATA[x]]><b></b>",
        b"\xff\xfe<\0a\0>\0",
        b"<a></a><b></a>",
    ] {
        assert!(split_documents(bad, 8).is_none(), "{bad:?}");
    }
    let deep = format!("{}{}", "<a>".repeat(100_000), "</a>".repeat(100_000));
    let two = format!("{deep}{deep}");
    let _ = split_documents(two.as_bytes(), 4);
    assert_eq!(
        split_documents(b"<a></a>\n <b></b>\n", 4).map(|p| p.len()),
        Some(2)
    );
}
