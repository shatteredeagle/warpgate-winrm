//! Decoding of real captured PSRP traffic: Windows PowerShell 5.1 against Windows Server 2022
//! (HTTPS and plain HTTP, with and without xpress compression), pypsrp with a host that answers
//! prompts, and exchanges from Warpgate recordings.

mod common;

use common::{Payload, load_fixture};
use warpgate_winrm_psrp::{
    Body, Compression, Direction, Event, MessageType, PayloadKind, PipelineStateKind, Problem,
    Session, SessionConfig,
};

struct Run {
    terminal: String,
    messages: Vec<warpgate_winrm_psrp::MessageEvent>,
    problems: Vec<(Direction, Problem)>,
    session: Session,
}

fn run_with(payloads: &[Payload], cfg: SessionConfig) -> Run {
    let mut s = Session::new(cfg);
    let mut terminal = String::new();
    let mut messages = Vec::new();
    let mut problems = Vec::new();
    for p in payloads {
        for ev in s.feed_base64(p.dir, p.kind, &p.b64) {
            match ev {
                Event::Terminal(t) => terminal.push_str(&t),
                Event::Message(m) => messages.push(*m),
                Event::Problem { direction, problem } => problems.push((direction, problem)),
            }
        }
    }
    Run {
        terminal,
        messages,
        problems,
        session: s,
    }
}

fn plain_cfg() -> SessionConfig {
    let mut c = SessionConfig::default();
    c.render.ansi = false;
    c
}

fn run(name: &str) -> Run {
    run_with(&load_fixture(name), plain_cfg())
}

fn commands(r: &Run) -> Vec<String> {
    r.messages
        .iter()
        .filter_map(|m| match &m.body {
            Body::CreatePipeline(p) => Some(p.command_text()),
            _ => None,
        })
        .collect()
}

#[test]
fn ps51_https_session_with_xpress() {
    let r = run("ps51_https_session.jsonl");
    assert_eq!(r.problems, vec![], "decoding problems");
    assert_eq!(r.session.incomplete_objects(Direction::ClientToServer), 0);
    assert_eq!(r.session.incomplete_objects(Direction::ServerToClient), 0);

    let cmds = commands(&r);
    assert!(
        cmds.iter()
            .any(|c| c.contains("$executionContext.SessionState.LanguageMode"))
    );
    assert!(cmds.iter().any(|c| c.contains("Measure-Object")));
    assert!(
        cmds.iter()
            .any(|c| c.contains("Hello from $env:COMPUTERNAME"))
    );
    assert!(
        cmds.iter()
            .any(|c| c.contains("$x += 4000;") && c.len() > 100_000),
        "the 4000 line script is captured"
    );

    // Output and Write-Host (host call plus information record) show up once each.
    assert!(
        r.terminal
            .contains("PS>  $d = Get-Date; \"Hello from $env:COMPUTERNAME\"")
    );
    assert_eq!(r.terminal.matches("Hello from SRV\r\n").count(), 1);
    assert_eq!(r.terminal.matches("host text\r\n").count(), 1);
    assert!(r.terminal.contains("FullLanguage"));
    assert!(r.terminal.contains("A : 1\r\nB : two\r\n"));
    assert!(r.terminal.contains("300000"));
    assert!(!r.terminal.contains('\x1b'));

    // Pipelines end in Completed.
    let done = r
        .messages
        .iter()
        .filter(|m| {
            matches!(
                m.body,
                Body::PipelineState {
                    state: PipelineStateKind::Completed,
                    ..
                }
            )
        })
        .count();
    assert!(done >= 10, "{done} completed pipelines");

    // Session facts.
    assert!(r.messages.iter().any(|m| matches!(
        &m.body,
        Body::ApplicationPrivateData { ps_version: Some(v) } if v == "5.1.20348.558"
    )));
    // Ids tie messages to the shell: one runspace pool id throughout.
    // (the server's SESSION_CAPABILITY carries a nil id)
    let rpids: std::collections::HashSet<_> = r
        .messages
        .iter()
        .map(|m| m.message.rpid)
        .filter(|g| !g.is_nil())
        .collect();
    assert_eq!(rpids.len(), 1);
}

#[test]
fn explicit_and_automatic_compression_agree() {
    let payloads = load_fixture("ps51_https_session.jsonl");
    let auto = run_with(&payloads, plain_cfg());
    let mut cfg = plain_cfg();
    cfg.compression = Compression::Xpress;
    let explicit = run_with(&payloads, cfg);
    assert_eq!(auto.terminal, explicit.terminal);
    assert_eq!(auto.messages.len(), explicit.messages.len());
    // Treating the same traffic as uncompressed produces problems but never panics.
    let mut cfg = plain_cfg();
    cfg.compression = Compression::None;
    let wrong = run_with(&payloads, cfg);
    assert!(!wrong.problems.is_empty());
}

#[test]
fn plain_http_without_compression() {
    let r = run("ps51_http_nocompress.jsonl");
    assert_eq!(r.problems, vec![]);
    let cmds = commands(&r);
    assert!(cmds.iter().any(|c| c.contains("Measure-Object")));
    // 3000 input objects were sent, uncompressed.
    let inputs = r
        .messages
        .iter()
        .filter(|m| m.message.message_type == MessageType::PipelineInput)
        .count();
    assert_eq!(inputs, 3000);
    assert!(r.terminal.contains("out 2000 yyyy"));
}

#[test]
fn big_stdin_prefix_and_long_output_prefix() {
    let r = run("ps51_big_stdin_prefix.jsonl");
    let inputs: Vec<_> = r
        .messages
        .iter()
        .filter(|m| m.message.message_type == MessageType::PipelineInput)
        .collect();
    assert!(
        inputs.len() > 1000,
        "{} input objects in the first four compressed sends",
        inputs.len()
    );
    let Body::PipelineInput(v) = &inputs[0].body else {
        panic!()
    };
    assert_eq!(
        v.as_str(),
        Some("input line number 1 with some repeated padding padding padding")
    );
    // The fixture ends mid-fragment: at most the last message is incomplete.
    assert!(r.session.incomplete_objects(Direction::ClientToServer) <= 1);

    let r = run("ps51_long_output_prefix.jsonl");
    assert!(r.terminal.starts_with("output line 1 xxxx"));
    let lines = r.terminal.lines().count();
    assert_eq!(lines, 40, "one output object per payload");
}

#[test]
fn pypsrp_host_interaction() {
    let r = run("pypsrp_host_calls.jsonl");
    assert_eq!(r.problems, vec![]);
    let t = &r.terminal;
    // Commands as typed.
    assert!(
        t.contains("PS> Write-Host 'hello host'; Write-Output 'plain output'; 'single string'\r\n")
    );
    // Host output and pipeline output, Write-Host not doubled.
    assert!(t.contains("hello host\r\nplain output\r\nsingle string\r\n"));
    assert_eq!(t.matches("hello host\r\n").count(), 1);
    // Warning, verbose and debug streams, once each, with prefixes.
    assert_eq!(t.matches("WARNING: careful\r\n").count(), 1);
    assert_eq!(t.matches("VERBOSE: verbose text\r\n").count(), 1);
    assert_eq!(t.matches("DEBUG: dbg\r\n").count(), 1);
    // Errors.
    assert!(t.contains("a plain error"));
    assert!(t.contains("terminating failure"));
    assert!(t.contains("Cannot find path 'C:\\does\\not\\exist' because it does not exist."));
    assert!(t.contains(
        "FullyQualifiedErrorId : PathNotFound,Microsoft.PowerShell.Commands.GetItemCommand"
    ));
    // Prompts and the typed answers.
    assert!(t.contains("Your name: answer-Your name\r\n"), "{t}");
    assert!(t.contains("[Y] Yes"));
    assert!(t.contains("ui error line"));
    // Unicode survives, the NUL does not.
    assert!(t.contains("unicode: \u{e9}\u{4e2d} emoji \u{1F600}"));
    assert!(!t.contains('\0'));
    // Long output arrives in full.
    assert!(t.contains("long output line 400 x"));
    // The nested prompt and exit requests are visible as messages.
    assert!(
        r.messages
            .iter()
            .any(|m| matches!(&m.body, Body::HostCall(c) if c.method == "SetShouldExit"))
    );
    // Secure strings: the typed secret is never present anywhere.
    assert!(!t.contains("hunter2"));
    let dbg = format!("{:?}", r.messages);
    assert!(!dbg.contains("hunter2"));
}

#[test]
fn warpgate_recorded_sessions_decode_cleanly() {
    for name in ["warpgate_qa_ps51_a.jsonl", "warpgate_qa_ps51_b.jsonl"] {
        let r = run(name);
        assert!(!r.messages.is_empty(), "{name}");
        assert!(!commands(&r).is_empty(), "{name}");
        // Truncated captures may end mid-message but nothing else is acceptable.
        assert!(r.problems.is_empty(), "{name}: {:?}", r.problems);
    }
}

#[test]
fn payload_kind_matters_for_arguments() {
    // creationXml and Arguments are plain even when streams are compressed: feeding the first
    // client payload as a stream under forced xpress reports a problem, as plain it decodes.
    let payloads = load_fixture("ps51_https_session.jsonl");
    let first = payloads
        .iter()
        .find(|p| p.dir == Direction::ClientToServer && p.kind == PayloadKind::Plain)
        .unwrap();
    let mut cfg = plain_cfg();
    cfg.compression = Compression::Xpress;
    let mut s = Session::new(cfg.clone());
    let ok = s.feed_base64(first.dir, PayloadKind::Plain, &first.b64);
    assert!(ok.iter().any(|e| matches!(e, Event::Message(_))));
    let mut s = Session::new(cfg);
    let bad = s.feed_base64(first.dir, PayloadKind::Stream, &first.b64);
    assert!(bad.iter().any(|e| matches!(e, Event::Problem { .. })));
}

#[test]
fn non_base64_payload_is_a_problem_not_a_panic() {
    // WinRS command arguments are plain text; feeding them as PSRP must only report a problem.
    let mut s = Session::new(plain_cfg());
    let ev = s.feed_base64(
        Direction::ClientToServer,
        PayloadKind::Plain,
        "/c echo hello-from-dc &amp; hostname",
    );
    assert!(matches!(
        ev.as_slice(),
        [Event::Problem {
            problem: Problem::Base64,
            ..
        }]
    ));
}
