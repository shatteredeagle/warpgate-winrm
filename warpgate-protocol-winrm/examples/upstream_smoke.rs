//! Drives `UpstreamClient` against a WS-Man endpoint, for manual testing.
//!
//! ```text
//! WINRM_PASSWORD=... cargo run -p warpgate-protocol-winrm --example upstream_smoke -- \
//!     --host 127.0.0.1 --port 15986 --username Administrator [--domain EXAMPLE] \
//!     [--verify] [--ca ca.pem] [--command 'whoami']
//! ```
//!
//! Sends Identify, then (with `--command`) opens a WinRS shell, runs the command, prints
//! stdout and the exit code, and deletes the shell. The password is read from the
//! `WINRM_PASSWORD` environment variable and never printed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use bytes::Bytes;
use http_body_util::BodyExt;
use warpgate_protocol_winrm::client::{UpstreamClient, UpstreamRequest};
use warpgate_winrm_soap::{Limits, Operation, parse_envelope};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

async fn exchange(client: &mut UpstreamClient, xml: String) -> anyhow::Result<(u16, Bytes)> {
    let response = client
        .send(UpstreamRequest {
            headers: http::HeaderMap::new(),
            body: Bytes::from(xml),
        })
        .await?;
    let status = response.status().as_u16();
    Ok((status, response.into_body().collect().await?.to_bytes()))
}

const NS: &str = r#"xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell""#;
const CMD: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd";

fn envelope(action: &str, shell: Option<&str>, body: &str, extra: &str) -> String {
    let sel = shell
        .map(|id| {
            format!(
                r#"<w:SelectorSet><w:Selector Name="ShellId">{id}</w:Selector></w:SelectorSet>"#
            )
        })
        .unwrap_or_default();
    format!(
        r#"<s:Envelope {NS}><s:Header><a:To>http://x/wsman</a:To><w:ResourceURI s:mustUnderstand="true">{CMD}</w:ResourceURI><a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo><a:Action s:mustUnderstand="true">{action}</a:Action><w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize><a:MessageID>uuid:{}</a:MessageID><w:OperationTimeout>PT60S</w:OperationTimeout>{sel}{extra}</s:Header><s:Body>{body}</s:Body></s:Envelope>"#,
        uuid::Uuid::new_v4()
    )
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let password = std::env::var("WINRM_PASSWORD").unwrap_or_default();
    let mut options = serde_json::json!({
        "host": arg(&args, "--host").unwrap_or_else(|| "127.0.0.1".into()),
        "port": arg(&args, "--port").and_then(|p| p.parse::<u16>().ok()).unwrap_or(5986),
        "username": arg(&args, "--username").unwrap_or_else(|| "Administrator".into()),
        "tls": { "mode": "preferred", "verify": args.iter().any(|a| a == "--verify") },
    });
    if let Some(domain) = arg(&args, "--domain") {
        options["domain"] = domain.into();
    }
    if let Some(ca) = arg(&args, "--ca") {
        options["tls"]["ca"] = std::fs::read_to_string(ca)?.into();
    }
    let options = serde_json::from_value(options)?;
    let mut client = UpstreamClient::connect_with_password(&options, &password).await?;

    let identify = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>"#;
    let (status, body) = exchange(&mut client, identify.into()).await?;
    println!("Identify: HTTP {status}, {} bytes", body.len());
    println!("{}", String::from_utf8_lossy(&body));

    let Some(command) = arg(&args, "--command") else {
        return Ok(());
    };
    let create = envelope(
        "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create",
        None,
        r#"<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>"#,
        "",
    );
    let (status, body) = exchange(&mut client, create).await?;
    let created = parse_envelope(&body, &Limits::default())?.classify();
    let Operation::ShellCreated(created) = created else {
        anyhow::bail!("Create gave HTTP {status}: {created:?}");
    };
    let shell = created
        .shell_id
        .ok_or_else(|| anyhow::anyhow!("no shell id"))?;
    println!("shell {shell}");

    let cmd = envelope(
        "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command",
        Some(&shell),
        &format!(r#"<rsp:CommandLine><rsp:Command>{command}</rsp:Command></rsp:CommandLine>"#),
        "",
    );
    let (_, body) = exchange(&mut client, cmd).await?;
    let Operation::CommandStarted {
        command_id: Some(command_id),
    } = parse_envelope(&body, &Limits::default())?.classify()
    else {
        anyhow::bail!("Command failed: {}", String::from_utf8_lossy(&body));
    };

    loop {
        let receive = envelope(
            "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive",
            Some(&shell),
            &format!(
                r#"<rsp:Receive><rsp:DesiredStream CommandId="{command_id}">stdout stderr</rsp:DesiredStream></rsp:Receive>"#
            ),
            "",
        );
        let (_, body) = exchange(&mut client, receive).await?;
        let text = String::from_utf8_lossy(&body);
        for chunk in text.split("<rsp:Stream ").skip(1) {
            if let Some(b64) = chunk.split('>').nth(1).and_then(|c| c.split('<').next()) {
                use base64::Engine as _;
                if let Ok(data) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                    print!("{}", String::from_utf8_lossy(&data));
                }
            }
        }
        if let Operation::ReceiveResponse(r) = parse_envelope(&body, &Limits::default())?.classify()
        {
            if r.exit_code.is_some() {
                println!("exit code {:?}", r.exit_code);
                break;
            }
        } else {
            anyhow::bail!("unexpected Receive answer: {text}");
        }
    }

    let delete = envelope(
        "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete",
        Some(&shell),
        "",
        "",
    );
    let (status, _) = exchange(&mut client, delete).await?;
    println!("Delete: HTTP {status}");
    Ok(())
}
