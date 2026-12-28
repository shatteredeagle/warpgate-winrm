//! `UpstreamClient` with Negotiate (NTLM and Kerberos) against the real
//! Windows Server 2022 domain controller of the WinRM lab, over plain HTTP
//! (sealed) and over TLS.
//!
//! Ignored by default: needs the WinRM lab, whose VM forwards 127.0.0.1:15985
//! (WinRM HTTP), 15986 (HTTPS) and 1088 (KDC). `WARPGATE_TEST_LAB_DIR` names
//! the lab directory; the account password is the `ADMIN_PW=` line of its
//! `creds.env`. Run with
//! `cargo test -p warpgate-protocol-winrm --test upstream_negotiate_lab -- --ignored`.
//! The target's real name `dc.example.test` does not resolve on the host, so the
//! tests connect to 127.0.0.1 and pass the name as `spn_host`.

use bytes::Bytes;
use http_body_util::BodyExt;
use warpgate_common::{TargetWinRmOptions, WinRmTargetAuth};
use warpgate_protocol_winrm::client::{UpstreamClient, UpstreamRequest, WinRmClientError};

/// A name of the lab, from the environment, or the neutral default.
fn lab_name(var: &str, default: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| default.to_owned())
}

fn lab_password() -> String {
    let dir = std::env::var("WARPGATE_TEST_LAB_DIR")
        .expect("WARPGATE_TEST_LAB_DIR must name the WinRM lab directory");
    std::fs::read_to_string(format!("{dir}/creds.env"))
        .expect("creds.env in the lab directory")
        .lines()
        .find_map(|line| {
            line.strip_prefix("ADMIN_PW=")
                .map(|value| value.trim().trim_matches(['"', '\'']).to_owned())
        })
        .expect("ADMIN_PW in creds.env")
}

fn dc_host() -> String {
    lab_name("WARPGATE_TEST_LAB_DC_HOST", "dc.example.test")
}

fn dc_name() -> String {
    lab_name("WARPGATE_TEST_LAB_DC_NAME", "DC")
}

fn options(port: u16, tls: bool, kerberos: bool) -> TargetWinRmOptions {
    serde_json::from_value(serde_json::json!({
        "host": "127.0.0.1",
        "port": port,
        "username": "Administrator",
        "domain": lab_name("WARPGATE_TEST_LAB_REALM", "EXAMPLE.TEST").to_lowercase(),
        "tls": if tls {
            serde_json::json!({"mode": "required", "verify": false})
        } else {
            serde_json::json!({"mode": "disabled", "verify": false})
        },
        "auth": {
            "kind": "negotiate",
            "password": "",
            "kdc_url": if kerberos { serde_json::json!("tcp://127.0.0.1:1088") } else { serde_json::Value::Null },
            "spn_host": dc_host(),
        },
    }))
    .unwrap()
}

const NS: &str = r#"xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd""#;
const CMD: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd";

fn header(action: &str, extra: &str) -> String {
    format!(
        r#"<s:Header><wsa:To>http://{host}:5985/wsman</wsa:To><w:ResourceURI s:mustUnderstand="true">{CMD}</w:ResourceURI><wsa:ReplyTo><wsa:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo><wsa:Action s:mustUnderstand="true">{action}</wsa:Action><w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize><wsa:MessageID>uuid:{}</wsa:MessageID><w:Locale xml:lang="en-US" s:mustUnderstand="false"/><w:OperationTimeout>PT20S</w:OperationTimeout>{extra}</s:Header>"#,
        uuid::Uuid::new_v4().to_string().to_uppercase(),
        host = dc_host()
    )
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = text.find(start)? + start.len();
    let to = text[from..].find(end)? + from;
    Some(&text[from..to])
}

async fn send(client: &mut UpstreamClient, xml: &str) -> (u16, String) {
    let response = client
        .send(UpstreamRequest {
            headers: http::HeaderMap::new(),
            body: Bytes::from(xml.to_owned()),
        })
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// A cmd.exe shell: create, run `hostname`, read its output, delete. Four or
/// more messages in each direction, so the sealing sequence numbers advance.
async fn run_hostname(client: &mut UpstreamClient) -> String {
    let create = format!(
        r#"<s:Envelope {NS}>{}<s:Body><rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell></s:Body></s:Envelope>"#,
        header(
            "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create",
            r#"<w:OptionSet><w:Option Name="WINRS_NOPROFILE">FALSE</w:Option><w:Option Name="WINRS_CODEPAGE">437</w:Option></w:OptionSet>"#
        )
    );
    let (status, body) = send(client, &create).await;
    assert_eq!(status, 200, "{body}");
    let shell = between(&body, "<rsp:ShellId>", "</rsp:ShellId>")
        .unwrap_or_else(|| panic!("no ShellId in {body}"))
        .to_owned();
    let selector = format!(
        r#"<w:SelectorSet><w:Selector Name="ShellId">{shell}</w:Selector></w:SelectorSet>"#
    );

    let command = format!(
        r#"<s:Envelope {NS}>{}<s:Body><rsp:CommandLine><rsp:Command>hostname</rsp:Command></rsp:CommandLine></s:Body></s:Envelope>"#,
        header(
            "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command",
            &format!(
                r#"{selector}<w:OptionSet><w:Option Name="WINRS_CONSOLEMODE_STDIN">TRUE</w:Option><w:Option Name="WINRS_SKIP_CMD_SHELL">FALSE</w:Option></w:OptionSet>"#
            )
        )
    );
    let (status, body) = send(client, &command).await;
    assert_eq!(status, 200, "{body}");
    let command_id = between(&body, "<rsp:CommandId>", "</rsp:CommandId>")
        .unwrap_or_else(|| panic!("no CommandId in {body}"))
        .to_owned();

    let mut output = String::new();
    for _ in 0..50 {
        let receive = format!(
            r#"<s:Envelope {NS}>{}<s:Body><rsp:Receive><rsp:DesiredStream CommandId="{command_id}">stdout stderr</rsp:DesiredStream></rsp:Receive></s:Body></s:Envelope>"#,
            header(
                "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive",
                &selector
            )
        );
        let (status, body) = send(client, &receive).await;
        assert_eq!(status, 200, "{body}");
        let mut rest = body.as_str();
        while let Some(chunk) = between(rest, r#"Name="stdout""#, "</rsp:Stream>") {
            if let Some(data) = chunk.split_once('>').map(|(_, data)| data)
                && let Ok(bytes) = base64_decode(data.trim())
            {
                output.push_str(&String::from_utf8_lossy(&bytes));
            }
            rest = &rest[rest.find(chunk).unwrap_or(0) + chunk.len()..];
        }
        if body.contains("CommandState") && body.contains("/Done") {
            break;
        }
    }

    let delete = format!(
        r#"<s:Envelope {NS}>{}<s:Body/></s:Envelope>"#,
        header(
            "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete",
            &selector
        )
    );
    let (status, body) = send(client, &delete).await;
    assert_eq!(status, 200, "{body}");
    output
}

fn base64_decode(text: &str) -> Result<Vec<u8>, ()> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| ())
}

async fn check(port: u16, tls: bool, kerberos: bool) {
    let password = lab_password();
    let mut client =
        UpstreamClient::connect_with_password(&options(port, tls, kerberos), &password)
            .await
            .unwrap();
    // Twice on one connection
    for _ in 0..2 {
        let output = run_hostname(&mut client).await;
        assert_eq!(output.trim(), dc_name());
    }
}

#[tokio::test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
async fn ntlm_over_plain_http_is_sealed() {
    check(15985, false, false).await;
}

#[tokio::test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
async fn kerberos_over_plain_http_is_sealed() {
    check(15985, false, true).await;
}

#[tokio::test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
async fn ntlm_over_tls() {
    check(15986, true, false).await;
}

#[tokio::test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
async fn kerberos_over_tls() {
    check(15986, true, true).await;
}

/// A wrong password is a clean error, not a hang or a panic, in both mechanisms.
#[tokio::test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
async fn a_wrong_password_is_refused() {
    for kerberos in [false, true] {
        let result = UpstreamClient::connect_with_password(
            &options(15985, false, kerberos),
            "not-the-password",
        )
        .await;
        assert!(
            matches!(
                result,
                Err(WinRmClientError::AuthRefused | WinRmClientError::Negotiate(_))
            ),
            "kerberos={kerberos}"
        );
    }
}

/// The context is per TCP connection: after the target drops it the next
/// request authenticates again (here forced by a request on a fresh client
/// that reconnects after the connection was closed).
#[tokio::test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
async fn a_second_client_authenticates_independently() {
    let password = lab_password();
    let opts = options(15985, false, false);
    let mut one = UpstreamClient::connect_with_password(&opts, &password)
        .await
        .unwrap();
    let mut two = UpstreamClient::connect_with_password(&opts, &password)
        .await
        .unwrap();
    assert_eq!(run_hostname(&mut one).await.trim(), dc_name());
    assert_eq!(run_hostname(&mut two).await.trim(), dc_name());
    assert_eq!(run_hostname(&mut one).await.trim(), dc_name());
}

/// With a KDC configured but a service name the KDC does not know, Kerberos
/// cannot work. NTLM would, so it is used only when the target allows it.
#[tokio::test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
async fn an_unknown_service_name_does_not_fall_back_to_ntlm_unless_allowed() {
    let password = lab_password();
    let mut opts = options(15985, false, true);
    let WinRmTargetAuth::Negotiate(mut auth) = opts.auth.clone() else {
        unreachable!("the lab target negotiates")
    };
    auth.spn_host = Some(format!(
        "no-such-host.{}",
        dc_host().split_once('.').map_or("example.test", |x| x.1)
    ));
    opts.auth = WinRmTargetAuth::Negotiate(auth.clone());
    let refused = UpstreamClient::connect_with_password(&opts, &password).await;
    assert!(
        refused.is_err(),
        "Negotiate fell back to NTLM without being allowed to"
    );

    auth.allow_ntlm_fallback = true;
    opts.auth = WinRmTargetAuth::Negotiate(auth);
    let mut client = UpstreamClient::connect_with_password(&opts, &password)
        .await
        .expect("the fallback is allowed");
    assert_eq!(run_hostname(&mut client).await.trim(), dc_name());
}
