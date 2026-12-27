//! Classification of real (pywinrm / pypsrp against Windows Server 2022) and hand-written
//! envelopes. Real captures are the `winrs_*` and `psrp_*` files except where a file says otherwise.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use warpgate_winrm_soap::{
    CommandState, Envelope, GenericOp, Limits, Operation, ShellKind, SignalKind, parse_envelope,
};

fn load(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn parse(name: &str) -> Envelope {
    parse_envelope(&load(name), &Limits::default()).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn op(name: &str) -> Operation {
    parse(name).classify()
}

const SHELL_NS: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell";

#[test]
fn identify_request_and_response() {
    assert_eq!(
        op("identify_req.xml"),
        Operation::Identify { response: false }
    );
    assert_eq!(
        op("identify_resp.xml"),
        Operation::Identify { response: true }
    );
}

#[test]
fn winrs_create_request() {
    let env = parse("winrs_create_req.xml");
    assert_eq!(
        env.header.action.as_deref(),
        Some("http://schemas.xmlsoap.org/ws/2004/09/transfer/Create")
    );
    assert_eq!(env.header.operation_timeout.as_deref(), Some("PT20S"));
    assert_eq!(env.header.operation_timeout_ms, Some(20_000));
    assert_eq!(env.header.max_envelope_size, Some(153_600));
    assert_eq!(env.header.locale.as_deref(), Some("en-US"));
    assert_eq!(env.header.data_locale.as_deref(), Some("en-US"));
    assert_eq!(env.header.option("WINRS_CODEPAGE"), Some("437"));
    assert_eq!(env.header.option("winrs_noprofile"), Some("FALSE"));
    assert!(
        env.header
            .message_id
            .as_deref()
            .unwrap()
            .starts_with("uuid:")
    );
    assert_eq!(env.header.session_id, None);
    assert!(!env.truncated);
    let Operation::ShellCreate(c) = env.classify() else {
        panic!("not a create");
    };
    assert_eq!(c.kind, ShellKind::WinRsCmd);
    assert_eq!(c.input_streams.as_deref(), Some("stdin"));
    assert_eq!(c.output_streams.as_deref(), Some("stdout stderr"));
    assert_eq!(c.codepage.as_deref(), Some("437"));
    assert!(c.creation_xml.is_none());
}

#[test]
fn winrs_create_response_has_shell_id() {
    let env = parse("winrs_create_resp.xml");
    assert!(env.is_response());
    assert!(env.header.relates_to.is_some());
    let Operation::ShellCreated(c) = env.classify() else {
        panic!("not a create response");
    };
    assert_eq!(
        c.shell_id.as_deref(),
        Some("EA110C35-5B67-466C-986C-65DE909EB8E0")
    );
    assert_eq!(c.kind, ShellKind::WinRsCmd);
}

#[test]
fn winrs_command_plain() {
    let Operation::Command(c) = op("winrs_command_req.xml") else {
        panic!("not a command");
    };
    assert_eq!(
        c.shell_id.as_deref(),
        Some("EA110C35-5B67-466C-986C-65DE909EB8E0")
    );
    assert_eq!(c.command.as_deref(), Some("ipconfig"));
    assert_eq!(c.arguments, ["/all"]);
    assert_eq!(c.command_line().as_deref(), Some("ipconfig /all"));
    assert!(!c.psrp_opaque);
    assert!(c.decoded_powershell.is_none());
}

#[test]
fn winrs_command_response() {
    assert_eq!(
        op("winrs_command_resp.xml"),
        Operation::CommandStarted {
            command_id: Some("97880274-05E4-4D2A-9FCE-BD81DBDDF132".into())
        }
    );
}

#[test]
fn winrs_command_encoded_pywinrm_style_args() {
    // Real pywinrm traffic: `powershell` with `-EncodedCommand <b64>` in Arguments.
    let Operation::Command(c) = op("winrs_command_encoded_req.xml") else {
        panic!("not a command");
    };
    let d = c.decoded_powershell.expect("decoded");
    assert_eq!(d.program, "powershell");
    assert_eq!(d.script, "Get-Date");
    assert!(!d.truncated);
}

#[test]
fn winrs_command_encoded_whole_line_in_command() {
    let Operation::Command(c) = op("winrs_command_runps_req.xml") else {
        panic!("not a command");
    };
    assert!(
        c.command
            .as_deref()
            .unwrap()
            .starts_with("powershell -encodedcommand ")
    );
    let d = c.decoded_powershell.expect("decoded");
    assert_eq!(
        d.script,
        "Get-ChildItem C:\\ | Where-Object { $_.Name -like \"*\u{e9}*\" }; \"done\""
    );
}

#[test]
fn winrs_command_encoded_through_cmd_c_and_pwsh_abbreviation() {
    let Operation::Command(c) = op("winrs_command_cmdc_pwsh_req.xml") else {
        panic!("not a command");
    };
    assert_eq!(c.arguments.len(), 2);
    let d = c.decoded_powershell.expect("decoded");
    assert_eq!(d.program, "pwsh");
    assert!(d.script.starts_with("Get-ChildItem"));
}

#[test]
fn entities_and_cdata_are_resolved_in_commands() {
    let Operation::Command(c) = op("winrs_command_entities_req.xml") else {
        panic!("not a command");
    };
    assert_eq!(c.arguments, ["\"a & b\" <x> AB", "c:\\a b\\<c>"]);
}

#[test]
fn winrs_receive_request_and_responses() {
    let Operation::Receive(r) = op("winrs_receive_req.xml") else {
        panic!("not a receive");
    };
    assert_eq!(r.streams, ["stdout", "stderr"]);
    assert_eq!(
        r.command_id.as_deref(),
        Some("97880274-05E4-4D2A-9FCE-BD81DBDDF132")
    );
    assert_eq!(
        r.shell_id.as_deref(),
        Some("EA110C35-5B67-466C-986C-65DE909EB8E0")
    );

    let Operation::ReceiveResponse(r) = op("winrs_receive_resp_output.xml") else {
        panic!("not a receive response");
    };
    assert!(r.streams.len() >= 3);
    assert_eq!(r.streams_total, r.streams.len());
    assert!(
        r.streams
            .iter()
            .all(|s| matches!(s.name.as_deref(), Some("stdout" | "stderr")))
    );
    assert!(r.streams.iter().filter(|s| !s.end).all(|s| s.data_len > 0));
}

#[test]
fn receive_response_done_with_exit_code() {
    let Operation::ReceiveResponse(r) = op("winrs_receive_resp_exit3.xml") else {
        panic!("not a receive response");
    };
    assert_eq!(r.state, Some(CommandState::Done));
    assert_eq!(r.exit_code, Some(3));
    assert_eq!(
        r.command_id.as_deref(),
        Some("6FE0A1BC-7C79-422B-B698-C84468A69F38")
    );
    assert!(r.streams.iter().any(|s| s.end));
}

#[test]
fn receive_response_running_has_no_exit_code() {
    let Operation::ReceiveResponse(r) = op("winrs_receive_resp_running.xml") else {
        panic!("not a receive response");
    };
    assert_eq!(r.state, Some(CommandState::Running));
    assert_eq!(r.exit_code, None);
    assert_eq!(r.streams.len(), 1);
    assert_eq!(r.streams.first().map(|s| s.data_len), Some(8));
}

#[test]
fn signal_terminate_and_ctrl_c() {
    let Operation::Signal(s) = op("winrs_signal_req.xml") else {
        panic!("not a signal");
    };
    assert_eq!(s.signal, Some(SignalKind::Terminate));
    assert_eq!(
        s.command_id.as_deref(),
        Some("97880274-05E4-4D2A-9FCE-BD81DBDDF132")
    );
    assert_eq!(
        s.shell_id.as_deref(),
        Some("EA110C35-5B67-466C-986C-65DE909EB8E0")
    );

    let Operation::Signal(s) = op("winrs_signal_ctrlc_req.xml") else {
        panic!("not a signal");
    };
    assert_eq!(s.signal, Some(SignalKind::CtrlC));
    assert_eq!(op("winrs_signal_resp.xml"), Operation::SignalResponse);
}

#[test]
fn send_stream_metadata_without_payload() {
    let Operation::Send(s) = op("winrs_send_req.xml") else {
        panic!("not a send");
    };
    assert_eq!(s.streams_total, 2);
    assert_eq!(s.streams.len(), 2);
    assert_eq!(
        s.streams.first().map(|x| (x.data_len, x.end)),
        Some((8, false))
    );
    assert_eq!(
        s.streams.get(1).map(|x| (x.data_len, x.end)),
        Some((0, true))
    );
}

#[test]
fn delete_request_and_response() {
    let Operation::Delete {
        response,
        shell_id,
        kind,
        ..
    } = op("winrs_delete_req.xml")
    else {
        panic!("not a delete");
    };
    assert!(!response);
    assert_eq!(
        shell_id.as_deref(),
        Some("EA110C35-5B67-466C-986C-65DE909EB8E0")
    );
    assert_eq!(kind, Some(ShellKind::WinRsCmd));
    assert!(matches!(
        op("winrs_delete_resp.xml"),
        Operation::Delete { response: true, .. }
    ));
}

#[test]
fn fault_from_real_windows() {
    let Operation::Fault(f) = op("winrs_fault_resp.xml") else {
        panic!("not a fault");
    };
    assert_eq!(f.code.as_deref(), Some("s:Sender"));
    assert_eq!(f.subcode.as_deref(), Some("w:InvalidSelectors"));
    assert!(f.reason.as_deref().unwrap().contains("invalid selectors"));
    assert_eq!(
        f.detail.as_deref(),
        Some("http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/UnexpectedSelectors")
    );
    assert_eq!(f.wsman_code.as_deref(), Some("2150858843"));
    assert!(
        f.wsman_message
            .as_deref()
            .unwrap()
            .contains("shell was not found")
    );
}

#[test]
fn faults_handwritten() {
    let Operation::Fault(f) = op("fault_timeout_resp.xml") else {
        panic!("not a fault");
    };
    assert_eq!(f.code.as_deref(), Some("s:Receiver"));
    assert_eq!(f.subcode.as_deref(), Some("w:TimedOut"));
    assert_eq!(f.wsman_code.as_deref(), Some("2150858793"));

    let Operation::Fault(f) = op("fault_access_denied_resp.xml") else {
        panic!("not a fault");
    };
    assert_eq!(f.subcode.as_deref(), Some("w:AccessDenied"));
    assert_eq!(f.reason.as_deref(), Some("Access is denied."));
}

#[test]
fn psrp_create_is_tagged_with_opaque_creation_xml() {
    let env = parse("psrp_create_req.xml");
    let Operation::ShellCreate(c) = env.classify() else {
        panic!("not a create");
    };
    assert_eq!(
        c.kind,
        ShellKind::PowerShell {
            configuration: "Microsoft.PowerShell".into()
        }
    );
    assert!(c.kind.is_powershell());
    let blob = c.creation_xml.expect("creationXml");
    assert!(blob.starts_with("AAAAAAAAAAE"));
    assert!(!c.creation_xml_truncated);
    assert_eq!(c.output_streams.as_deref(), Some("stdout"));
    assert_eq!(c.input_streams.as_deref(), Some("stdin pr"));
}

#[test]
fn psrp_create_response() {
    let Operation::ShellCreated(c) = op("psrp_create_resp.xml") else {
        panic!("not a create response");
    };
    assert_eq!(
        c.shell_id.as_deref(),
        Some("E48B6A5D-6388-4C60-B61E-FCFF2CF9C405")
    );
    assert!(c.kind.is_powershell());
}

#[test]
fn psrp_command_and_receive_are_opaque() {
    let Operation::Command(c) = op("psrp_command_req.xml") else {
        panic!("not a command");
    };
    assert!(c.psrp_opaque);
    assert!(c.decoded_powershell.is_none());
    assert_eq!(
        c.command_id.as_deref(),
        Some("7D66535D-9471-4B38-B375-767F8B85EA08")
    );
    assert_eq!(c.command, None);
    assert_eq!(c.arguments.len(), 1);
    assert!(
        c.arguments
            .first()
            .unwrap()
            .starts_with("AAAAAAAAAAMAAAAAAAAAAAMA")
    );
    assert_eq!(c.command_line(), None);

    let Operation::Receive(r) = op("psrp_receive_req.xml") else {
        panic!("not a receive");
    };
    assert!(r.kind.is_powershell());
    assert_eq!(r.streams, ["stdout"]);
    assert!(matches!(
        op("psrp_receive_resp.xml"),
        Operation::ReceiveResponse(_)
    ));
    assert!(matches!(
        op("psrp_delete_req.xml"),
        Operation::Delete { .. }
    ));
}

#[test]
fn disconnect_and_reconnect() {
    assert!(matches!(
        op("psrp_disconnect_req.xml"),
        Operation::Disconnect {
            response: false,
            shell_id: Some(_)
        }
    ));
    assert!(matches!(
        op("psrp_reconnect_req.xml"),
        Operation::Reconnect {
            response: false,
            shell_id: Some(_)
        }
    ));
}

#[test]
fn compression_type_header_is_exposed_and_payload_stays_opaque() {
    let env = parse("compressed_send_req.xml");
    assert_eq!(env.header.compression_type.as_deref(), Some("xpress"));
    let Operation::Send(s) = env.classify() else {
        panic!("not a send");
    };
    assert!(s.kind.is_powershell());
    assert_eq!(s.streams.len(), 1);
    assert_eq!(s.streams.first().map(|x| x.data_len), Some(16));
}

#[test]
fn compression_type_absent_in_real_traffic() {
    assert_eq!(parse("psrp_create_req.xml").header.compression_type, None);
}

#[test]
fn generic_enumerate_and_pull() {
    let Operation::Generic(g) = op("wmi_enumerate_req.xml") else {
        panic!("not generic");
    };
    assert_eq!(g.op, GenericOp::Enumerate);
    assert!(!g.response);
    assert!(
        g.resource_uri
            .as_deref()
            .unwrap()
            .ends_with("Win32_Service")
    );
    let Operation::Generic(g) = op("wmi_pull_req.xml") else {
        panic!("not generic");
    };
    assert_eq!(g.op, GenericOp::Pull);
}

#[test]
fn prefixes_and_addressing_version_do_not_matter() {
    let env = parse("alt_prefixes_delete_req.xml");
    assert_eq!(env.header.shell_id(), Some("S1"));
    assert!(matches!(
        env.classify(),
        Operation::Delete { shell_id: Some(ref s), .. } if s == "S1"
    ));
}

#[test]
fn unknown_action_keeps_action() {
    let xml = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>{SHELL_NS}/Frobnicate</a:Action></s:Header><s:Body/></s:Envelope>"#
    );
    let env = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
    assert_eq!(
        env.classify(),
        Operation::Unknown {
            action: Some(format!("{SHELL_NS}/Frobnicate"))
        }
    );
}

#[test]
fn envelope_without_action_is_unknown() {
    let xml = br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header/><s:Body><x/></s:Body></s:Envelope>"#;
    let env = parse_envelope(xml, &Limits::default()).unwrap();
    assert_eq!(env.classify(), Operation::Unknown { action: None });
    assert_eq!(env.body.root.map(|r| r.local), Some("x".to_owned()));
}

#[test]
fn wrong_namespace_is_not_matched_by_prefix_alone() {
    // `a:` and `s:` here are bound to unrelated namespaces: nothing may be extracted.
    let xml = br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="urn:evil"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete</a:Action></s:Header><s:Body/></s:Envelope>"#;
    let env = parse_envelope(xml, &Limits::default()).unwrap();
    assert_eq!(env.header.action, None);
}

#[test]
fn utf16_and_bom_inputs() {
    let xml = String::from_utf8(load("identify_req.xml")).unwrap();
    let mut le = vec![0xFF, 0xFE];
    le.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    let mut be = vec![0xFE, 0xFF];
    be.extend(xml.encode_utf16().flat_map(u16::to_be_bytes));
    let mut u8bom = vec![0xEF, 0xBB, 0xBF];
    u8bom.extend(xml.as_bytes());
    for input in [le, be, u8bom] {
        let env = parse_envelope(&input, &Limits::default()).unwrap();
        assert_eq!(env.classify(), Operation::Identify { response: false });
    }
}

#[test]
fn long_command_is_truncated_and_flagged() {
    let long = "x".repeat(5000);
    let xml = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:r="{SHELL_NS}"><s:Header><a:Action>{SHELL_NS}/Command</a:Action><w:ResourceURI>{SHELL_NS}/cmd</w:ResourceURI></s:Header><s:Body><r:CommandLine><r:Command>{long}</r:Command></r:CommandLine></s:Body></s:Envelope>"#
    );
    let limits = Limits {
        max_command_len: 100,
        ..Limits::default()
    };
    let env = parse_envelope(xml.as_bytes(), &limits).unwrap();
    assert!(env.truncated);
    let Operation::Command(c) = env.classify() else {
        panic!("not a command");
    };
    assert!(c.truncated);
    assert_eq!(c.command.as_deref().map(str::len), Some(100));
}

#[test]
fn truncated_encoded_command_decodes_prefix() {
    let script = "Write-Output 'a fairly long script that will not fit'";
    let b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(
            script
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>(),
        )
    };
    let xml = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:r="{SHELL_NS}"><s:Header><a:Action>{SHELL_NS}/Command</a:Action><w:ResourceURI>{SHELL_NS}/cmd</w:ResourceURI></s:Header><s:Body><r:CommandLine><r:Command>powershell -enc {b64}</r:Command></r:CommandLine></s:Body></s:Envelope>"#
    );
    let limits = Limits {
        max_command_len: 64,
        ..Limits::default()
    };
    let env = parse_envelope(xml.as_bytes(), &limits).unwrap();
    let Operation::Command(c) = env.classify() else {
        panic!("not a command");
    };
    let d = c.decoded_powershell.expect("decoded prefix");
    assert!(d.truncated);
    assert!(d.script.starts_with("Write-Output"));
    assert!(script.starts_with(&d.script));
}

#[test]
fn list_caps_apply() {
    let mut opts = String::new();
    for i in 0..200 {
        let _ = write!(opts, r#"<w:Option Name="O{i}">v</w:Option>"#);
    }
    let xml = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header><w:OptionSet>{opts}</w:OptionSet></s:Header><s:Body/></s:Envelope>"#
    );
    let env = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
    assert_eq!(env.header.options.len(), Limits::default().max_items);
    assert!(env.truncated);
}

// Real native PowerShell 5.1 client traffic (Kerberos, decrypted), see the notes file.

#[test]
fn ps51_identify() {
    assert_eq!(
        op("ps51_identify_req.xml"),
        Operation::Identify { response: false }
    );
}

#[test]
fn ps51_create_has_xpress_compression_and_protocol_option() {
    let env = parse("ps51_create_req.xml");
    assert_eq!(env.header.compression_type.as_deref(), Some("xpress"));
    assert_eq!(env.header.option("protocolversion"), Some("2.3"));
    let Operation::ShellCreate(c) = env.classify() else {
        panic!("not a create");
    };
    assert!(c.kind.is_powershell());
    assert!(c.creation_xml.is_some());
}

#[test]
fn ps51_receive_and_delete() {
    let Operation::Receive(r) = op("ps51_receive_req.xml") else {
        panic!("not a receive");
    };
    assert!(r.kind.is_powershell());
    assert!(r.shell_id.is_some());
    assert!(matches!(
        op("ps51_delete_req.xml"),
        Operation::Delete { .. }
    ));
}

// ---- payload text for PSRP decoding ----

fn parse_with(name: &str, limits: &Limits) -> Envelope {
    parse_envelope(&load(name), limits).unwrap()
}

fn psrp_limits() -> Limits {
    Limits {
        max_payload_len: 4 * 1024 * 1024,
        max_stream_data_len: 4 * 1024 * 1024,
        ..Limits::default()
    }
}

#[test]
fn stream_data_is_not_kept_by_default() {
    let env = parse("psrp_receive_resp.xml");
    assert!(!env.body.streams.is_empty());
    assert!(env.body.streams.iter().all(|s| s.data.is_none()));
    assert!(env.body.streams.iter().any(|s| s.data_len > 0));
}

#[test]
fn stream_data_is_kept_when_asked_and_matches_the_size() {
    let env = parse_with("psrp_receive_resp.xml", &psrp_limits());
    for s in &env.body.streams {
        let data = s.data.as_deref().expect("kept");
        assert!(!s.data_truncated);
        assert_eq!(data.len(), s.data_len, "no whitespace in this fixture");
        assert!(
            data.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        );
    }
    let env = parse_with("compressed_send_req.xml", &psrp_limits());
    assert!(env.body.streams.iter().all(|s| s.data.is_some()));
}

#[test]
fn stream_data_is_cut_at_its_cap_and_flagged() {
    let limits = Limits {
        max_stream_data_len: 16,
        ..Limits::default()
    };
    let env = parse_with("psrp_receive_resp.xml", &limits);
    let s = env
        .body
        .streams
        .iter()
        .find(|s| s.data_len > 16)
        .expect("a long stream");
    assert_eq!(s.data.as_deref().map(str::len), Some(16));
    assert!(s.data_truncated);
    assert!(s.data_len > 16, "the size still counts everything");
    assert!(env.truncated);
}

#[test]
fn psrp_payload_cap_applies_to_powershell_shells_only() {
    let default = parse("psrp_create_req.xml");
    let big = parse_with("psrp_create_req.xml", &psrp_limits());
    assert_eq!(
        default.body.shell.unwrap().creation_xml,
        big.body.shell.unwrap().creation_xml
    );

    let long = "A".repeat(100);
    let xml = |uri: &str| {
        format!(
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:r="{SHELL_NS}"><s:Header><a:Action>{SHELL_NS}/Command</a:Action><w:ResourceURI>{uri}</w:ResourceURI></s:Header><s:Body><r:CommandLine><r:Command>x</r:Command><r:Arguments>{long}</r:Arguments></r:CommandLine></s:Body></s:Envelope>"#
        )
    };
    let limits = Limits {
        max_command_len: 10,
        max_payload_len: 1000,
        ..Limits::default()
    };
    let ps = parse_envelope(
        xml("http://schemas.microsoft.com/powershell/Microsoft.PowerShell").as_bytes(),
        &limits,
    )
    .unwrap();
    assert_eq!(ps.body.command_line.unwrap().arguments, vec![long.clone()]);
    let cmd = parse_envelope(xml(&format!("{SHELL_NS}/cmd")).as_bytes(), &limits).unwrap();
    let args = cmd.body.command_line.unwrap().arguments;
    assert_eq!(args[0].len(), 10);
}

#[test]
fn compression_negotiation_is_exposed() {
    let Operation::ShellCreate(create) = op("ps51_create_req.xml") else {
        panic!("create");
    };
    assert_eq!(create.compression_type.as_deref(), Some("xpress"));
    let Operation::ShellCreate(create) = op("psrp_create_req.xml") else {
        panic!("create");
    };
    assert_eq!(create.compression_type, None);
    let Operation::ShellCreated(created) = op("psrp_create_resp.xml") else {
        panic!("created");
    };
    assert_eq!(created.compression_mode.as_deref(), Some("NoCompression"));
}

#[test]
fn stream_count_cap_is_separate_and_defaults_to_the_list_cap() {
    // Windows sends one rsp:Stream per PSRP fragment: a long output has hundreds
    let streams: String = (0..200)
        .map(|i| format!(r#"<rsp:Stream Name="stdout" CommandId="C">QUJD{i}</rsp:Stream>"#))
        .collect();
    let xml = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="{SHELL_NS}"><s:Header><a:Action>{SHELL_NS}/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse>{streams}</rsp:ReceiveResponse></s:Body></s:Envelope>"#
    );
    let env = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
    assert_eq!(env.body.streams.len(), 64);
    assert_eq!(env.body.streams_total, 200);
    assert!(env.truncated);
    let limits = Limits {
        max_streams: 1000,
        ..Limits::default()
    };
    let env = parse_envelope(xml.as_bytes(), &limits).unwrap();
    assert_eq!(env.body.streams.len(), 200);
    assert!(!env.truncated);
}

#[test]
fn psrp_session_id_is_captured() {
    for name in [
        "psrp_create_req.xml",
        "psrp_command_req.xml",
        "psrp_delete_req.xml",
    ] {
        assert_eq!(
            parse(name).header.session_id.as_deref(),
            Some("uuid:6F9255F3-8AC1-4870-9254-637CB534556A"),
            "{name}"
        );
    }
}

#[test]
fn session_id_ignores_other_namespaces_and_body() {
    let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
        xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" xmlns:x="urn:other">
        <s:Header><x:SessionId>uuid:WRONG</x:SessionId><p:SessionId>uuid:FIRST</p:SessionId>
        <p:SessionId>uuid:SECOND</p:SessionId></s:Header>
        <s:Body><p:SessionId>uuid:BODY</p:SessionId></s:Body></s:Envelope>"#;
    let env = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
    assert_eq!(env.header.session_id.as_deref(), Some("uuid:FIRST"));
}

/// PowerShell clients choose the id of the shell they create; WinRS leaves it to the target.
#[test]
fn a_create_names_the_shell_id_the_client_chose() {
    let created = |name: &str| {
        let Operation::ShellCreate(c) = op(name) else {
            panic!("{name} is not a create");
        };
        c.shell_id
    };
    assert_eq!(
        created("psrp_create_req.xml").as_deref(),
        Some("E48B6A5D-6388-4C60-B61E-FCFF2CF9C405")
    );
    assert_eq!(
        created("lab_ps51_psrp_create_req.xml").as_deref(),
        Some("167088DF-6A35-49B5-822B-46B34B990F99")
    );
    assert_eq!(
        created("lab_ps7_psrp_create_req.xml").as_deref(),
        Some("F6BD5424-52F1-484B-A738-3E4E4C12B71F")
    );
    assert_eq!(
        created("lab_pypsrp_psrp_create_req.xml").as_deref(),
        Some("53B03B4E-009F-4455-B73D-66AD6096245B")
    );
    assert_eq!(created("lab_winrs_cmd_create_req.xml"), None);
    assert_eq!(created("winrs_create_req.xml"), None);
}

/// The real PS 5.1 `Command` request with `text` as the text of the first command, which is
/// where Windows PowerShell puts it besides the pipeline in the arguments.
fn ps51_command_with_text(text: &str) -> Vec<u8> {
    let xml = String::from_utf8(load("lab_ps51_psrp_command_req.xml")).unwrap();
    let from = xml.find("<rsp:Command>").unwrap();
    let to = xml.find("</rsp:Command>").unwrap() + "</rsp:Command>".len();
    format!(
        "{}<rsp:Command>{text}</rsp:Command>{}",
        &xml[..from],
        &xml[to..]
    )
    .into_bytes()
}

#[test]
fn the_text_of_a_powershell_command_cut_at_the_cap_is_only_recorded() {
    let long = "a".repeat(20 * 1024);
    let bytes = ps51_command_with_text(&long);
    let env = parse_envelope(&bytes, &psrp_limits()).unwrap();
    assert!(
        !env.truncated,
        "the pipeline in the arguments was read whole"
    );
    let Operation::Command(c) = env.classify() else {
        panic!("not a command");
    };
    assert!(!c.truncated);
    assert!(c.command_text_cut);
    assert!(c.psrp_opaque);
    assert_eq!(c.command.as_deref().map(str::len), Some(16 * 1024));
    // the arguments are what the cap of the payload says
    let cut_arguments = Limits {
        max_payload_len: 16,
        max_command_len: 16,
        ..Limits::default()
    };
    let env = parse_envelope(&bytes, &cut_arguments).unwrap();
    assert!(env.truncated, "a cut of the arguments still counts");
    // the real one, with a short text, is not cut
    let env = parse("lab_ps51_psrp_command_req.xml");
    let Operation::Command(c) = env.classify() else {
        panic!("not a command");
    };
    assert!(!c.command_text_cut && !c.truncated);
}

#[test]
fn a_cmd_command_cut_at_the_cap_stays_cut() {
    // the cap for a cmd shell is the one of the parser: only the audit raises it
    let long = "a".repeat(20 * 1024);
    let xml = String::from_utf8(load("lab_pywinrm_cmd_command_req.xml"))
        .unwrap()
        .replace(
            "<rsp:Command>hostname</rsp:Command>",
            &format!("<rsp:Command>{long}</rsp:Command>"),
        );
    let env = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
    assert!(env.truncated);
    let Operation::Command(c) = env.classify() else {
        panic!("not a command");
    };
    assert!(c.truncated && !c.command_text_cut);
    let raised = Limits {
        max_command_len: 128 * 1024,
        ..Limits::default()
    };
    let env = parse_envelope(xml.as_bytes(), &raised).unwrap();
    assert!(!env.truncated);
}

#[test]
fn seventy_arguments_of_a_cmd_command_are_read() {
    // pywinrm run_cmd(command, args) sends one rsp:Arguments per argument
    let arguments: String = (0..70)
        .map(|i| format!("<rsp:Arguments>arg{i}</rsp:Arguments>"))
        .collect();
    let xml = String::from_utf8(load("lab_pywinrm_cmd_command_req.xml"))
        .unwrap()
        .replace(
            "</rsp:Command></rsp:CommandLine>",
            &format!("</rsp:Command>{arguments}</rsp:CommandLine>"),
        );
    let env = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
    assert!(!env.truncated);
    let Operation::Command(c) = env.classify() else {
        panic!("not a command");
    };
    assert_eq!(c.arguments.len(), 70);
    assert_eq!(c.command_line().unwrap().split(' ').count(), 71);
}

#[test]
fn a_connect_is_read_like_a_create() {
    // a Connect as a client would build it from the real Reconnect of Windows PowerShell
    let xml = String::from_utf8(load("lab_ps51_psrp_reconnect_req.xml"))
        .unwrap()
        .replace("shell/Reconnect<", "shell/Connect<");
    let from = xml.find("<rsp:Reconnect").unwrap();
    let to = xml.find("</rsp:Reconnect>").unwrap() + "</rsp:Reconnect>".len();
    let xml = format!(
        "{}<rsp:Connect xmlns:rsp=\"{SHELL_NS}\"><connectXml xmlns=\"http://schemas.microsoft.com/powershell\">QUJD</connectXml></rsp:Connect>{}",
        &xml[..from],
        &xml[to..]
    );
    let env = parse_envelope(xml.as_bytes(), &psrp_limits()).unwrap();
    let Operation::Connect {
        response: false,
        connect_xml,
        connect_xml_truncated: false,
        ..
    } = env.classify()
    else {
        panic!("not a connect");
    };
    assert_eq!(connect_xml.as_deref(), Some("QUJD"));
}
