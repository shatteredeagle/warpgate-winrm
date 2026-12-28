//! How many PowerShell shells one observer takes in, and which ids a `Create` may name.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use bytes::Bytes;
use common::{PYPSRP_SHELL, Rig, fixture, replace_once};
use warpgate_protocol_winrm::audit::{ParsedRequest, RefusalKind, RequestInfo};
use warpgate_protocol_winrm::audit_port::{Refusal, RefusalReason};
use warpgate_protocol_winrm::psrp::MAX_SHELLS;
use warpgate_protocol_winrm::state::{Ownership, ShellAccess};
use warpgate_winrm_soap::ShellKind;

fn id(n: usize) -> String {
    format!("{n:08X}-0000-4000-8000-000000000000")
}

fn create_request(n: usize) -> Vec<u8> {
    replace_once(
        &fixture("lab_pypsrp_psrp_create_req.xml"),
        PYPSRP_SHELL,
        &id(n),
    )
}

fn create_answer(n: usize) -> Vec<u8> {
    let xml = String::from_utf8(fixture("lab_pypsrp_psrp_create_resp.xml")).unwrap();
    xml.replace(PYPSRP_SHELL, &id(n)).into_bytes()
}

/// A shell that was created and whose answer was audited.
fn open(rig: &mut Rig, n: usize) {
    let info = rig.request(&create_request(n));
    assert!(info.refusal.is_none(), "{n}: {:?}", info.refusal);
    rig.answer(&info, 200, &create_answer(n)).unwrap();
}

fn refusal(info: &RequestInfo) -> Option<RefusalKind> {
    info.refusal.as_ref().map(|r| r.kind)
}

#[test]
fn the_shell_after_the_last_one_is_refused_before_it_reaches_the_target() {
    let mut rig = Rig::new();
    for n in 0..MAX_SHELLS {
        open(&mut rig, n);
    }
    let _ = rig.events();
    let info = rig.request(&create_request(MAX_SHELLS));
    assert_eq!(refusal(&info), Some(RefusalKind::ShellLimit));
    assert_eq!(info.refusal.as_ref().unwrap().status, 500);
    let events = rig.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].starts_with("RequestBlocked"), "{events:?}");
    // the shells that exist go on being audited
    let command = rig.request(&replace_once(
        &fixture("lab_pypsrp_psrp_command_req.xml"),
        PYPSRP_SHELL,
        &id(0),
    ));
    assert!(command.refusal.is_none());
}

#[test]
fn pipelined_creates_cannot_pass_the_cap() {
    let mut rig = Rig::new();
    for n in 0..MAX_SHELLS - 1 {
        open(&mut rig, n);
    }
    // 64 Creates are in flight: one slot is free
    let infos: Vec<_> = (100..100 + MAX_SHELLS)
        .map(|n| rig.request(&create_request(n)))
        .collect();
    let passed = infos.iter().filter(|i| i.refusal.is_none()).count();
    assert_eq!(passed, 1);
    assert!(
        infos
            .iter()
            .skip(1)
            .all(|i| refusal(i) == Some(RefusalKind::ShellLimit))
    );
    // the slot goes back when the answer is lost, refused or audited
    let mut infos = infos;
    let first = infos.remove(0);
    rig.observer.on_response_missing(&first);
    let again = rig.request(&create_request(500));
    assert!(again.refusal.is_none());
    rig.observer.answer_refused(
        &again,
        &Refusal {
            why: RefusalReason::State,
            held_bytes: 0,
            status: Some(200),
            before_headers: false,
            keepalives_forwarded: 0,
        },
    );
    assert!(rig.request(&create_request(501)).refusal.is_none());
}

#[test]
fn a_deleted_shell_frees_its_slot() {
    let mut rig = Rig::new();
    for n in 0..MAX_SHELLS {
        open(&mut rig, n);
    }
    let delete = replace_once(
        &fixture("lab_pypsrp_psrp_delete_req.xml"),
        PYPSRP_SHELL,
        &id(7),
    );
    let info = rig.request(&delete);
    assert!(info.refusal.is_none());
    rig.answer(&info, 200, &fixture("lab_pypsrp_psrp_delete_resp.xml"))
        .unwrap();
    assert!(rig.request(&create_request(MAX_SHELLS)).refusal.is_none());
}

#[test]
fn a_request_for_a_shell_the_decoder_does_not_hold_is_refused_at_the_cap() {
    let mut rig = Rig::new();
    for n in 0..MAX_SHELLS {
        open(&mut rig, n);
    }
    // a shell that the table knows (created on another node, or before a restart)
    let stranger = id(900);
    let access = ShellAccess {
        ownership: Ownership::Owner,
        kind: Some(ShellKind::from_resource_uri(common::RESOURCE)),
        ending: false,
    };
    let request = replace_once(
        &fixture("lab_pypsrp_psrp_command_req.xml"),
        PYPSRP_SHELL,
        &stranger,
    );
    let parsed = ParsedRequest::parse(Bytes::from(request.clone()));
    let info = rig.request_with(parsed, &access);
    assert_eq!(refusal(&info), Some(RefusalKind::ShellLimit));
    // one that the decoder holds is not
    let held = replace_once(
        &fixture("lab_pypsrp_psrp_command_req.xml"),
        PYPSRP_SHELL,
        &id(3),
    );
    let parsed = ParsedRequest::parse(Bytes::from(held));
    assert!(rig.request_with(parsed, &access).refusal.is_none());
    // a request that is not for a PowerShell shell takes no slot, but a PowerShell command that
    // the decoder cannot hold is never forwarded unaudited: it is refused for that
    let cmd_access = ShellAccess {
        kind: Some(ShellKind::WinRsCmd),
        ..access.clone()
    };
    let parsed = ParsedRequest::parse(Bytes::from(request));
    let info = rig.request_with(parsed, &cmd_access);
    assert_eq!(refusal(&info), Some(RefusalKind::Undecodable));
}

#[test]
fn command_shells_and_other_traffic_are_not_counted() {
    let mut rig = Rig::new();
    for n in 0..MAX_SHELLS {
        open(&mut rig, n);
    }
    let info = rig.request(&fixture("winrs_create_req.xml"));
    assert!(info.refusal.is_none(), "{:?}", info.refusal);
    let info = rig.request(&fixture("wmi_enumerate_req.xml"));
    assert_eq!(refusal(&info), Some(RefusalKind::NonShellDenied));
}

#[test]
fn a_create_naming_an_id_that_exists_or_is_being_closed_is_refused() {
    let mut rig = Rig::new();
    let request = create_request(1);
    let attempt = |rig: &mut Rig, access: ShellAccess| {
        let parsed = ParsedRequest::parse(Bytes::from(request.clone()));
        assert_eq!(parsed.shell_id(), Some(id(1).as_str()));
        rig.request_with(parsed, &access)
    };
    let known = |ownership| ShellAccess {
        ownership,
        kind: Some(ShellKind::from_resource_uri(common::RESOURCE)),
        ending: false,
    };
    // the owner's own, someone else's, one that is being closed
    for access in [
        known(Ownership::Owner),
        known(Ownership::NotOwner),
        ShellAccess {
            ending: true,
            ..ShellAccess::UNKNOWN
        },
    ] {
        let info = attempt(&mut rig, access);
        assert_eq!(refusal(&info), Some(RefusalKind::ShellExists));
    }
    // a refused Create holds no slot: all of the cap is still there
    for n in 0..MAX_SHELLS {
        open(&mut rig, 1000 + n);
    }
    // an id nobody knows is a new shell
    let mut fresh = Rig::new();
    assert!(attempt(&mut fresh, ShellAccess::UNKNOWN).refusal.is_none());
}

/// A command shell's `Create` may name an id as well. Another user's shell with that id, or
/// one being closed, is no more free for it than for a PowerShell `Create`: it is refused, so
/// that nothing it makes or compensates can touch the shell of someone else.
#[test]
fn a_command_shell_create_naming_another_users_shell_is_refused_like_a_powershell_one() {
    let named = |n: usize| {
        replace_once(
            &fixture("winrs_create_req.xml"),
            "<rsp:Shell>",
            &format!("<rsp:Shell ShellId=\"{}\">", id(n)),
        )
    };
    let attempt = |rig: &mut Rig, request: Vec<u8>, access: ShellAccess| {
        let parsed = ParsedRequest::parse(Bytes::from(request));
        assert_eq!(parsed.shell_id(), Some(id(7).as_str()));
        rig.request_with(parsed, &access)
    };
    let theirs = |kind| ShellAccess {
        ownership: Ownership::NotOwner,
        kind: Some(kind),
        ending: false,
    };
    let mut rig = Rig::new();
    // the other user's shell is a PowerShell one, or a command shell
    for kind in [
        ShellKind::from_resource_uri(common::RESOURCE),
        ShellKind::WinRsCmd,
    ] {
        let info = attempt(&mut rig, named(7), theirs(kind));
        assert_eq!(refusal(&info), Some(RefusalKind::ShellExists));
    }
    for access in [
        ShellAccess {
            ownership: Ownership::Owner,
            kind: Some(ShellKind::WinRsCmd),
            ending: false,
        },
        ShellAccess {
            ending: true,
            ..ShellAccess::UNKNOWN
        },
    ] {
        let info = attempt(&mut rig, named(7), access);
        assert_eq!(refusal(&info), Some(RefusalKind::ShellExists));
    }
    // an id nobody has is a new shell, and a command shell takes no slot of the decoder
    let mut fresh = Rig::new();
    assert!(
        attempt(&mut fresh, named(7), ShellAccess::UNKNOWN)
            .refusal
            .is_none()
    );
}

#[test]
fn a_create_that_names_no_id_is_not_checked_against_the_table() {
    let mut rig = Rig::new();
    let parsed = ParsedRequest::parse(Bytes::from(fixture("winrs_create_req.xml")));
    assert_eq!(parsed.shell_id(), None);
    let access = ShellAccess {
        ownership: Ownership::Owner,
        kind: None,
        ending: true,
    };
    assert!(rig.request_with(parsed, &access).refusal.is_none());
}
