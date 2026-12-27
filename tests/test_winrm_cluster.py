"""Two Warpgate nodes on one database, with a WinRM target that outlives both.

`winrm_cluster` (see `winrm_cluster.py`) starts the nodes on a shared SQLite
file or a Postgres container, `winrm_server` is the fake target they proxy to.

The first group needs no shared WinRM state: what a node does alone and what
the cluster already does (session close and the node reaper). The second group
is the shared state of WinRM sessions and shells: one session across nodes,
join, kill and node loss, shells used from either node.
"""

import json
import signal
import threading
import time
from uuid import uuid4

import pytest
from winrm.exceptions import WinRMError

from .approval_util import wait_for_pending_approval
from .api_client import sdk
from .winrm_client import (
    AUDIT_CLIENT_LEFT,
    AUDIT_SHELL_CLEANUP,
    AUDIT_SHELL_OPENED,
    CLEANUP_TRIGGER_NODE_LOST,
    CLEANUP_TRIGGER_SHUTDOWN,
    live_session,
    log_value,
    wait_for,
    wait_for_audit_event,
    wait_for_status_other_than,
    warpgate_client,
    winrm_sessions,
)
from .winrm_cluster import (
    expire_node,
    hard_kill,
    psrp_fragment,
    requests_of,
    send_body,
    session_node_id,
    start_inflight_receive,
    wsman_call,
)

slow = pytest.mark.slow


@pytest.fixture
def setup(winrm_cluster):
    with winrm_cluster.api() as api:
        yield winrm_cluster.setup(api)


def start_in_thread(fn):
    result = {}

    def run():
        try:
            result["value"] = fn()
        except Exception as e:  # noqa: BLE001
            result["error"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, result


def approve_once(api, approval):
    api.approve_session(
        approval.id,
        sdk.ApproveSessionRequest(scope=sdk.ApprovalScope.ONCE, target=approval.target),
    )


def pending_approvals(api, setup):
    return [
        a
        for a in api.get_session_approvals()
        if a.target == setup.target.name and a.username == setup.user.username
    ]


# -- what holds without shared WinRM state ----------------------------------


def test_both_nodes_run_commands_on_the_shared_target(winrm_cluster, setup):
    for node in winrm_cluster.nodes:
        result = winrm_cluster.client(node, setup).run_cmd("echo", [str(node.http_port)])
        assert (result.rc, result.stdout) == (0, f"{node.http_port}\r\n".encode())
    assert len(winrm_cluster.server.created_shells()) == 2


def test_a_session_of_either_node_is_listed_on_the_other(winrm_cluster, setup):
    thread, result = start_inflight_receive(
        winrm_cluster.server, winrm_cluster.client(winrm_cluster.a, setup)
    )
    with winrm_cluster.api(winrm_cluster.b) as api_b:
        session = live_session(api_b, setup.user.username)
        assert session.protocol == "WinRM"
        api_b.close_session(session.id)
    thread.join(15)
    assert not thread.is_alive()


def test_another_user_of_the_target_cannot_use_a_shell_on_the_other_node(
    winrm_cluster, setup
):
    shell_id = winrm_cluster.client(winrm_cluster.a, setup).pywinrm_protocol().open_shell()
    bob = winrm_cluster.another_user(setup, f"{setup.user.username}-bob")
    bob_on_b = winrm_cluster.client(winrm_cluster.b, setup, bob).pywinrm_protocol()
    with pytest.raises(WinRMError):
        bob_on_b.run_command(shell_id, "echo", ["x"])
    assert requests_of(winrm_cluster.server, "/Command", shell_id) == []


def test_an_admin_kill_on_one_node_ends_the_connection_on_the_other(
    winrm_cluster, setup
):
    thread, result = start_inflight_receive(
        winrm_cluster.server, winrm_cluster.client(winrm_cluster.a, setup)
    )
    with winrm_cluster.api(winrm_cluster.b) as api_b:
        t0 = time.monotonic()
        api_b.close_session(live_session(api_b, setup.user.username).id)
    thread.join(20)
    assert not thread.is_alive() and time.monotonic() - t0 < 20
    assert "error" in result


def test_the_target_keeps_its_shells_when_a_node_dies(winrm_cluster, setup):
    server = winrm_cluster.server
    shell_id = winrm_cluster.client(winrm_cluster.a, setup).pywinrm_protocol().open_shell()
    hard_kill(winrm_cluster.a)
    assert shell_id.upper() in server.shell_ids()
    assert server.delete_count(shell_id) == 0
    # the surviving node keeps serving new shells
    result = winrm_cluster.client(winrm_cluster.b, setup).run_cmd("echo", ["alive"])
    assert result.stdout == b"alive\r\n"


# -- shared sessions and shells ----------------------------------------------


def test_a_kill_from_the_other_node_deletes_the_shell_once(winrm_cluster, setup):
    server = winrm_cluster.server
    thread, result = start_inflight_receive(
        server, winrm_cluster.client(winrm_cluster.a, setup)
    )
    shell_id = result["shell_id"]
    with winrm_cluster.api(winrm_cluster.b) as api_b:
        api_b.close_session(live_session(api_b, setup.user.username).id)
    thread.join(20)
    wait_for(lambda: server.delete_count(shell_id) == 1, "the Delete on the target")
    time.sleep(3)
    assert server.delete_count(shell_id) == 1


def test_one_session_and_one_approval_across_nodes(winrm_cluster):
    """One user session and one target session for a user reached through both
    nodes; one approval admits both; a rejected approval refuses both; node B
    raises no second prompt while node A's claim is pending."""
    with winrm_cluster.api() as api:
        admitted = winrm_cluster.setup(api, require_approval=True)
        on_a, result_a = start_in_thread(
            lambda: winrm_cluster.client(winrm_cluster.a, admitted).run_cmd("echo", ["a"])
        )
        approval = wait_for_pending_approval(
            api, admitted.target.name, admitted.user.username
        )
        on_b, result_b = start_in_thread(
            lambda: winrm_cluster.client(winrm_cluster.b, admitted).run_cmd("echo", ["b"])
        )
        time.sleep(3)
        assert len(pending_approvals(api, admitted)) == 1
        approve_once(api, approval)
        for thread, result in [(on_a, result_a), (on_b, result_b)]:
            thread.join(30)
            assert "error" not in result, result.get("error")
            assert result["value"].rc == 0
        sessions = [
            s
            for s in api.get_sessions(username=admitted.user.username).items
            if s.protocol == "WinRM"
        ]
        assert len(sessions) == 1

        rejected = winrm_cluster.setup(api, require_approval=True)
        on_a, result_a = start_in_thread(
            lambda: winrm_cluster.client(winrm_cluster.a, rejected).run_cmd("echo", ["a"])
        )
        approval = wait_for_pending_approval(
            api, rejected.target.name, rejected.user.username
        )
        on_b, result_b = start_in_thread(
            lambda: winrm_cluster.client(winrm_cluster.b, rejected).run_cmd("echo", ["b"])
        )
        time.sleep(2)
        api.reject_session(approval.id, sdk.RejectSessionRequest(target=approval.target))
        for thread, result in [(on_a, result_a), (on_b, result_b)]:
            thread.join(30)
            assert "error" in result, "a rejected client must not get a result"


def test_a_ticket_opened_on_one_node_joins_on_the_other_without_a_use(
    winrm_cluster, setup
):
    """The ticket is spent once, by the node that opens the session; the other
    node joins that session (one session, no second use, no role needed)."""
    with winrm_cluster.api() as api:
        # a user that only the ticket gives access: no role, no password
        user = api.create_user(
            sdk.CreateUserRequest(username=f"winrm-ticket-{uuid4()}")
        )
        ticket = api.create_ticket(
            sdk.CreateTicketRequest(
                username=user.username,
                target_name=setup.target.name,
                number_of_uses=1,
            )
        )

        def uses_left():
            return next(
                t.uses_left for t in api.get_tickets() if t.id == ticket.ticket.id
            )

        def client(node):
            return warpgate_client(node, f"ticket-{ticket.secret}", "x")

        assert client(winrm_cluster.a).run_cmd("echo", ["a"]).rc == 0
        assert uses_left() == 0
        # the ticket is used up: only a join can still use it
        result = client(winrm_cluster.b).run_cmd("echo", ["b"])
        assert (result.rc, result.stdout) == (0, b"b\r\n")
        assert uses_left() == 0
        assert len(winrm_sessions(api, user.username)) == 1


def test_a_shell_of_one_node_is_used_on_the_other(winrm_cluster, setup):
    server = winrm_cluster.server
    client_a = winrm_cluster.client(winrm_cluster.a, setup)
    shell_id = client_a.pywinrm_protocol().open_shell()

    on_b = winrm_cluster.client(winrm_cluster.b, setup).pywinrm_protocol()
    command_id = on_b.run_command(shell_id, "echo", ["from-b"])
    out, _, rc = on_b.get_command_output(shell_id, command_id)
    assert (rc, out) == (0, b"from-b\r\n")
    on_b.cleanup_command(shell_id, command_id)

    bob = winrm_cluster.another_user(setup, f"{setup.user.username}-bob")
    bob_on_b = winrm_cluster.client(winrm_cluster.b, setup, bob).pywinrm_protocol()
    with pytest.raises(WinRMError):
        bob_on_b.run_command(shell_id, "echo", ["x"])
    assert len(requests_of(server, "/Command", shell_id)) == 1


def test_disconnect_on_one_node_reconnect_on_the_other_then_kill(winrm_cluster, setup):
    server = winrm_cluster.server
    shell_id = winrm_cluster.client(winrm_cluster.a, setup).pywinrm_protocol().open_shell()
    assert wsman_call(
        winrm_cluster.client(winrm_cluster.a, setup), "Disconnect", shell_id
    ).status_code == 200
    assert shell_id.upper() in server.control()["disconnected"]

    # a new connection on the other node takes the shell over
    on_b = winrm_cluster.client(winrm_cluster.b, setup)
    assert wsman_call(on_b, "Reconnect", shell_id).status_code == 200
    assert shell_id.upper() not in server.control()["disconnected"]

    with winrm_cluster.api(winrm_cluster.b) as api_b:
        # kill the session that holds the shell now
        sessions = sorted(
            (
                s
                for s in api_b.get_sessions(username=setup.user.username).items
                if s.protocol == "WinRM" and s.ended is None
            ),
            key=lambda s: s.started,
        )
        api_b.close_session(sessions[-1].id)
    wait_for(lambda: server.delete_count(shell_id) == 1, "the Delete on the target")
    time.sleep(3)
    assert server.delete_count(shell_id) == 1


def test_an_admin_kill_on_one_node_ends_both_and_refuses_a_reconnect(
    winrm_cluster, setup
):
    thread_a, result_a = start_inflight_receive(
        winrm_cluster.server, winrm_cluster.client(winrm_cluster.a, setup)
    )
    thread_b, result_b = start_in_thread(
        lambda: winrm_cluster.client(winrm_cluster.b, setup).run_cmd("slowcmd")
    )
    time.sleep(2)
    with winrm_cluster.api(winrm_cluster.b) as api_b:
        api_b.close_session(live_session(api_b, setup.user.username).id)
    for thread in (thread_a, thread_b):
        thread.join(20)
        assert not thread.is_alive()
    # within the kill window the user is refused on both nodes
    for node in winrm_cluster.nodes:
        client = winrm_cluster.client(node, setup)
        assert client.identify().status_code == 503
    for node in winrm_cluster.nodes:
        client = winrm_cluster.client(node, setup)
        assert wait_for_status_other_than(client.identify, 503).status_code == 200


def test_a_graceful_stop_of_the_owner_ends_the_connection_on_the_peer(
    winrm_cluster, setup
):
    server = winrm_cluster.server
    # the session is opened (and so owned) by node A, then joined by node B
    winrm_cluster.client(winrm_cluster.a, setup).run_cmd("echo", ["open"])
    thread, result = start_inflight_receive(
        server, winrm_cluster.client(winrm_cluster.b, setup)
    )
    shell_id = result["shell_id"]
    winrm_cluster.a.process.send_signal(signal.SIGINT)
    # the peer notices at its next poll of the session
    thread.join(15)
    assert not thread.is_alive(), "the connection on the peer outlived its owner"
    wait_for(lambda: server.delete_count(shell_id) == 1, "the Delete on the target")
    # a node that stops is no kill: the client is not refused on the peer, and
    # the shell was closed because the node was shutting down
    client_b = winrm_cluster.client(winrm_cluster.b, setup)
    assert client_b.identify().status_code == 200
    with winrm_cluster.api(winrm_cluster.b) as api:
        entry = wait_for_audit_event(
            api,
            setup.user.username,
            AUDIT_SHELL_CLEANUP,
            shell_id=shell_id.upper(),
        )
    assert log_value(entry, "trigger") == CLEANUP_TRIGGER_SHUTDOWN


def test_a_client_that_leaves_a_request_on_the_peer_is_audited_as_left(
    winrm_cluster, setup
):
    """A request that was sent and whose client then went away is not a
    refusal: `WinRmClientLeft1`, and the shell stays usable on both nodes."""
    import requests

    server = winrm_cluster.server
    shell_id = winrm_cluster.client(winrm_cluster.a, setup).pywinrm_protocol().open_shell()
    on_b = winrm_cluster.client(winrm_cluster.b, setup)
    p = on_b.pywinrm_protocol()
    command_id = p.run_command(shell_id, "slowcmd", [])
    server.control(receive_delay=30)
    with pytest.raises(requests.exceptions.ReadTimeout):
        wsman_call(
            on_b,
            "Receive",
            shell_id,
            f'<rsp:Receive><rsp:DesiredStream CommandId="{command_id}">'
            "stdout stderr</rsp:DesiredStream></rsp:Receive>",
            timeout=3,
        )
    with winrm_cluster.api(winrm_cluster.b) as api:
        entry = wait_for_audit_event(
            api,
            setup.user.username,
            AUDIT_CLIENT_LEFT,
            shell_id=shell_id.upper(),
        )
    assert log_value(entry, "action").endswith("/Receive")
    server.control(receive_delay=0)
    # the shell is still there and usable from the other node
    assert shell_id.upper() in server.shell_ids()
    on_a = winrm_cluster.client(winrm_cluster.a, setup).pywinrm_protocol()
    command_id = on_a.run_command(shell_id, "echo", ["still"])
    out, _, rc = on_a.get_command_output(shell_id, command_id)
    assert (rc, out) == (0, b"still\r\n")


def test_a_node_lost_with_a_live_connection_on_the_peer(winrm_cluster, setup):
    server = winrm_cluster.server
    winrm_cluster.client(winrm_cluster.a, setup).run_cmd("echo", ["open"])
    with winrm_cluster.api() as api:
        session = live_session(api, setup.user.username)
    node_a_id = session_node_id(winrm_cluster, str(session.id))

    # a shell the client detached stays, one it did not is cleaned up
    detached = winrm_cluster.client(winrm_cluster.a, setup).pywinrm_protocol().open_shell()
    assert wsman_call(
        winrm_cluster.client(winrm_cluster.a, setup), "Disconnect", detached
    ).status_code == 200
    thread, result = start_inflight_receive(
        server, winrm_cluster.client(winrm_cluster.b, setup)
    )
    attached = result["shell_id"]

    hard_kill(winrm_cluster.a)
    expire_node(winrm_cluster, node_a_id)

    thread.join(60)
    assert not thread.is_alive(), "the connection on the peer outlived the node loss"
    wait_for(
        lambda: server.delete_count(attached) == 1,
        "the Delete of the attached shell",
        timeout=60,
    )
    time.sleep(5)
    assert server.delete_count(attached) == 1, "the shell was deleted more than once"
    with winrm_cluster.api(winrm_cluster.b) as api:
        entry = wait_for_audit_event(
            api,
            setup.user.username,
            AUDIT_SHELL_CLEANUP,
            shell_id=attached.upper(),
        )
    trigger = log_value(entry, "trigger")
    assert detached.upper() in server.shell_ids()
    assert server.delete_count(detached) == 0

    # a new session opens; it reaches the detached shell and not the deleted one
    client_b = winrm_cluster.client(winrm_cluster.b, setup)
    wait_for_status_other_than(client_b.identify, 503)
    assert wsman_call(client_b, "Reconnect", detached).status_code == 200
    assert wsman_call(client_b, "Reconnect", attached).status_code != 200

    # docs 03, "Node loss": the audit names `node_lost`
    assert trigger == CLEANUP_TRIGGER_NODE_LOST


@slow
def test_a_reconnect_after_an_idle_end_is_not_refused_and_finds_its_shells(
    winrm_cluster, setup
):
    server = winrm_cluster.server
    client = winrm_cluster.client(winrm_cluster.a, setup)
    shell_id = client.pywinrm_protocol().open_shell()
    with winrm_cluster.api() as api:
        first = live_session(api, setup.user.username)

    # no connection for the idle grace period ends the session by itself
    def ended():
        with winrm_cluster.api() as api:
            return api.get_session(first.id).ended is not None

    wait_for(ended, "the idle end", timeout=90)
    assert client.identify().status_code == 200, "an idle end must not look like a kill"
    assert shell_id.upper() in server.shell_ids()

    # the new session picks the shell up again
    p = client.pywinrm_protocol()
    command_id = p.run_command(shell_id, "echo", ["again"])
    out, _, rc = p.get_command_output(shell_id, command_id)
    assert (rc, out) == (0, b"again\r\n")
    with winrm_cluster.api() as api:
        second = live_session(api, setup.user.username)
    assert second.id != first.id


def test_past_the_maximum_age_old_connections_continue_on_both_nodes(
    processes, winrm_server, cluster_db
):
    from .winrm_cluster import running_cluster

    with running_cluster(
        processes,
        winrm_server,
        cluster_db,
        config_patch={"winrm": {"session_max_age": "20s"}},
    ) as cluster:
        with cluster.api() as api:
            setup = cluster.setup(api)
        cluster.client(cluster.a, setup).run_cmd("echo", ["open"])
        thread_a, result_a = start_inflight_receive(
            winrm_server, cluster.client(cluster.a, setup)
        )
        thread_b, result_b = start_in_thread(
            lambda: cluster.client(cluster.b, setup).run_cmd("slowcmd")
        )
        with cluster.api() as api:
            first = live_session(api, setup.user.username)
        time.sleep(25)

        # a new connection gets a new session
        assert cluster.client(cluster.b, setup).identify().status_code == 200
        with cluster.api() as api:
            live = [
                s
                for s in api.get_sessions(username=setup.user.username).items
                if s.protocol == "WinRM" and s.ended is None
            ]
        assert len({s.id for s in live}) == 2
        # neither old connection was cut, and the old session is still open
        assert thread_a.is_alive() and thread_b.is_alive()
        assert first.id in {s.id for s in live}


@slow
def test_a_connection_on_the_peer_keeps_the_session_alive_past_the_idle_grace(
    winrm_cluster, setup
):
    winrm_cluster.client(winrm_cluster.a, setup).run_cmd("echo", ["open"])
    with winrm_cluster.api() as api:
        first = live_session(api, setup.user.username)
    thread, result = start_inflight_receive(
        winrm_cluster.server, winrm_cluster.client(winrm_cluster.b, setup)
    )
    # past the idle grace period; only node B has had a connection (its long
    # poll runs for 60 s)
    time.sleep(75)
    with winrm_cluster.api() as api:
        assert api.get_session(first.id).ended is None
    thread.join(30)


@slow
def test_one_connection_per_request_on_the_peer_keeps_one_session(winrm_cluster, setup):
    """Every request on its own connection, each closed before the next, on the
    node that did not open the session: for two minutes (past the idle grace
    period) there is one session, no second approval and no shell cleanup."""
    server = winrm_cluster.server
    shell_id = winrm_cluster.client(winrm_cluster.a, setup).pywinrm_protocol().open_shell()
    with winrm_cluster.api() as api:
        first = live_session(api, setup.user.username)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        client = winrm_cluster.client(winrm_cluster.b, setup)
        assert client.identify().status_code == 200
        time.sleep(5)
    with winrm_cluster.api() as api:
        sessions = [
            s
            for s in api.get_sessions(username=setup.user.username).items
            if s.protocol == "WinRM"
        ]
        assert [s.id for s in sessions] == [first.id]
        assert sessions[0].ended is None
        assert pending_approvals(api, setup) == []
    assert shell_id.upper() in server.shell_ids()
    assert server.delete_count(shell_id) == 0


def split_pipeline_message(pool, object_id=77):
    """A real CREATE_PIPELINE message of `pool`, cut in two fragments of one PSRP message:
    (start fragment, end fragment). Warpgate audits only what it can decode whole, so the
    halves have to be the halves of a message that decodes."""
    import uuid

    from pypsrp.complex_objects import (
        ApartmentState,
        CommandParameter,
        HostInfo,
        Pipeline,
        PSInvocationState,
        RemoteStreamOptions,
    )
    from pypsrp.messages import CreatePipeline, Destination, Message
    from pypsrp.powershell import PowerShell

    ps = PowerShell(pool)
    ps.add_script("Get-Date")
    create = CreatePipeline(
        True,
        ApartmentState(value=pool.apartment_state),
        RemoteStreamOptions(value=RemoteStreamOptions.ADD_INVOCATION_INFO),
        False,
        HostInfo(host=pool.host),
        Pipeline(is_nested=False, cmds=ps.commands, history=None, redirect_err_to_out=False),
        False,
    )
    packed = Message(
        Destination.SERVER, pool.id, str(uuid.uuid4()), create, pool._serializer
    ).pack()
    cut = len(packed) // 2
    return (
        psrp_fragment(object_id, 0, packed[:cut], start=True, end=False),
        psrp_fragment(object_id, 1, packed[cut:], start=False, end=True),
    )


def open_powershell_command(client, server, before=None):
    """A PowerShell runspace pool opened through `client` and a command on it that carries
    the start of a PSRP message, which a later Send completes: (shell id, command id,
    start fragment, end fragment). `before(shell_id)` runs between the pool and the command:
    a refused request drops what the shell's decoder holds, so a check that needs a refusal
    must not come after the command that began the message."""
    import base64

    from pypsrp.powershell import RunspacePool

    from .winrm_cluster import RES_PS

    pool = RunspacePool(client.pypsrp_wsman())
    pool.open()
    shell_id = server.created_shells()[-1]
    first, rest = split_pipeline_message(pool)
    if before:
        before(shell_id)
    command = wsman_call(
        client,
        "Command",
        shell_id,
        f'<rsp:CommandLine CommandId="{uuid4()}">'
        "<rsp:Command>Invoke</rsp:Command>"
        f"<rsp:Arguments>{base64.b64encode(first).decode()}</rsp:Arguments>"
        "</rsp:CommandLine>",
        resource=RES_PS,
    )
    assert command.status_code == 200, command.text[:600]
    command_id = command.text.split("<rsp:CommandId>")[1].split("<")[0]
    return shell_id, command_id, first, rest


def assert_continuation_refused(response):
    assert response.status_code == 500 and "continues" in response.text.lower(), (
        response.status_code,
        response.text[:1500],
    )


def test_a_continuation_without_its_start_is_refused_and_the_shell_stays_usable(
    winrm_cluster, setup
):
    """The refusal rule on one node: a fragment that is not the start of its
    message, for a message this node has not seen start, is not forwarded."""
    from .winrm_cluster import RES_PS

    server = winrm_cluster.server
    on_a = winrm_cluster.client(winrm_cluster.a, setup)
    lone = psrp_fragment(88, 1, b"no start", start=False, end=True)
    unseen = "11111111-2222-3333-4444-555555555555"

    def lone_continuation(shell_id):
        assert_continuation_refused(
            wsman_call(on_a, "Send", shell_id, send_body(unseen, lone), resource=RES_PS)
        )

    shell_id, command_id, first, rest = open_powershell_command(
        on_a, server, before=lone_continuation
    )
    with winrm_cluster.api() as api:
        blocked = wait_for_audit_event(
            api, setup.user.username, "WinRmRequestBlocked1", shell_id=shell_id.upper()
        )
        assert "continues" in log_value(blocked, "reason")
    assert not requests_of(server, "/Send", shell_id), "forwarded anyway"

    # the same split on one node is accepted: the start (in the Command) was seen here
    assert wsman_call(
        on_a, "Send", shell_id, send_body(command_id, rest), resource=RES_PS
    ).status_code == 200
    # a retried continuation has no start to belong to; a retried start is accepted
    assert_continuation_refused(
        wsman_call(on_a, "Send", shell_id, send_body(command_id, rest), resource=RES_PS)
    )
    assert wsman_call(
        on_a, "Send", shell_id, send_body(command_id, first), resource=RES_PS
    ).status_code == 200
    assert shell_id.upper() in server.shell_ids()


def test_a_continuation_on_another_node_is_refused_and_the_shell_stays_usable(
    winrm_cluster, setup
):
    from .winrm_cluster import RES_PS

    server = winrm_cluster.server
    on_a = winrm_cluster.client(winrm_cluster.a, setup)
    on_b = winrm_cluster.client(winrm_cluster.b, setup)
    shell_id, command_id, first, rest = open_powershell_command(on_a, server)

    assert_continuation_refused(
        wsman_call(on_b, "Send", shell_id, send_body(command_id, rest), resource=RES_PS)
    )
    with winrm_cluster.api() as api:
        wait_for_audit_event(api, setup.user.username, "WinRmRequestBlocked1")

    # a retried Send that is a start is accepted on the other node
    assert wsman_call(
        on_b, "Send", shell_id, send_body(command_id, first), resource=RES_PS
    ).status_code == 200
    # the shell is still usable; the same split on one node is accepted
    assert wsman_call(
        on_b, "Send", shell_id, send_body(command_id, rest), resource=RES_PS
    ).status_code == 200
    assert shell_id.upper() in server.shell_ids()


def test_a_failed_shell_row_write_aborts_the_answer_and_deletes_the_shell(
    winrm_cluster, setup
):
    if winrm_cluster.database.kind not in ("sqlite", "postgres"):
        pytest.skip("the failure is injected with a sqlite or postgres trigger")
    server = winrm_cluster.server
    if winrm_cluster.database.kind == "sqlite":
        create = (
            "CREATE TRIGGER wgtest_shell_insert BEFORE INSERT ON winrm_shells "
            "BEGIN SELECT RAISE(ABORT, 'injected'); END;"
        )
        drop = "DROP TRIGGER wgtest_shell_insert;"
    else:
        create = (
            "CREATE FUNCTION wgtest_shell_fail() RETURNS trigger LANGUAGE plpgsql AS "
            "$$ BEGIN RAISE EXCEPTION 'injected'; END $$; "
            "CREATE TRIGGER wgtest_shell_insert BEFORE INSERT ON winrm_shells "
            "FOR EACH ROW EXECUTE FUNCTION wgtest_shell_fail();"
        )
        drop = (
            "DROP TRIGGER wgtest_shell_insert ON winrm_shells; "
            "DROP FUNCTION wgtest_shell_fail();"
        )
    winrm_cluster.exec_sql(create)
    try:
        with pytest.raises(Exception):
            winrm_cluster.client(winrm_cluster.a, setup).pywinrm_protocol().open_shell()
    finally:
        winrm_cluster.exec_sql(drop)

    created = server.created_shells()
    assert len(created) == 1
    wait_for(lambda: server.delete_count(created[0]) == 1, "the compensating Delete")
    with winrm_cluster.api() as api:
        entries = api.get_logs(sdk.GetLogsRequest(username=setup.user.username, limit=200))
    assert not [
        e for e in entries if (e.values or {}).get("_type") == AUDIT_SHELL_OPENED
    ], "a created event was emitted for a shell that was not recorded"


def test_a_shell_used_on_both_nodes_has_a_partial_second_recording(
    winrm_cluster, setup
):
    """Only PowerShell shells have a terminal recording. The node that did not
    see the shell being created writes a recording marked partial."""
    from pypsrp.complex_objects import RunspacePoolState
    from pypsrp.powershell import PowerShell, RunspacePool

    on_a = winrm_cluster.client(winrm_cluster.a, setup)
    on_b = winrm_cluster.client(winrm_cluster.b, setup)
    with RunspacePool(on_a.pypsrp_wsman()) as pool_a:
        ps = PowerShell(pool_a)
        ps.add_script("Get-Date")
        assert ps.invoke() == ["hello"]
        # the same shell, driven through the other node (what the balancer or
        # a Connect-PSSession after a Disconnect-PSSession does)
        shell_id = pool_a.shell.id.upper()
        pool_b = RunspacePool(on_b.pypsrp_wsman())
        pool_b.id = pool_a.id
        pool_b.shell.id = pool_a.shell.id
        pool_b.shell._selector_set = pool_a.shell._selector_set
        pool_b.state = RunspacePoolState.OPENED
        for attr in ("protocol_version", "ps_version", "serialization_version"):
            setattr(pool_b, attr, getattr(pool_a, attr))
        ps_b = PowerShell(pool_b)
        ps_b.add_script("Get-Date")
        assert ps_b.invoke() == ["hello"]

    def terminal_recordings():
        with winrm_cluster.api() as api:
            found = []
            for s in api.get_sessions(username=setup.user.username).items:
                found += [
                    r
                    for r in api.get_session_recordings(s.id)
                    if r.kind == sdk.RecordingKind.TERMINAL
                ]
        return found

    wait_for(lambda: len(terminal_recordings()) >= 2, "two terminal recordings")
    recordings = terminal_recordings()
    assert len(recordings) == 2
    partial = [json.loads(r.metadata).get("partial") for r in recordings]
    assert sorted(partial) == [False, True]
    with winrm_cluster.api() as api:
        wait_for_audit_event(
            api, setup.user.username, "WinRmPowerShellNote1", shell_id=shell_id
        )


def test_revoking_access_ends_the_session_on_both_nodes(winrm_cluster, setup):
    server = winrm_cluster.server
    winrm_cluster.client(winrm_cluster.a, setup).run_cmd("echo", ["open"])
    thread_a, _ = start_inflight_receive(
        server, winrm_cluster.client(winrm_cluster.a, setup)
    )
    thread_b, _ = start_in_thread(
        lambda: winrm_cluster.client(winrm_cluster.b, setup).run_cmd("slowcmd")
    )
    time.sleep(2)
    with winrm_cluster.api() as api:
        api.delete_user_role(setup.user.id, setup.role.id)
    for thread in (thread_a, thread_b):
        thread.join(30)
        assert not thread.is_alive(), "a connection outlived the revoked role"

    # the end is a kill: logins are refused for a moment on both nodes
    with winrm_cluster.api() as api:
        api.add_user_role(setup.user.id, setup.role.id)
    for node in winrm_cluster.nodes:
        client = winrm_cluster.client(node, setup)
        assert wait_for_status_other_than(client.identify, 503).status_code == 200
    with winrm_cluster.api() as api:
        thread_a, _ = start_inflight_receive(
            server, winrm_cluster.client(winrm_cluster.a, setup)
        )
        thread_b, _ = start_in_thread(
            lambda: winrm_cluster.client(winrm_cluster.b, setup).run_cmd("slowcmd")
        )
        time.sleep(2)
        api.delete_user(setup.user.id)
    for thread in (thread_a, thread_b):
        thread.join(30)
        assert not thread.is_alive(), "a connection outlived the deleted user"


def test_a_dropped_connection_reconnects_on_the_other_node_and_joins(
    winrm_cluster, setup
):
    """With Basic there is no sealed state: the client logs in again on the
    other node and joins the session that is already open."""
    first = winrm_cluster.client(winrm_cluster.a, setup)
    shell_id = first.pywinrm_protocol().open_shell()
    with winrm_cluster.api() as api:
        before = live_session(api, setup.user.username)
    # the first connection is gone; the next request comes in on node B
    second = winrm_cluster.client(winrm_cluster.b, setup).pywinrm_protocol()
    command_id = second.run_command(shell_id, "echo", ["joined"])
    out, _, rc = second.get_command_output(shell_id, command_id)
    assert (rc, out) == (0, b"joined\r\n")
    with winrm_cluster.api() as api:
        sessions = [
            s
            for s in api.get_sessions(username=setup.user.username).items
            if s.protocol == "WinRM" and s.ended is None
        ]
    assert [s.id for s in sessions] == [before.id]
