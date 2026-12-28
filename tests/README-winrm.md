# WinRM tests

The WinRM tests run in four tiers. Each tier needs more than the one before it.

| Tier | Needs | Command |
|---|---|---|
| Unit | Rust toolchain | `cargo test -p warpgate-winrm-soap -p warpgate-winrm-seal -p warpgate-winrm-gss -p warpgate-winrm-psrp -p warpgate-protocol-winrm` |
| Non-lab pytest | built `warpgate`, Python environment of `tests/pyproject.toml`, Docker for one test | `cd tests && poetry run pytest -k winrm` |
| Lab pytest and lab Rust tests | the WinRM lab (a Windows domain controller, a KDC, a keytab) | see below |
| Fuzz | `cargo-fuzz`, the repo nightly toolchain | `cargo fuzz run <target> -- -max_total_time=30` in each package's `fuzz` directory |

## Unit tests

The crates `warpgate-winrm-soap`, `-seal`, `-gss`, `-psrp` and
`warpgate-protocol-winrm` carry their own tests. `warpgate-protocol-winrm`
starts the Python fake WS-Man target (`tests/winrm_fake_server.py`) as a
subprocess in `tests/upstream_fake_server.rs`:

- `python3` from `PATH` must import `cryptography`; `WINRM_FAKE_PYTHON` names
  another interpreter and `WINRM_FAKE_SERVER` another copy of the script.
- A missing interpreter, module or script fails the tests with the reason.

Tests that need the lab are `#[ignore]` with the reason in the test report. Run
them with `-- --ignored` and `WARPGATE_TEST_LAB_DIR` set (see "The lab"):

    WARPGATE_TEST_LAB_DIR=/path/to/lab cargo test -p warpgate-winrm-gss -p warpgate-protocol-winrm -- --ignored

## Non-lab pytest

These tests start a real `warpgate` and the fake WS-Man target, and drive the
gateway with pywinrm and pypsrp. They are always on: `pywinrm` and `pypsrp` are
dependencies of `tests/pyproject.toml`, and a missing one is an import error,
not a skip.

    cargo build -p warpgate --features postgres   # builds target/debug/warpgate
    cd tests && poetry install && poetry run pytest -k winrm

The `--features postgres` is for the `[postgres]` cluster tests: a plain
`cargo build -p warpgate` has the SQLite driver only, and those tests then fail
at once with the build command (`tests/run.sh` builds with `--all-features`).
They also need Docker (a `postgres:16-alpine` container published on
127.0.0.1 only).

`test_winrm_sid_binding.py` needs the `mint_pac_token` example of
`warpgate-winrm-gss`, which makes Kerberos logins for a chosen SID without a
KDC. The `mint_pac_token_binary()` helper of `winrm_lab.py` builds it
(`cargo build -p warpgate-winrm-gss --example mint_pac_token --features test-util`)
on first use and fails the test when the build fails. Set
`WARPGATE_TEST_MINT_PAC_TOKEN` to use a prebuilt file.

`test_winrm_keytab.py::test_a_keytab_in_a_secret_backend_loads`
starts a Vault container and needs Docker; the other tests need none.

### Files

| File | What |
|---|---|
| `winrm_fake_server.py` | Fake WS-Man target, see below |
| `winrm_client.py` | `WinRMClient` (pywinrm and pypsrp behind one interface), target and user setup helpers, audit and recording wait helpers |
| `winrm_conftest.py` | Fixtures `winrm_server` (fake target, per test), `winrm_wg` (Warpgate with the WinRM listener), `kerberos_wg` (plain-HTTP listener and a keytab with a random key), `winrm_cluster` (two nodes on one database) |
| `winrm_cluster.py`, `test_winrm_cluster.py` | Two-node cluster fixture and helpers, and the cluster tests (see "Cluster tests") |
| `winrm_keytab.py` | Builds MIT keytabs |
| `winrm_logtext.py` | Matching on the process log, for what no audit event carries (keytab loading, warnings), with the expected text as constants |
| `winrm_lab.py` | Lab helpers: `lab_only`, lab directory, credentials, `dc`, example binaries |
| `winrm_api_cases.py` | Permission cases for the WinRM admin API calls, added to `test_api.py` |
| `test_winrm_fake_server.py` | Self-tests of the fake target |
| `test_winrm_user_auth_password.py`, `_user_auth_ticket.py`, `_mfa_policy.py`, `_approval.py`, `_login_audit.py` | Logins, tickets, credential policy, approval gates, refusals and their audit events |
| `test_winrm_target_by_path.py`, `_target_negotiate.py`, `_sni.py`, `_early_answer.py` | Target selection, Negotiate to the target, certificate selection by TLS server name, answers sent before the request is read |
| `test_winrm_recording_and_audit.py`, `_psrp.py`, `_config_switches.py`, `_audit_text_and_login_limits.py` | Recordings, audit events, PSRP decoding, configuration switches, command text in the audit log |
| `test_winrm_hardening.py`, `_limits.py` | Shell ownership, unauditable requests, connection and session limits |
| `test_winrm_kill_session.py`, `_kill_cleanup.py` | Closing a session aborts in-flight requests and cleans up its shells on the target |
| `test_winrm_ask_at_connect.py` | Targets whose Windows password is supplied at connect time: the supply route, upstream use, wipes, cleanup order, kill-switch, canary scan, and the wrapper `docs/winrm/Connect-WarpgateSession.ps1` under PowerShell 7 (see "Ask at connect tests") |
| `test_winrm_kerberos.py`, `_keytab.py`, `_sid_binding.py` | Kerberos listener, credential kind, keytab handling, SID binding (the Kerberos listener tests need no KDC) |
| `test_winrm_kerberos_edge.py`, `_service_classes.py`, `_linux_clients.py`, `_kill_cleanup_lab.py` | Lab only |

### What the fake target proves

`winrm_fake_server.py` is a plain Python HTTPS server. A pass against it shows
that Warpgate handles HTTP and SOAP framing, audit, recording, correlation,
cleanup and fault pass-through. It does not show:

- Negotiate, Kerberos or NTLM sealing on the target leg. The fake speaks Basic
  over TLS only.
- Incremental `Receive`. It answers `Done` on the first call.
- Real command behaviour. `echo`, `fail` and a few other commands are matched
  by regular expressions.
- PSRP beyond a handshake and one string output.

The lab tests cover these.

Run the fake by hand:

    python tests/winrm_fake_server.py --cert-dir /tmp/wm --log /tmp/wm/req.jsonl --port 5986

Connect with `winrm.Protocol(endpoint="https://127.0.0.1:5986/wsman",
transport="basic", username="winuser", password="fake-winrm-password",
server_cert_validation="ignore", message_encryption="never")`. Runtime
switches: `POST /__control` with JSON `{"receive_delay": 60}` (long-poll
Receive), `{"faults": {"/Command": {...}}}`, `{"command_output": "text"}`.

### Environment variables

| Variable | Effect |
|---|---|
| `WARPGATE_TEST_WINRM=1` | Enables the WinRM listener in every `start_wg()` (`winrm=True` does it per call) |
| `WARPGATE_TEST_MINT_PAC_TOKEN` | Prebuilt `mint_pac_token` example |
| `WARPGATE_TEST_PWSH` | PowerShell 7 executable for the wrapper tests (default: `pwsh` on `PATH`; the tests skip without one) |

## Ask at connect tests

`test_winrm_ask_at_connect.py` creates targets with `auth.kind: AskAtConnect`, supplies the password with
`PUT /<target>/warpgate/credential` and then drives the gateway with pypsrp and pywinrm. The fake target logs the
`Authorization` header of every request, so the tests compare what Warpgate sent upstream with what the user
supplied, and a rotation of the fake's password (`control(password=...)`) is a Windows account whose password
changed. The fake answers an Identify with Basic 200 for the current password and 401 otherwise, which is the
check Warpgate makes at supply.

- The password under test is a canary with `:`, quotes, `%`, a backslash and non-ASCII characters. The canary test
  looks for it (plain, JSON-escaped and base64) in the gateway's log output, every audit row, the sessions and
  recording metadata, the gateway's whole data directory (database, recordings, config) and the HTTP answers.
- The kill-switch, plain-HTTP and canary tests start a gateway of their own; the others share `winrm_wg`.
- The time-limit test waits for a one-minute TTL and the vacuum (about 90 s); the admin-kill tests wait out the
  refusal window after a kill. `test_a_cluster_of_two_nodes_refuses_the_supply` uses the `winrm_cluster` fixture
  (SQLite, and PostgreSQL when Docker is there).
- The wrapper tests run `Connect-WarpgateSession.ps1` in PowerShell 7 (`WARPGATE_TEST_PWSH`, or `pwsh` on the
  path) with a transcript, and skip without it. PowerShell 7 on Linux cannot open a WSMan session, so they replace
  `New-PSSession` with a stub or a failure; the real `New-PSSession` through Warpgate needs the test domain (see below).
  Windows PowerShell 5.1 is not run by these tests.

## Cluster tests

`test_winrm_cluster.py` starts two Warpgate nodes on one database and a fake
WS-Man target that both proxy to. The target is a process of its own, so its
shell table (`winrm_server.shell_ids()`, `created_shells()`, `delete_count()`)
shows what exists on the Windows side while a node is stopped or killed.

    cd tests && poetry run pytest test_winrm_cluster.py

- The `winrm_cluster` fixture (`winrm_cluster.py`) is parametrized by database:
  `sqlite` (one shared file) and `postgres` (a container named
  `wgtest-cluster-pg-*`). `WARPGATE_TEST_CLUSTER_DBS=sqlite,postgres,mysql`
  chooses the set; `mysql` uses a `wgtest-cluster-mysql-*` container. A database
  that needs Docker skips when Docker or the image is unavailable (run with `-rs` to see the
  reason); with `WARPGATE_REQUIRE_DB_TESTS=1` it fails instead. The same variable makes the Rust
  database tests (`WARPGATE_TEST_POSTGRES_URL` / `WARPGATE_TEST_MYSQL_URL`) fail when their
  server is not configured; without it they print a `SKIPPED:` line on stderr and pass.
- A missing `target/debug/warpgate` skips the tests with the path in the reason.
- Tests marked `slow` wait out a real time limit (the idle grace period of
  60 s, a long poll of 60 s, two minutes of one-request-per-connection traffic).
  `-m "not slow"` leaves them out. The product's windows are not shortened: the
  50 s refusal after a kill and the 26 to 28 s of the node-loss reaper are
  waited out, so one case takes up to a minute and a half.
- The tests cover the shared state of sessions and shells: one session and one
  approval across nodes, a ticket joined on the other node without a second use,
  a shell used, disconnected, reconnected and killed from the other node, the
  kill refusal on both nodes, a graceful stop of the owning node (the peer is not
  refused, cleanup trigger `shutdown`), node loss (reaper, cleanup, detached
  shells kept; the node's heartbeat is aged in the database), reconnect after an
  idle end, session maximum age, revocation and user deletion, a split `Send`
  refused on the other node, a failed shell row write that aborts the answer
  (a trigger injected into sqlite or postgres), a partial terminal recording on
  the node that did not see the shell created, and `WinRmClientLeft1`.
- Known product gap: the cleanup of a lost node's session is audited with
  trigger `kill` where the docs say `node_lost`; the node-loss test finishes as
  an expected failure (`XFAIL`) until that is fixed.

## The lab

The lab is a Windows Server domain controller (`dc.example.test`, realm `EXAMPLE.TEST`)
with a KDC, a service account for `HTTP/warpgate.example.test` and the users
`alice` and `Administrator`. Its WinRM HTTP and HTTPS listeners are forwarded to
`127.0.0.1`. Lab tests are skipped unless `WARPGATE_TEST_WINRM_LAB=1`; the skip
reason names the variables to set. With the switch on, a missing variable,
directory or build is a failure, never a skip.

| Variable | Meaning |
|---|---|
| `WARPGATE_TEST_WINRM_LAB=1` | Runs the lab tests |
| `WARPGATE_TEST_LAB_DIR` | Directory with `creds.env` (`ADMIN_PW=`, `ALICE_PW=`), `warpgate.keytab`, `krb5.conf` and the `dc-exec` helper that runs a PowerShell script on the controller |
| `WARPGATE_TEST_LAB_HOST_ADDR` | Address on which the controller reaches the test machine (tests that connect from Windows by IP) |
| `WARPGATE_TEST_LAB_DC_HTTP_PORT`, `_DC_HTTPS_PORT`, `WARPGATE_TEST_LAB_KDC_URL` | Forwarded listeners and KDC, default `15985`, `15986` and `tcp://127.0.0.1:1088` |
| `WARPGATE_TEST_LAB_REALM`, `_DC_HOST`, `_DC_NAME`, `_SPN_HOST`, `_DC_EXEC` | The names of the lab where it differs from the neutral defaults `EXAMPLE.TEST`, `dc.example.test`, `DC` (the host name the controller reports), `warpgate.example.test` and `dc-exec` (the helper file in the lab directory). The Rust lab tests and `winrm_lab.py` read them; a few literals in the other lab tests (`test_winrm_kerberos_edge.py`, `_service_classes.py`) use the defaults |
| `WARPGATE_TEST_LAB_MINT` | Prebuilt `lab_mint` example (built on first use otherwise) |
| `WARPGATE_TEST_KRB_EDGE_DIR` | Keytabs for `test_winrm_kerberos_edge.py`: `multi.keytab`, `rc4.keytab`, `rot1.keytab`, `rot2.keytab`, `warpgate-only.keytab`, `pw.env` |
| `WARPGATE_TEST_LINUX_VENV` | Virtualenv with pywinrm, pykerberos, pypsrp and gssapi for `test_winrm_linux_clients.py` |

Run the lab pytest tier:

    cd tests
    WARPGATE_TEST_WINRM_LAB=1 WARPGATE_TEST_LAB_DIR=/path/to/lab \
      WARPGATE_TEST_LAB_HOST_ADDR=192.0.2.10 poetry run pytest -k winrm

The lab Rust tests take `WARPGATE_TEST_LAB_DIR` (and the name variables above) and run with `--ignored`.
The unit tier does not need the lab.

## Fuzz

Five fuzz packages (`warpgate-winrm-soap`, `-seal`, `-gss`, `-psrp` and
`warpgate-protocol-winrm`, each in its `fuzz` directory) are workspaces of their
own. Seed each corpus with the package's `seed.py` where it has one and run every
target with `cargo fuzz run <target> -- -max_total_time=30`. Each package's `README.md` lists its targets
and how to run one for longer.

The fuzz targets and the acceptor rely on `catch_unwind` around calls into
`sspi`, which needs `panic = "unwind"` in the release profile.

## Warpgate-in-front tests

`winrm_wg` calls `start_wg(winrm=True)`, which adds
`winrm: {enable: true, listen: 0.0.0.0:<port>, certificate, key}` to the
configuration, as it does for `vnc` and `rdp`. Behaviour the tests rely on:

- Basic with the username `user:target` and the user's password, `ticket-<secret>`
  as the username or the password, or the plain `user` with the target in the
  path `/<target>/wsman`.
- `401` with `WWW-Authenticate: Basic realm="WSMAN"` for bad credentials; `403`
  for an authenticated user whose target is unknown, forbidden or missing.
- Audit events `WinRmShellOpened1`, `WinRmCommandStarted1` (value `command`)
  and `WinRmCommandFinished1` (value `exit_code`).
