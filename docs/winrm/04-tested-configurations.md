# Appendix: tested configurations

What has been run against a real Warpgate with real clients and targets. "Tested" means observed by running it, not read in code. Anything not listed was not run.

**Which build.** The rows come from several test runs made on different builds of this fork, not from one named commit. Before a release, the rows that the release depends on are run again on the release build.

Test environment: one Windows Server 2022 domain controller (also the KDC and the target), one Windows 11 24H2, two Warpgate nodes on one host, PostgreSQL 16 and HAProxy 2.9 in containers.

## Clients

| Client | Authentication | HTTPS 5986 | HTTP 5985 (sealed) | Notes |
|---|---|---|---|---|
| Windows PowerShell 5.1, Windows Server 2022 | Basic | tested | refused by design | `New-PSSession`, `Invoke-Command`, `Test-WSMan`, large upload, long poll, 25000-row output |
| same | Kerberos, Negotiate (explicit credentials) | tested | tested | |
| Windows PowerShell 5.1, Windows 11 24H2 | Kerberos (single sign-on and explicit) | tested | tested | Asks for `HOST/<name>`: the keytab needs it |
| same | Negotiate (explicit) | tested | tested | |
| same | Negotiate (single sign-on) | tested | refused by the client unless the host is in `TrustedHosts` | |
| PowerShell 7.4, Windows 11 24H2 | as Windows PowerShell 5.1 | tested | tested | Same results as 5.1 in every check |
| `winrs.exe`, Windows 11 24H2 and Server 2022 | Kerberos via Negotiate | tested | tested | `-ssl` needs a trusted certificate that names the host |
| pywinrm 0.5 | Basic, Kerberos | tested | tested | `winrm.Protocol` to keep the target path |
| pypsrp 0.10 | Basic, Kerberos, Negotiate | tested | tested | `negotiate_service="HTTP"` |
| Ansible (`winrm` connection, ansible-core 2.22, pywinrm) | Basic, Kerberos | tested | tested | |
| curl `--negotiate` | Negotiate | tested | refused (cannot seal) | |

Exercised through the clients above (not every item through every client; the 75 s long poll was measured with the PowerShell clients and `winrs`): running commands and scripts, sessions that keep state, `Disconnect-PSSession` and `Connect-PSSession`, jobs across a disconnect, a 2 MB upload with matching hash, a 75 s long poll, output of 25000 rows, and a refusal of an unknown target, a missing principal credential, a connection by IP address and a wrong name.

### Full-run clients

In the full run the clients were Windows PowerShell 5.1 inside Windows Server 2022, pypsrp 0.10.0 and pywinrm 0.5.0 (Python 3, `gssapi` 1.12.0, `pykerberos` 1.2.4). PowerShell 7, `winrs.exe`, Ansible and curl were not part of the full run; their rows above come from separate runs (PowerShell 7.6 long poll and aborted `Create`, and `winrs.exe` timing and `CommandId`).

| Area | Clients | Result |
|---|---|---|
| Login matrix | pypsrp Basic over TLS to eight targets (Basic, NTLM and Kerberos target accounts; plain, TLS and pinned); pywinrm cmd shell; Windows PowerShell 5.1 with Negotiate/Kerberos over the plain and the TLS listener | 29 of 29 checks. A wrong pin is refused with 502 and audited with the presented SHA-256. Windows 11 (pypsrp only): NTLM over HTTP, Basic over TLS unpinned and pinned, wrong pin refused |
| Sealed Kerberos | PowerShell 5.1, pypsrp, pywinrm, 400 KB script, plain and TLS listener | 9 of 9; every plain leg seen as `multipart/encrypted` |
| `HOST/` alias and key versions | real tickets, three key versions | `HTTP/` and `HOST/` both accepted; N and N-1 open shells; N-2 refused with the key-version message |
| `CommandId` | PowerShell 5.1, pypsrp, pywinrm | 10 of 10 |
| Keepalive | PowerShell 5.1 `Start-Sleep 75`; pywinrm, pypsrp | PowerShell: response head at 42 s, two documents, no warning. pywinrm and pypsrp never received a Keepalive from the target and got the 500 timeout fault at 60 s, then the answer after a re-poll |
| Aborted `Create`, answer held and `Create` in flight | PowerShell 5.1, pypsrp, pywinrm | 11 of 11 each: no shell left on the target, trigger `client_gone`, a retry works (same `ShellId` for pypsrp) |
| Normal close of PowerShell 5.1 | 18 loops | no `WinRmRequestRejected1` and no `WinRmRequestBlocked1`; `WinRmClientLeft1` rows (7 to 9 in a run) are informational |
| Large PowerShell messages | PowerShell 5.1 and pypsrp, scripts up to 3000 KiB, byte[] arguments up to 2.5 MB, `Copy-Item -ToSession` of 2.5 MB with a hash compare | all pass; above 4 MiB (script of 4500 KiB, byte[] of 3.3 MB and 5 MB, `Copy-Item` of 5 MB) refused with the "larger than 4 MiB" reason, the shell stays usable |
| Terminal recording over 256 KiB | PowerShell 5.1, 8000 lines (648 KiB) | recorded whole, no cut marker |
| Load | 32 pywinrm clients, 5 answers each of 375,000 B and 2,200,000 B | 160 of 160 complete each; median 0.35 s and 1.33 s, peak memory 495 MB and 566 MB (release build, loaded host) |
| PowerShell client shapes | `Enter-PSSession` (piped), `Invoke-Command -ScriptBlock`, `New-PSSession` with `Invoke-Command -Session`, `Import-PSSession`, pypsrp, pywinrm | 9 of 9; nothing blocked, unknown or rejected |

## Targets

| Target | Mode | Tested |
|---|---|---|
| Windows Server 2022 | Basic over TLS (domain account as `user@domain`) | yes |
| Windows Server 2022 | Negotiate with Kerberos, over 5986 and over sealed 5985 | yes |
| Windows Server 2022 | Negotiate with NTLM, over 5986 and over sealed 5985 | yes |
| Windows 11 24H2 | Basic with a local account (plain user name) | yes |
| Windows Server 2022 | certificate pinning, correct and wrong fingerprint | yes |
| Windows Server 2022 | Ask at connect (password supplied by the user, Basic over TLS), PowerShell 5.1 and 7 | **unit tested, python tested; not run against a real Windows target** (see below) |

## Server features

| Feature | Tested against |
|---|---|
| Keytab with `HTTP/` and `HOST/` entries; both classes accepted | Windows 11 and Server 2022 clients, tickets from a real KDC |
| Several service names in one keytab; key rotation with reload; RC4-only account refused | Windows PowerShell 5.1 |
| Credential bound to an account SID: accepted, other SID refused, recreated account refused | Real KDC and PAC |
| `require_pac` on and off | Real KDC |
| Re-check of a live Kerberos connection after a credential is deleted | Windows PowerShell 5.1, refused on the next request |
| Admin kill: shells closed on the target, detached shell kept | pypsrp with Basic over TLS and with Kerberos over sealed 5985 |
| `record_winrm_bodies` off: metadata kept, terminal recording dropped | Windows PowerShell 5.1 |
| `allow_wmi`: refused by default, allowed after the switch | `New-CimSession`, `Get-CimInstance` |
| Keytab from a secret backend | Vault (development server) |
| Shell ownership between two users on one target | Windows Server 2022 |

## Ask at connect

The authentication mode "Ask at connect" and `Connect-WarpgateSession.ps1` have not been run against a real Windows target yet. Status of each layer:

| Layer | Status |
|---|---|
| Rust unit tests (secret, cell and vault, supply route, upstream use, lifecycle and cleanup, config, audit text) | tested |
| Python tests against the fake target (`tests/test_winrm_ask_at_connect.py`): supply and run, no credential, wrong password at supply, target refusal mid-session, withdrawing, status never shows the value, replacement, `Disconnect` refused, cleanup before wipe on an admin kill, kill-switch, two users, plain HTTP refused, time limit, canary scan, two-node refusal | tested (pypsrp and pywinrm). The fake target does not prove how a real Windows target answers an Identify with Basic |
| The wrapper in PowerShell 7 on Linux (supply path, error messages, withdrawing after a failed `New-PSSession`, no password in output or transcript) | tested with a stubbed `New-PSSession`: PowerShell 7 on Linux cannot open a WSMan session |
| The wrapper in Windows PowerShell 5.1 and PowerShell 7 on Windows, a real `New-PSSession` through Warpgate | not run against a real target |
| Windows Server 2022 answering Identify with Basic: 200 for a good login, 401 for a bad one, on `/wsman` | not run against a real target |
| A wrong Windows password at supply does not raise the account's lockout counter by more than one | not run against a real target |
| Cleanup before wipe on a real target, kill of the node, time limit, the text PowerShell 5.1 prints for each fault | not run against a real target |
| Memory check (no copy of the password in a core file of a node after the wipe) | not run against a real target |

The rows marked "not run against a real target" change to "tested" only after they pass; until then do not rely on the mode for production targets.

## Cluster of several nodes

The cluster rows ran on two Warpgate nodes on one host (separate data directories, one PostgreSQL 16 database, the same keytab, the same TLS certificate) behind a HAProxy 2.9 balancer in TCP mode with PROXY protocol v2 on both listeners and a TCP health check. Clients: Windows PowerShell 5.1 inside Windows Server 2022, pypsrp 0.10.0 and pywinrm 0.5.0. PowerShell 7 and `winrs.exe` were not run on the cluster. Where a row says "earlier build", it was observed on a build before the latest cluster changes and has not been repeated.

Status "Pending" means the check is planned and has not run: it is not a result. A row is "Tested" only when it was observed against a real balancer and real clients; the column says what was used and, where a row is only partly covered, what was not.

| Check | Status | Tested against |
|---|---|---|
| Two nodes, one database, TCP pass-through balancer, PROXY protocol on both listeners: one client gets one session and one approval across nodes | Tested, without the approval | Kerberos logins and a Warpgate ticket reached the session from node A only, node B only and the balanced port; the ticket joined the open session from the second node. An approval prompt was not part of any row |
| Two nodes without PROXY protocol behind a balancer that rewrites the source address: several sessions and the one-time warning, as documented | Partly tested | the startup notice is logged once and says `nodes=2 proxy_protocol=false` with the "is off" sentence, and with the setting on it says `proxy_protocol=true` without it. Connections without a PROXY header (175 in 70 s): 2 warning lines, one with `suppressed=118`. That several sessions appear for one client was not measured |
| Kerberos on two nodes (same keytab and SPN): a login on the second node joins the session of the first; the same ticket is not spent twice | Tested | PowerShell 5.1, pypsrp, pywinrm, sealed Kerberos on node A, node B and balanced; a Warpgate ticket with one use: first use on node A, `uses_left` 0, the second node joined, `uses_left` still 0. "Refused after the session ended" was skipped (see "Not tested"); the same check passed on the earlier build |
| Basic over TLS (5986) and sealed Kerberos (5985) on two nodes | Tested | Sealed Kerberos on 5985: full run (above). Basic over the balanced TLS listener: pypsrp on the earlier build (node-loss and user-deletion rows) |
| `Disconnect-PSSession` on one node and `Connect-PSSession` on the other: the shell is found, the partial recording and the note are written | Tested, earlier build | Earlier build: PowerShell 5.1 reconnected a detached shell through the balancer after the node that owned it restarted, `y=alive` kept, `WinRmPowerShellNote1` written; shells used from two nodes had a partial terminal recording on the node that took over. The full run reconnects a detached shell (`y=6`) after a graceful stop, after a node loss and after an administrator kill, but does not check the note or the recordings |
| A continuation of a PowerShell message that reaches the other node is refused with `WinRmRequestBlocked1`, the session stays usable | Tested, earlier build | Earlier build, pypsrp, 400 KB script: `Command` to one node, `Send` to the other; the client got the fault text, `WinRmRequestBlocked1` was audited, the shell ran the next command. Not in the full run. The variant after a node restart was not run |
| A repeated `Receive` that reaches the other node is audited twice, never zero times | Pending | Not run |
| Admin kill on one node reaches the connections on the other within 10 s; the same login is refused with 503 on both | Tested | PowerShell 5.1 and a fresh login loop through the balancer: kill sent to the other node, API answer in 0.09 s, client broken at once, shell gone from the target, 23 refusals, first successful login 55.5 s after the kill. Earlier build: shell closed 0.43 s after the call, window 49 to 54 s. The refusal is audited as `WinRmSessionEndedRefused1`. That both nodes refused was not checked per node |
| Node that owns a session stops: its sessions end, the other node refuses the rejoin, the shells are cleaned up | Tested, in two forms | Graceful stop : stop took 0.4 s, the detached shell reconnected after 358 ms, a fresh login worked at once with no refusal, the active shell closed with trigger `shutdown`, only the detached shell was left on the target. `kill -9` : the reaper ended the session 31 s after the kill, 58 refusals, first success 53.7 s after the reap, detached shell usable afterwards, no active shell left on the target 35 s after the reap. In that run the client's own `Delete` had already closed the active shell before the reap, so the cleanup row for it was not exercised; on the earlier build the sweeper closed a silent pypsrp shell 16 s after the reap |
| Deleting a user closes its shells | Tested | with the two cleanup settings for kills and expiry off: detached and active shell both closed on the target 7.3 s after the deletion, two `WinRmShellCleanup1` rows with trigger `user_deleted` (earlier build: 13.8 s) |
| Rolling restart of the nodes with a long-running command | Pending | Not run. A single graceful stop of the owning node (above) and a restart on the earlier build were |
| A session older than `session_max_age`: a new connection opens a new session on either node, the open connections keep working | Pending | Not run |
| Balancer idle timeout against a long `Receive` (Windows target Keepalive, and a non-Windows target) | Pending | Not run against a balancer with a short idle timeout. The 75 s `Receive` and the Keepalive shape were measured without a balancer in the path (see the client table) |
| Migrations and the cluster tables on PostgreSQL and MySQL with real rows | Partly tested | The cluster tests use PostgreSQL 16 only: the cluster tables were created by the migrations and used by every row above. Separately, the Rust migration tests ran on SQLite, PostgreSQL 17 and MySQL 8.0 (full chain with user and Kerberos credential rows, down three migrations and up again: 41 tests, 0 failed), and the WinRM crate tests passed against all three (451 passed, 2 ignored). No cluster row ran on MySQL, and no existing deployment with rows from an older version was upgraded |
| Helm chart installed on a real cluster with the keytab Secret mounted, `winrm.proxyProtocol` and `externalTrafficPolicy: Local` | Pending | Not run. The chart is linted and rendered only |

Python tests (`pytest -k winrm`): 188 passed, 65 skipped, 0 failed. The skipped tests need an AD test environment (a Windows target, a real KDC, a cluster) and run only where one exists; see `tests/README-winrm.md`.

## Not tested

- Client authentication by NTLM and CredSSP: refused by design.
- A target with `CbtHardeningLevel=Strict`, a KDC proxy (`https://` `kdc_url`), a UDP KDC, accounts barred from NTLM, Protected Users.
- PowerShell 7 and `winrs.exe` in the full run and on the cluster. Both ran in single-node runs on an earlier build (PowerShell 7.6 long poll and aborted `Create`; `winrs.exe` Keepalive timing and `CommandId`). Ansible and curl `--negotiate` were run only in the older client matrix.
- Windows PowerShell 5.1 on Windows 11 in the full run: the Windows 11 rows used pypsrp (NTLM over HTTP, Basic over TLS, pinned). PowerShell 5.1 on Windows 11 was run in the older matrix.
- PowerShell 7 on Linux (apart from the wrapper's supply path, above: it cannot open a WSMan session).
- Ask at connect with Negotiate or Kerberos to the target (not offered), and with several Warpgate nodes (refused by design).
- A real Kubernetes cluster for the keytab mount (the Helm chart is linted and rendered, not installed).
- Real interactive `Enter-PSSession` (not scriptable); the equivalent sequence of `New-PSSession` and `Invoke-Command` is, and `Enter-PSSession` with piped input ran in the full run.
- The Kerberos ticket of a Warpgate one-use ticket refused after its session ended, in the full run: the session was still active 200 s after both clients closed, so the check was skipped, not passed. It passed on the earlier build.
- Continuation refused after a node restart, a recording lost with a killed node (all recordings were on one local disk), and `MaxShellsPerUser` exhaustion (it would lock the test environment's own control channel).
- Windows PowerShell 5.1 after an administrator kill was observed once: the session is Broken and the 503 is shown as `CannotConnectWinRMService`, not as bad credentials. The absence of a credential prompt was not checked separately.
- Duplicate-element handling and a UTF-16 request without a byte order mark: Warpgate refuses such requests instead of resolving them (UTF-16 with a byte order mark is converted to UTF-8).
- Database migrations with rows left by an earlier version, on any engine: the migration tests start from an empty database and add rows before the down and up steps.
