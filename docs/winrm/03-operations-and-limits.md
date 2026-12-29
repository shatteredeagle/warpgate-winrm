# WinRM: operations and limits

## Audit events

Warpgate reads every WS-Man request it proxies and writes audit events to the same audit log as the other protocols (log target `audit`, in the **Log viewer**). Every event of a session carries the session, user and target; the events written before a user is known (a refused login, a refused target, a Kerberos realm accepted ignoring letter case) carry the session and the client address, and the Kerberos refusals of a user Warpgate had resolved also carry that user. Event names carry a version suffix like the other protocols'.

| Event | When |
|---|---|
| `WinRmShellOpened1` | A shell (WinRS command shell or PowerShell runspace pool) was created |
| `WinRmCommandStarted1` | A command was submitted. The row is written when the request is read, before it is forwarded, so a command whose answer never arrives is audited, and a command the target then rejects shows a `WinRmRequestRejected1` after it. `kind` is `cmd` (the plain command line, always written for a WinRS command), `powershell` (the text decoded from an `-EncodedCommand`, written as a second row next to the `cmd` row of the line that carried it, or the decoded pipeline text of PowerShell remoting: text bounded to 4096 characters, `command_length`, `command_sha256`, and for PowerShell remoting `payload_length`, `payload_sha256` and `script`) or `psrp`. `command_length` and `command_sha256` describe the text as it is logged before the 4096-character bound (the redacted text under `redacted`, so the hash cannot be used to test guesses for a secret), and are absent when no text is logged (`off`) or the parser had to cut it. Every row carries `body_length` and `body_sha256` of the request |
| `WinRmCommandAccepted1` | The target gave a command the id the client did not choose (WinRS and pywinrm commands): `command_id`, and the `message_id` of the `Command` request. A client that chooses the id (PowerShell, pypsrp) has it in `WinRmCommandStarted1` and gets no such row |
| `WinRmPowerShellPipelineState1` | Each state change of a pipeline, with the failure text |
| `WinRmPowerShellNote1` | Something in what the target sent for a PowerShell shell could not be decoded (once per shell and cause). Forwarding is not affected; what the client sends is never in this state, because a request that cannot be decoded is refused (`WinRmRequestBlocked1`) |
| `WinRmInputSent1`, `WinRmCommandFinished1` | Stdin was sent (sizes only); the target reported a command's exit code |
| `WinRmRequestRejected1` | The target answered a request with a SOAP fault. Status 500 `InternalError` for a cancelled `Receive` is normal |
| `WinRmRequestBlocked1` | Warpgate refused the request: a shell the user does not own, shell enumeration, a WMI/CIM request on a target without `allow_wmi`, a new PowerShell shell while 64 are already open in the session (`reason` "too many PowerShell shells are open in this session, a new one cannot be audited"), a request that continues a PowerShell message whose start this node did not see, a request with PowerShell data that cannot be audited whole (a payload that was cut by a limit, is not valid base64 or cannot be decompressed, fragments that were dropped, restarted or interleaved with those of another command or stream, a pipeline that cannot be read the way PowerShell reads it, more work than the audit decodes for one request, a `creationXml` or `connectXml` that carries more than opening the runspace pool, a message above 4 MiB, too many large messages in progress in the session, a `cmd` command line above 32,767 characters, a `Command` without a pipeline), a request whose envelope limit cannot be adjusted, or a request that was audited and then did not reach the target (the target could not be reached, refused the stored credentials, or the client left before the request was sent). A request that was already sent is never written as blocked, whatever came after (see `WinRmClientLeft1`). In the last case the request is recorded with the reason and the shell's PowerShell decoder for client messages starts over, so a message that was in progress is refused when the client continues it and is to be sent again |
| `WinRmClientLeft1` | A request was sent to the target and no answer was delivered: the client left, the session ended (a kill, a stop), or the target did not answer (its connection dropped after the request was written). The recording of the request says which. A PowerShell client that drops its connection while a `Receive` or `End` is pending does this. A normal close usually sends an explicit cancel for the pending request instead, and then no row is written, so a closed session without any such row is the usual case. The target may have acted on the request; nothing was blocked. As for a blocked request, the shell's decoder for client messages starts over |
| `WinRmNonShellRequestAllowed1` | A WMI/CIM request was forwarded because the target has `allow_wmi` |
| `WinRmResponseRefused1` | The target's answer was **not** forwarded. `reason` is `over_cap`, `unparseable`, `upstream`, `extra_message`, `client_stalled`, `state`, `recording` or `permit_timeout`; `shell_kind` is `psrp`, `cmd`, `other` or `unknown`; `before_headers` says whether the client got a fault instead of a cut answer; `keepalives_forwarded` counts the target's Keepalives that went through first. This is the only trace of the lost output, so alert on it (see [Audit before release](#audit-before-release)) |
| `WinRmAuditFailed1` | The audit of the session stopped working (an internal failure while a request or an answer was being audited), so Warpgate ended the session: its connections close and its shells are closed on the target as after an administrator kill (the setting "cleanup on kill" governs it; the cleanup rows say `trigger` `audit_failed`, and no kill is remembered). `reason` is `observer_failed`. Nothing of the session is forwarded after this event, so alert on it |
| `WinRmRecordingFailed1` | A recording of the session could not be written, so Warpgate ended the session (a recorded session does not go on unrecorded). The cleanup of the session's shells that follows is audited with `trigger` `recording_failed`; the setting "cleanup on kill" governs it like a kill, but the row names the real cause. No kill is remembered, so a client that reconnects is not refused for 50 s |
| `WinRmTargetRefused1` | A user who logged in named a target that does not exist, is not WinRM or is not theirs, or a ticket for another target than the URL names. The client always sees the same 403; the reason is only here. Written at most 5 per client address and minute |
| `WinRmSessionEndedRefused1` | A login was refused with 503 because the same session had just been ended from outside: by an administrator's kill, by the loss of the node that owned it, or by an audit or recording failure (see Administrator kill and Node loss). The row text names an administrator only for the kill case; read the session's end reason to tell them apart. Same rate limit |
| `WinRmRealmCaseFolded1` | A Kerberos ticket names its realm in another letter case than the keytab or the stored credentials and was accepted because realms are compared ignoring case: `principal` (as the ticket spelled it) and `matched_realm`. Normally it means the keytab was made with another spelling of the realm than the KDC uses; see the realm rule in the Kerberos setup |
| `WinRmRefusalsSummary1` | Refused logins and targets of one client address that the rate limit kept out of the log in the previous minute: `suppressed` and `window_seconds`, no user or target |
| `WinRmTargetAuthentication1` | Warpgate authenticated to a Negotiate target: mechanism, and whether NTLM was a fallback |
| `WinRmCertificateMismatch1` | The target presented another certificate than the pinned one |
| `WinRmShellCleanup1` | Warpgate tried to close a shell on the target; `outcome` `ok` means it is gone, `failed` and `timeout` mean it may still run there: the row is kept and tried again, and only when the target itself has answered four times that it refuses the close is the shell given up and reported as `abandoned`. A target that is down or does not answer never uses up those tries, so its shells stay on the list until the row expires (7 days). `trigger` says what brought it about: `kill` (the session was ended from outside, for example by an administrator), `recording_failed` or `audit_failed` (Warpgate ended the session because its recording could not be written or its audit stopped working; the setting "cleanup on kill" governs both like a kill, the row names the real cause), `expiry` (the session ended by itself), `shutdown` (the node that owned the session was stopping), `node_lost` (the node that owned the session was lost: the shells are closed by a surviving node that served the session, or by a sweeper), `user_deleted` (the shell's user was deleted), `takeover` (another node's claim on the shell was never finished), and `commit_failed` or `client_gone` for a shell Warpgate made for a client that could not be given the answer |
| `WinRmUnknownRequest1` | A request that could not be classified or parsed, with the response status (400, 408, 413 or 415). A request is refused (400) when it has no WS-Man action or no resource URI, an action Warpgate does not know on a shell resource, a shell resource it does not know, a response where a request belongs, an element that appears twice (an empty copy counts), more than 256 `Arguments` or 64 `Selector` elements, or a `w:MaxEnvelopeSize` it cannot lower. The `reason` says which | A body that could not be read (reset, truncated) is 400, not 413, and the client's `Content-Type` is shortened to 128 characters in the row. A request with a WS-Man action or resource that Warpgate does not know is one of those: only known actions are forwarded, an unknown or unlisted one is answered with 400 and one `WinRmUnknownRequest1` row with the `reason`, and it has no `WinRmRequestBlocked1` row and no other side effect (the session goes on). `WinRmRequestBlocked1` (HTTP 500) is for PowerShell data that is known to be PowerShell but cannot be decoded and audited whole

`UserAuthenticationFailed1` is written for every refused WinRM login, with `credentials` `password`, `kerberos` or `ticket` and a `reason` (wrong password, unknown service, RC4 ticket, key version, clock skew, replay, unknown principal, missing channel binding, a PAC problem, a credential bound to another SID). The client sees only a fixed text. Failed Kerberos logins do not count toward the IP block, but have a limit of their own. Refusals above the per-address limit are summed up in `WinRmRefusalsSummary1`.

The credential events `CredentialCreated1`, `CredentialUpdated1` and `CredentialDeleted1` of a Kerberos credential name the principal in `credential_name` and carry the SID binding in `bound_sid` and `previous_bound_sid` (both absent for a credential without a binding; an update that removes the binding has only `previous_bound_sid`).

An administrator's **Check certificate** is logged at INFO with the admin's name, host and port.

### A PowerShell script larger than one message

PowerShell remoting carries a pipeline in messages that are cut into fragments. A script that fits in the `Command` request is one `WinRmCommandStarted1` row with `kind` `powershell` and `continuation` `false`. A larger one is two rows: the `Command` request, whose `Arguments` begin the message and leave it in progress, writes a row with `kind` `psrp`, no text and `continuation` `false`; the `Send` that completes the message writes a second row with `kind` `powershell`, `continuation` `true`, the decoded text, and that `Send`'s `message_id`, `body_length` and `body_sha256`. The `Send` requests between them write only `WinRmInputSent1`.

An interactive session (`Enter-PSSession`) and implicit remoting (`Import-PSSession`) also ask the server which commands exist: the `Command` request carries a `GET_COMMAND_METADATA` message instead of a pipeline. It runs `Get-Command` on the target, so it is audited as that command (`Get-Command -Name Out-Default,Exit-PSSession -CommandType ...`, with the properties that are set), as a row with `kind` `powershell`; it is not shown in the terminal recording, because nobody typed it. One that cannot be read (a property that appears twice, a reference to nothing, more than one document) is refused like any other undecodable pipeline.

#### Large scripts and data

Warpgate audits a PowerShell message (the pipeline of a command, with its script and arguments) whole or not at all. The most it holds of one message is **4 MiB** of data as PowerShell sends it (the message with its 40 byte header; a file is base64 text inside it, so 4 MiB is a file of about 3 MB). A message above that is refused when its last fragment arrives, with `WinRmRequestBlocked1` (HTTP 500 `w:InternalError` for the client) and this `reason`:

> a PowerShell message of the request (a script or the arguments of one command) is larger than 4 MiB, the most that Warpgate audits in one piece; run the script from a file on the target or send the data in smaller pieces

The session and the shell stay usable: the next command is audited as usual. The limit is per message, not per script: a script of 3 MiB with arguments of 512 KiB is one message of 3.5 MiB. What helps: run the script from a file on the target (the script is then no message at all), or send data in several calls of a few MiB at most. Windows PowerShell 5.1 `Copy-Item -ToSession` sends a whole file as the argument of one remote pipeline, so a file whose base64 text does not fit in 4 MiB (about 3 MB) is refused with this reason: copy bigger files in pieces, or fetch them on the target; `Copy-Item -FromSession` is not limited. Input piped into a command (`PIPELINE_INPUT`) and the output of commands are not messages of this kind and have no such limit.

When the text of the first command is longer than 16 KiB, Windows PowerShell also puts it in the `rsp:Command` element of the request. That copy is not audited (the pipeline in `Arguments` is, whole) and is cut where it is long, which is only noted once per shell (`WinRmPowerShellNote1`, "the command text of a PowerShell Command request was longer than the audit reads").

Two commands of one shell that each send a message of more than one fragment at the same time (two `Invoke-Command -AsJob` with scripts over about 350 KiB, started together) cannot be audited whole, because Warpgate follows one message at a time per shell. The second request is refused with `WinRmRequestBlocked1` and a `reason` that begins "PowerShell data of the request arrived while a large message of another command or stream of the same shell was still being sent"; start the large commands one after the other. Small commands (one fragment) and host prompts do not conflict. A message that its client gives up (`Stop-Job`, Ctrl-C: a `Signal` for the command, or a `Disconnect` or `Delete` of the shell) is forgotten, so it does not refuse the next request. A client that goes on sending the rest of such a message after its `Signal` has those fragments refused (`reason` "the request continues a PowerShell message whose start this node did not see"); that is noise of the abort, not a fault of the shell.

A `cmd` shell command line (`winrs`, `Process` of pypsrp, `run_cmd` of pywinrm) is audited whole up to the 32,767 characters that `CreateProcess` accepts, in 256 `rsp:Arguments` elements at most. A longer line cannot run on Windows and is refused with the `reason` "the command line is longer than the 32,767 characters that Windows runs, it cannot be audited whole". `winrm.cmd`, `Test-WSMan` and other Windows tools of the WMI/CIM family send their requests in UTF-16 with a byte order mark. Warpgate converts such a body to UTF-8 before it audits it and forwards the converted request, so the audit and the target read the same text (a UTF-16 body without a byte order mark, or one that is not valid UTF-16, is refused). The `connectXml` of a `Connect` request is read like the `creationXml` of a `Create`: only the messages that open or connect a runspace pool are allowed in it.

Rules that matched the earlier `WinRmPowerShellCommand1` event (it no longer exists) match `WinRmCommandStarted1` with `kind` `powershell` instead. `cmd` rows are written when the request is read, not when the target answers.

### Command text and secrets

The command text in `WinRmCommandStarted1` is controlled by **Config > WinRM > Command text in the audit log**:

| Value | Effect |
|---|---|
| `redacted` (default; the UI says "Decoded text with obvious secrets redacted") | Pattern-based: `ConvertTo-SecureString ... -AsPlainText`, `-Password` and `-Credential` arguments with a literal value, `name=value` pairs with secret-looking names, bearer and token shapes, `net use \\host <password> /user:name` are replaced by `[redacted]`. A net with holes, not a guarantee |
| `full` (UI: "Decoded text as sent") | The decoded text as sent |
| `off` (UI: "Command name, length and hash only") | `[command text not logged]`; only lengths and hashes identify the command |

The setting is read when a new correlated session starts, so a change applies to new sessions. A command is audited before it is forwarded: the audit event is handed to the audit queue before the request goes to the target. The queue is bounded and retries a failed database insert. While the database cannot keep up and the queue is full (10,000 rows), a WinRM request that arrives waits up to 3 s for room and is then refused with a 503 and `Retry-After: 5`, before it is forwarded; the process logs an error, and the request leaves no audit row (it is counted only). Requests that were already let in finish. While the database cannot be reached the writer keeps retrying the oldest row with a growing pause (up to 5 s) and the rows behind it stay queued, so the rows are written when the database returns; a row is given up after 10 minutes of that. A row is lost when the database refused it after all retries or was unreachable for those 10 minutes, when more than 20,000 rows are waiting (events of other protocols and of requests let in earlier are then dropped), or when the process is killed with rows still queued; the process logs an error and counts each. The row says the command was submitted, not that it ran: a later `WinRmRequestBlocked1` with the same `message_id`, or `WinRmClientLeft1`, means it did not run.

## Recordings

Recording is a global setting, off by default (admin UI **Config > Recordings**, or `--record-sessions` at setup). With recording on, Warpgate writes a recording of kind WinRM per correlated session (the several connections of one PowerShell session are folded into one): one line per exchange with the request and response XML, plus an index. The admin UI viewer lists the exchanges and shows the XML as text.

- Writes wait for the recording writer instead of dropping exchanges. If a recording cannot be started or written, the session ends, as for SSH. There is no setting to continue unrecorded. "Recorded" means that the recording writer has taken the exchange: it is queued in the writer (up to 1,024 entries per recording) and stored a moment later, as for SSH. A writer that fails after taking entries loses those, and the session ends. A refused answer is recorded within 5 s or the session ends.
- Request bodies are never cut. A response body is recorded whole, up to the 4 MiB the relay holds (see [What is recorded of an answer](#what-is-recorded-of-an-answer)).
- The `Authorization` header is never recorded or logged.
- **Where the output is.** The output of a command is in the terminal recording, not in the exchange recording. In the exchange recording the PowerShell messages (the command and its output) are base64 text inside the request and answer XML, so a text search of its file finds neither the output nor, in most cases, the command; only fields that WinRM sends as plain text (some command lines, the shell and command ids, faults) are readable. The terminal recording is stored as an asciicast-style file whose `data` fields are base64 too, so searching the files on disk does not find the output either. Open the session's recordings in the admin UI and play the one called "PowerShell session" (or decode the base64 `data` of its `Output` events). The same holds for Basic over TLS and for sealed (Negotiate over plain HTTP) targets: Warpgate records the decoded XML, and the terminal text is made from the decoded PowerShell messages.
- For every PowerShell shell there is also a terminal recording (shown as "PowerShell session", played by the normal terminal player, live view included): `PS> command`, output, errors, warnings, host calls; secure input shows as `********`. Formatted tables print as `Name : value` blocks. A WinRS command shell gets no terminal recording.
- Recording is decided when a session starts. Turning recording on does not record a session that is already open.
- The parameter **Record WinRM request and response bodies** (`record_winrm_bodies`, default on) keeps only the metadata of each exchange when off, and stops the PowerShell terminal recording. It is read on every exchange.

**Recordings hold secrets.** Nothing in a recording is redacted: typed passwords, stdin and the terminal text are all in it, and files are not encrypted at rest. The same is true for the recordings of the other protocols. Restrict who has the `RecordingsView` permission, use the `record_*` switches, shorten retention, and tell your users. Audit events expire by `log.audit_retention` (default one year), recordings are separate files that stay until removed, so the two do not expire together.

## Limits

| Limit | Value |
|---|---|
| Request body (one WS-Man envelope) | 1 MiB; larger requests get 413 |
| Connections per user, target, source address and credential | 128, then 429 |
| Connections per user across all sessions and addresses | 512, then 429 |
| Unauthenticated connections per source address | at least 256, or the global login protection value if that is higher |
| Password checks running at once per source address | 8 |
| Kerberos logins per source and minute (an IPv6 /64 counts as one source) | 1200 tokens, 30 failures (then 429), 5 failure audit rows |
| One answer held for audit | 4 MiB; larger answers are refused |
| Answers above 64 KiB held at once, per session | 4 |
| PowerShell shells per session | 64 |
| Audited command text | 4096 characters |
| PowerShell decoder, per shell | 4 open messages of 4 MiB per direction (at most 32 MiB; the session bound below applies first) |
| PowerShell messages in progress, per session (all shells together) | 16 MiB; a request that leaves more is refused with the `reason` "too many large messages are in progress in this session ..." and the partial message of that direction is dropped |
| Expanded size of one compressed PowerShell payload, work of one request | 4 MiB (one message), 8 MiB; a request over either is refused |
| One PowerShell message (a script, or the arguments of one command) | 4 MiB; a larger one is refused (see [Large scripts and data](#large-scripts-and-data)) |
| Command line of a `cmd` shell command | 32,767 characters (what Windows runs); a longer one is refused |
| `rsp:Arguments` elements of one `Command` | 256 |
| `MaxEnvelopeSize` forwarded to the target | at most 3,932,160 bytes (see [Clamp and floor](#clamp-and-floor)) |
| Body read time, idle between requests, idle connection | 30 s, 5 min, 30 min |
| Unauthenticated connection (handshake and first login) | 120 s, from the login protection parameters shared by all protocols |
| Upstream connect, KDC exchange, Negotiate handshake | 20 s, 15 s, 60 s |
| Shell table | 1024 shells per user and target, 7 days |

These limits are fixed: none is a setting. A client that sends more than 1 MiB in one request gets 413 and nothing can raise that; PowerShell remoting fragments large inputs and stays well below it, but raw `winrs` or pywinrm arguments near a million characters can reach it. A PowerShell client holds one to four connections. Memory for the PowerShell audit of one session is bounded by the 16 MiB of messages in progress, what one request decodes (up to 8 MiB) and the message being parsed (roughly eight to ten times its size, about 40 MiB for a message of 4 MiB; a session decodes one request at a time): about 64 MiB while it uploads data of that size. There is no bound across sessions. In a cluster the caps apply per node. A WinRM listener accepts at least 256 unauthenticated connections per source (a jump host starting many clients), so a lower value on the Login protection page does not apply to it.

`session_max_age`, `require_pac`, `realm_aliases` and `tls_channel_binding` are read live from the config file and apply without a restart; the settings under Config > WinRM are read from the database when they are needed.

### Audit before release

Warpgate does not forward an answer it has not audited. It reads the target's whole answer into a hold of at most 4 MiB, audits it, records it, stores the shell state, and only then sends it to the client. There is no per-user or process-wide memory budget: the bounds are the size of one answer, 4 held answers above 64 KiB per session (a smaller answer needs no slot) and the 4 MiB cap. The recording writer's queue holds up to 1,024 exchanges, each as large as its request and answer, so a recording store that stalls can make a session hold more than one answer's worth of memory until the writer pushes back. A large answer waits for a slot for up to the client's `OperationTimeout` plus 10 s (60 s plus 10 s when the request names none), and the target is not read meanwhile.

**Fail closed.** When the audit cannot be completed the client does not get that answer. Warpgate never forwards an answer unaudited. The reasons are the `reason` values of `WinRmResponseRefused1`:

| `reason` | Meaning |
|---|---|
| `over_cap` | The answer is larger than 4 MiB (a sealed target: 4 MiB and 64 KiB for the sealing overhead) |
| `unparseable` | A status 2xx answer that is not a WS-Man document, or in an unsupported encoding |
| `upstream` | The target failed or timed out while the answer was read |
| `extra_message` | The target sent a second answer document after the first |
| `client_stalled` | The client did not read a released answer in time (20 s without progress, 60 s in all): the connection is closed and the event is written as it closes |
| `state` | The shell state could not be stored |
| `recording` | The recording could not be written (the session ends, as for every recording failure) |
| `permit_timeout` | No slot for a large answer became free in time |

Of the target's HTTP response headers only `Content-Type` reaches the client, as one of three fixed values chosen from what the target said (`application/soap+xml;charset=UTF-8`, `text/plain;charset=UTF-8` or `text/html;charset=UTF-8`; anything else, and any extra parameter, becomes the SOAP type): the headers are neither audited nor recorded, so nothing else may travel in them. A sealed client is sent no header of the target's at all.

A non-SOAP answer with status 400 or above is forwarded and audited as `WinRmRequestRejected1`, not refused. When the refusal is known before the response head leaves (an announced length above the cap, an unreadable head), the client gets a SOAP fault, "Warpgate could not audit the answer from the target"; otherwise the answer body is cut short.

**The commit phase.** From the end of the answer until its first byte is released, the answer is in its commit phase. It runs as a task of the session that the client connection cannot cancel: a client that disconnects at that moment does not leave an audited-but-unrecorded answer, and an audit that is running is never timed out. The phase has a deadline of 30 s from the end of the answer (at least 5 s remain for the recording and state steps after the audit). What a deadline does depends on where it expires:

- waiting for the audit lock: the answer is refused (`state`) and the shell stays usable; if it was the answer to a `Create`, the new shell is deleted on the target;
- in the recording step when the deadline passes first (`recording`): the session ends, because the audit log would hold an answer whose evidence was not written. There is no setting to continue unrecorded;
- when the client left while the answer to a `Create` was still being read: the answer is read to its end by the session, audited and recorded, and the shell it made is deleted on the target at once, whatever its kind and without a row or a `WinRmShellOpened1` (`ShellCleanup` with trigger `client_gone`). The shell is not kept because the client chose its id: a client that left cannot be trusted to come back for it;
- in the state step (bounded to 15 s, and by the commit deadline when that comes first): the answer is refused (`state`) and the session goes on. If it was the answer to a `Create`, Warpgate deletes the new shell on the target, so no shell exists that Warpgate has no record of. The same happens when the session ends during the commit of a `Create`.

**What the client sees of a lost answer** (measured against Windows targets). The shell stays usable in every case and Warpgate never marks it unusable. The output of that one command is lost:

| Client | After a refused or lost `Receive` answer |
|---|---|
| Windows PowerShell 5.1 and PowerShell 7 | No output and **no error**, after about 60 s. The shell stays `Opened`/`Available`. The next command works, and waits for the same 60 s if it too loses its answer |
| `winrs.exe` | Fails at once (error 12152) |
| pywinrm | `ChunkedEncodingError` at once; a later `close_shell` waits for the 60 s `OperationTimeout` |
| pypsrp | Repeats the identical request and succeeds, because a PowerShell shell replays its last answer (see below) |

For a `cmd` shell (winrs, pywinrm) the target does not replay, so the output of that command has a hole and the command is to be run again. PowerShell reports nothing to the user, so `WinRmResponseRefused1` is the place to look; it is rare in practice because a Windows target caps a PowerShell answer at about 154 KB, far below the 4 MiB hold. Refusals come from targets with a larger `MaxEnvelopeSizekb`, from clients that announce more than the clamp, and from failures of the recording or state storage.

### Clamp and floor

Every forwarded request that carries `w:MaxEnvelopeSize` has the value lowered to 3,932,160 bytes (4 MiB less 256 KiB), so that a target does not build an answer that cannot be held. A value from 64 KiB up to that limit is forwarded as it is. A value **below 64 KiB is never lowered or raised**: it is the client's own choice, and Windows then answers with what it measures: under 8192 bytes PowerShell and winrs get HTTP 500 `EncodingLimit` (`New-PSSession` fails), and between 8192 and 64 KiB a command that outputs an object larger than one 33 KB stream fails with HTTP 500 `ProviderFault` and its answer is lost. Stock clients announce 153,600 (winrs, pywinrm, pypsrp) or 512,000 bytes (PowerShell), so in practice the clamp matters only for clients configured above 3.9 MB. The recording keeps the request as the client sent it, with the forwarded value as `forwarded_max_envelope_size` in the exchange metadata; no audit event is written. The number is lowered however it is written (character references, CDATA, comments or a leading `+` inside the element), because the value forwarded is the value the audit reads. A request that carries two `MaxEnvelopeSize` or two `OperationTimeout` headers, or that cannot be clamped (a UTF-16 byte order mark), is refused as unauditable.

### Repeated `Receive` requests (replays)

A client that repeats an identical `Receive` is normal; Warpgate neither refuses nor delays it. A PowerShell shell answers such a repeat with the same output again (pypsrp does this after a connection failure). Warpgate audits and records that output **once**: the repeat is checked in full (it is still parsed and recorded as evidence, with `replay_of` naming the first request), but it does not feed the decoder again, so no output line, event or state change is duplicated. Two things limit this:

- A repeat is recognised only for an answer that was audited completely and whose output reached the terminal recording, and only when the request's `MessageID`, the answer's content hash and its `RelatesTo` all match. Any difference is treated as new output, so a client cannot hide output by reusing an id, and an answer refused before its audit leaves nothing to de-duplicate against (the repeat is audited as a first answer).
- A second safeguard drops a PowerShell message the target sends twice (the same bytes, message type and object id, among the last 8,192 messages of the shell) and says so once per shell with `WinRmPowerShellNote1`. `cmd` shells are never de-duplicated: the same text twice there is data.

The guard lives in the memory of one node. In a cluster a repeat that reaches another node is audited and recorded again there: the audit may show the output twice, never zero times.

### Target Keepalives

A Windows target sends a Keepalive document about every 42 s inside the answer to a long `Receive`, but only to PowerShell clients (Windows PowerShell 5.1 and PowerShell 7): lab measurements show that pywinrm, pypsrp and winrs get none from a Windows Server 2022 target, and with a 180 s `OperationTimeout` the first byte reached them after about 100 s. Warpgate forwards the target's Keepalives as they arrive, ahead of the answer, on every combination of client and target leg (a sealed client gets each as its own sealed document), and records every forwarded document. It sends none of its own. Only a document of the measured shape counts: the five standard header elements, an empty body and at most 1,024 bytes. Anything else in that position is part of the answer and is audited with it. Forwarding is limited to one document per 20 s and 1 MiB per answer; a document beyond the limit is dropped and counted. `WinRmResponseRefused1.keepalives_forwarded` counts those that reached the client before a refusal.

### What is recorded of an answer

Every answer is recorded whole in the exchange recording, up to the 4 MiB the relay holds, whatever the shell kind and whether or not its content is also in the terminal recording of a PowerShell shell (the terminal recording is a rendering for people; the exchange recording is the evidence). With **Record WinRM request and response bodies** off, no body is recorded for any answer. The terminal recording of a PowerShell shell cuts the text of one pipeline at 1 Mi characters and continues with the next pipeline; the cut is marked in the recording only ("[output cut: per-pipeline recording limit reached]"), no audit event or log line says so. The exchange recording is not cut at that point. A line of the exchange recording can be about 9 MiB.

Warpgate has no metrics endpoint for WinRM; the signals are the audit events and the log.

## Session lifetime

PowerShell opens several TCP connections per session, so Warpgate folds the connections of one user, target, source address and credential into one correlated session. The session ends 60 s after its last connection closed, or when an administrator closes it. Approvals (web or admin) are asked once per session.

`winrm.session_max_age` (default 12 h) limits how long a session takes in **new** connections, not how long it lives. A connection that arrives after the session is older than that does not join it: it opens a new session (and a new approval, where the target needs one). The connections the old session already has keep working, and so do the shells and commands on them, however long they run. The old session ends by the rule above, once its last connection has closed, so a PowerShell session that stays busy is never cut off for its age. Set the value to the longest time you want an approval to be remembered.

When a session ends under an open PowerShell session, its connections close and the client reports `The network connection ... has been interrupted` and retries for up to four minutes. The `PSSession` comes through `Broken` when the new login is not granted in that time. A session also ends when its node stops or is lost (see [Several Warpgate nodes](#several-warpgate-nodes)).

An **administrator kill** closes the session's connections at once and refuses the same login with 503 for about 50 s, so clients do not restart it by reconnecting. After that a valid login opens a new session; a kill ends a session, it does not ban the user (lock the account or remove the credential for that). A node that is lost ends its sessions the same way (see [Node loss, restart and rolling updates](#node-loss-restart-and-rolling-updates)); a node that is stopped on purpose does not refuse anything. Then the shells that session was using are closed on the target over a fresh connection (`Signal terminate` for the commands this node saw running, then `Delete`), audited per shell as `WinRmShellCleanup1`. The refusal outlasts the time every node needs to claim those shells, so a client that comes back cannot take a shell of the killed session along: the shells of a session that ended from outside are closed, whatever the client does next. **Config > WinRM > Shell cleanup** chooses whether this happens when an administrator ends the session (default on) and whether it also happens when a session ends by itself (default off).

**What kill cleanup is for.** Closing the shells of a killed session is hygiene: it stops what the session left running on the target (`Start-Sleep 300` in a `wsmprovhost.exe`) instead of leaving it to the shell's idle timeout. It is not containment. A client that sends `Disconnect-PSSession` first detaches its shell, and shells that were detached, or that a later session took over, are not closed by a kill; the user reaches such a shell again with `Connect-PSSession` from the next session. Closing a session does not take the user's access to the target away. To contain a user, **delete the user**: the shells of a deleted user, detached ones included, are closed on their targets by the sweeper of any node within a minute (and tried again for a few minutes if the target does not answer), whatever the cleanup setting says. Locking the account or removing the credential stops new logins but leaves existing shells open on the target. Deleting a target does not close its shells: its address and account are deleted with it, so the rows are removed and the shells end on the target by their own idle timeout.

The shell table is kept in the database that all nodes share, with an expiry of 7 days that is renewed while a shell is used. Each user may have 1024 shells on one target. A client that leaks shells past that loses its oldest rows without a close on the target: they idle out there by the target's own timeout, nobody can reach them through Warpgate, and Warpgate logs a warning with the number of rows it deleted. A session may create at most 64 new shells. After a restart of a node, shells that were not detached are closed as for a kill; a detached shell stays and is reachable from a new session of the same user, through any node.

### A client that does not exit after its work is done

Seen once in testing and not reproduced since: a Windows PowerShell 5.1 script finished its work and `powershell.exe` then stayed alive for about 8 minutes. Warpgate logged no error, so the cause is unproven. A client whose `Delete` or `Receive` is not answered waits for its own time-out (about 2 minutes for a `Remove-PSSession` against a stopped server), and several such waits in a row (one per open session, job or pending command) add up to minutes. If a script must never wait that long, limit it on the client:

- create sessions with `New-PSSessionOption -OperationTimeout 60000 -OpenTimeout 30000 -CancelTimeout 10000` (milliseconds) and `-IdleTimeout`, and pass the option with `-SessionOption`;
- `Remove-PSSession` every session and job the script creates before it ends (`Remove-Job`, and `Remove-PSSession` also for sessions that were `Disconnect-PSSession`ed), so nothing is left for the exit handler to close over the network;
- run unattended scripts under a watchdog (a process time-out);

## Several Warpgate nodes

WinRM runs on several Warpgate nodes that share one database. Sessions, approvals, the shell table and the Kerberos credentials live in that database, so a PowerShell client whose connections reach different nodes still has one session, is asked for one approval and finds its shells again. What does not move between nodes is the state of a TCP connection (the Kerberos or Negotiate login and the message encryption of that connection), the recording files of a session in progress, and a few guards held in memory. The requirements and consequences below follow from that.

### Requirements

1. **Shared database and shared recording storage.** All nodes use one PostgreSQL or MySQL database. Finished recordings are read by whichever node serves the request, so recordings need storage every node can reach (S3, Azure or a shared volume). Nodes reach each other on the HTTP port, at the address in `WARPGATE_PEER_ADDRESS` or, on Kubernetes, `POD_IP`.
2. **The client address must reach the node.** A session is found by user, target, client address and credential. Behind a balancer that rewrites the source address, one client appears with a different address per connection and gets several sessions and several approvals. Use PROXY protocol (`winrm.proxy_protocol: true` in the config, which applies to both WinRM listeners; the balancer must then send it on every connection, health checks included: with HAProxy add `check-send-proxy` to the server line, otherwise every check connection makes the node log `Failed to read PROXY protocol header`, at most one line per 30 s with the number of the ones it held back), or on Kubernetes `externalTrafficPolicy: Local`.
3. **TCP pass-through only.** Do not terminate TLS at the balancer and do not put an HTTP proxy in front: Kerberos authenticates the TCP connection, channel binding names the node's certificate, and message encryption on the plain listener belongs to one connection. A balancer that pools backend connections breaks all three.
4. **One connection stays on one node for its whole life.** Keeping a client's connections together on one node (source-address affinity) is not required for correctness but is worth having: it avoids the duplicates and partial recordings described below. Kubernetes `sessionAffinity: ClientIP` is kept per kube-proxy node and expires, so it is not a guarantee behind a balancer with several nodes.
5. **The same keytab, SPN and certificate on every node**, and clocks within a few seconds of each other (use NTP).
6. **Balancer idle timeout.** Only PowerShell clients (5.1 and 7) receive a Keepalive about every 42 s inside a long `Receive` from a Windows target, and Warpgate forwards it; for them an idle timeout above 60 s is enough. Other clients (pywinrm, pypsrp, winrs) and other targets get none, and the timeout must then exceed the longest `OperationTimeout` the client sends (PowerShell: 180 s; set by `operation_timeout_sec` in pypsrp and pywinrm). Use 190 s or more to be safe, whichever client you expect. The balancer must not buffer a long-poll `Receive`.

A node logs one warning, `WinRM is enabled on several Warpgate nodes`, when it first sees another live node while WinRM is enabled. It lists these requirements and says if `winrm.proxy_protocol` is off. Warpgate cannot see the balancer, so the warning is a reminder and not a check.

### One session across nodes

The first connection of a client opens the session on the node it reached and is approved there. Later connections of the same user, target, address and credential that reach another node join that session: no second approval, no second prompt while the first is still pending (the second node waits for the answer and follows it). A Kerberos login and a ticket join the same way; a ticket is not spent a second time.

The session is owned by the node that opened it. It ends 60 s after the last connection on any node closed. A node that has had a connection of a session keeps the session joinable for 20 s after its last connection closed, so a client that reconnects at once costs no database round trip. `winrm.session_max_age` works as described under [Session lifetime](#session-lifetime): it stops new connections from joining, it never ends a session that is in use.

An administrator's kill, or the end of the session by any other cause, reaches every node within 10 s: each node checks the session list every 10 s and closes the connections it holds. The same login is then refused with 503 for about 50 s on every node, whichever node it reaches.

### What a node switch means for audit and recordings

The shell table is shared, so a shell can be used from any node: a client that sends `Disconnect-PSSession` on one node and `Connect-PSSession` on another, or whose connection the balancer moves, goes on working. The node that takes over has not seen the shell being created, which has these consequences:

- **It starts reading the PowerShell stream in the middle.** It writes one `WinRmPowerShellNote1` per shell and node saying the shell was not seen being created by this node and may have started on another one. Its terminal recording is marked **partial** (the viewer shows "PowerShell session (partial)" and a `Partial` field). A shell used from two nodes has one terminal recording per node; the exchange recordings of both nodes exist as usual and share the session.
- **A continuation of a message that began on another node is refused.** PowerShell splits a long script into fragments. If a fragment that is not the first of its message reaches a node that did not see the first one, Warpgate cannot audit the command text completely, so it does not forward the fragment: the client gets a fault, `WinRmRequestBlocked1` records the refusal (`reason` begins "the request continues a PowerShell message whose start this node did not see") and the session and the shell stay usable. The user runs the command again. This is the rule that keeps the command audit complete whatever the balancing: **no command is audited incompletely, it is refused**. The same rule covers every PowerShell payload of a client that the audit cannot take whole: the request is refused with `WinRmRequestBlocked1` and the reason, never forwarded with a row that has no text. Fragments are put together per command and per stream (`stdin`, `pr`), as PowerShell does; a message may be in progress in only one of them at a time, so a client that interleaves the fragments of two commands in one shell has its request refused and resends. The same happens when a client retries a `Send` after a connection failure and the retry reaches the other node, and after a node restart. Reconnecting at a message boundary (the usual `Disconnect` and `Connect`) is not affected. A refused request also resets Warpgate's reading of that shell's input, so the later fragments of the interrupted message are refused too: the user starts the message again.

- **A replayed answer may be audited twice.** The guard that recognises a repeated `Receive` (see [Repeated `Receive` requests](#repeated-receive-requests-replays)) lives in the memory of one node, as does the backstop that drops a message the target sent twice. A repeat that returns to the same node is audited once. A repeat that reaches another node is audited and recorded there as a first answer: the events (`WinRmCommandFinished1`, `WinRmPowerShellPipelineState1`) and the terminal lines appear twice, one set per node, and the second exchange recording cannot name the first in `replay_of`. **The audit may show content twice and never zero times.**
- **Audit events carry no node.** They share the session id. The node that wrote a recording is known to the recording, not to the event.

Keeping a client's connections on one node avoids the duplicates, the partial recordings and the refused continuations. With **Record WinRM request and response bodies** on, the exchange recordings keep the wire evidence in any case.

A recording that a node was still writing when it died is lost with the node (a recording file of a session in progress is local to its node until it is finished), leaving a gap in that session's recordings that nothing marks. The audit events are written separately, through the audit queue, and are not affected by the recording.

### Kerberos replay cache

Each node remembers the Kerberos authenticators it has accepted, by a hash of the authenticator's encrypted bytes (not of the ticket's service name, which a passer-by can rewrite), and refuses a second use for as long as the clock skew (5 minutes) allows it. The cache holds at most 200,000 entries. Any domain user can make as many valid authenticators as they like from one service ticket, so the cache is divided: each client principal may hold 10,000 live entries (33 logins a second for the whole window) and each source address (an IPv6 /64 counts as one) 20,000. A client over its share loses its own oldest entries, and when the whole cache is full the principal holding the most gives up its oldest: another client's login is never refused because the cache is full. The price is that a client that logs in faster than its share allows can be replayed with an authenticator from the start of its own window. Entries are recorded only after the ticket and authenticator have opened and the clock check has passed. The cache is not shared: a replayed authenticator that reaches another node within the clock skew is accepted for the handshake there. Every login must ask for mutual authentication, so each context has a key chosen by Warpgate that a captured login does not give an attacker: its later messages cannot be sealed or opened with what the replay has. On the TLS listener the login is also bound to the node's certificate (when `tls_channel_binding` is not `when_present`, which accepts a login without a binding). Use the TLS listener for clients outside a trusted network. A retry of the same authenticator by a client through a balancer that moves it between nodes is therefore not refused as a replay.

After a restart the cache is empty, so an authenticator that was accepted just before the restart cannot be told from a replay. A node therefore refuses every authenticator dated earlier than its own start (less 10 s) with a message that says how many seconds to wait. A client whose clock is `d` seconds behind is refused for about `d` minus 10 seconds after each restart, a client with a correct clock is not affected, and a client whose clock is ahead never is. This is the rule behind the refusals seen on a rolling update by clients with a clock that is off by a minute: fix the client's clock, or let them retry. It is kept because only a node that remembers its authenticators across a restart (it does not) could do better; mutual authentication and the TLS channel binding still keep a replayed login from yielding a usable context.

### Node loss, restart and rolling updates

The session is owned by one node, and a node that stops takes its sessions with it. This is decided so: node loss ends the session, like an administrator's kill. Warpgate then gives a highly available gateway, not session continuity.

After a **hard loss** of a node:

1. For up to about 45 s (30 s without a heartbeat, then the reaper's next pass) the other nodes still treat the session as open, and a client that reconnects joins it and keeps working.
2. The reaper then ends the session. Every node that holds a connection of it notices within 10 s and closes it.
3. With **Config > WinRM > Shell cleanup** on for kills (the default), the shells of the session that were not detached are closed on the target, by the node that held the last connection or, failing that, by the sweeper of any node within about 30 s. A shell that no node closes at the end of the session (the surviving node had let go of its view of the session just before, or a `Create` that was in flight landed after the close) is taken by the sweeper in the same way, as `node_lost`, whether or not the session still has a claim. The commands running in those shells end with them. Detached shells (the client sent `Disconnect-PSSession`) are kept.
4. A client that reconnects is refused with 503 for about 50 s, then opens a new session (and a new approval, if the target asks for one). The refusal outlasts the time the nodes need to claim the shells, so a returning client cannot take a shell of the lost session along with it.

A **graceful stop of a node** ends the sessions it owns at once, but it is not a kill: the connections close, the shells that were not detached are closed on the targets (with the cleanup for kills on) before the node leaves the node list, and **nothing is refused afterwards**. A client that reconnects at once, to this node or to another, gets a new session (and a new approval, if the target asks for one) with no 503 and no `WinRmSessionEndedRefused1`. The closes are audited as `WinRmShellCleanup1` with `trigger` `shutdown`, and the stop waits (up to 30 s) until the audit queue has been written to the database before the process exits. The cleanup is bounded to 60 s (10 s per shell, four sessions at a time) and a second signal ends the process at once, so the orchestrator must wait longer than that: the Helm chart sets `terminationGracePeriodSeconds` (value of the same name, default 90) and `docker/docker-compose.yml` sets `stop_grace_period: 90s`; with the Kubernetes default of 30 s or Docker's 10 s the kill arrives mid-cleanup and the remaining shells stay open on the targets until their own idle timeout. A **rolling update** therefore ends every session once, and the clients reconnect to a new session without a wait. To keep long work across an update, detach the shells first (`Disconnect-PSSession`), or restart nodes outside working hours. A client that has detached reaches its shell again from the new session through any node. From the first moment of the stop, the node takes no new TCP connection (the listener closes, so the balancer's next health check or connect fails and the client is sent to another node; connections already accepted are served until they end) and opens or joins no session: a login that still arrives is answered with a plain 503 and `Connection: close`, with no claim, no kill memory and no refusal on the peers, and the node logs `A WinRM login refused: this node is shutting down`. A client whose connection dropped with the stop therefore never leaves a claim behind that the peers would refuse for about a minute.

When a node has ended its sessions it tells every live peer so, in parallel and for a few seconds at most, and each peer ends its joined connections of those sessions at once, as it would on finding the claim gone, with no refusal window. A client that reconnects through the balancer straight away is therefore never served by a view of the stopped node's session. A peer that could not be reached (or that is an older version, which refuses the request) finds the end by its poll, within 10 s, as before; a failed notification is only logged.

The 50 s refusal belongs to the administrator's kill and to the loss of a node, where a client that comes back must not take a shell along that is about to be closed. A node that stops on purpose has claimed its shells before it ends the session, so there is nothing to protect.

The shell table is in the database, so a restart of the whole cluster loses no shell: shells that were detached remain, the others are closed as above.

### Shell cleanup is hygiene

Closing a session's shells on the target stops what that session left running; it is not containment. A shell the user detached stays open, and so does one that a later session took over, whichever node ends the session. Deleting a user closes all their shells, detached ones included, from any node within a minute. Deleting a target removes its shell rows but cannot close the shells: they end on the Windows host by its own idle timeout.

### Limits that behave differently with several nodes

- **At most 64 PowerShell shells per session and node.** A request that would create the 65th is refused before it reaches the target (`WinRmRequestBlocked1`, `reason` "too many PowerShell shells are open in this session, a new one cannot be audited"; match on that text, there is no short code), because a shell above the cap could not be decoded. A session used from two nodes can hold 64 on each. The table holds 1024 shells per user and target; beyond that the oldest rows are dropped without a close on the target.
- **A shell id cannot be created twice.** A `Create` that names an id that exists, or whose shell is being closed, is refused (`WinRmRequestBlocked1`, `reason` "a shell with this id exists or is being closed"). The marker for "being closed" is held by the node doing the closing. For the few seconds a closing takes (at most 15 s), a client that retries a `Create` with the same id on **another** node can create the shell and then lose it to the closing `Delete` that is still on its way. Nothing is left unaudited; the client's shell is broken and the client creates it again.
- **Connection caps are per node**, and the pre-login limits per source address as well (see [Limits](#limits)).

### Target Keepalives with bodies off

Warpgate records every Keepalive document that it forwards when **Record WinRM request and response bodies** is on. With it off no body is recorded, here as everywhere, and only the counts remain (`keepalives_forwarded` and `keepalives_dropped` in the exchange metadata, `keepalives_forwarded` also on `WinRmResponseRefused1`). What goes unrecorded is five short header values per document (`To`, `ResourceURI`, `Action`, `MessageID` and `OperationID`) at one document per 20 s at most. Turn the setting on to record them.

## Docker and Helm

The image's `docker/docker-compose.yml` publishes 2222, 8888, 33306 and 5986; add `5985:5985` for the plain listener, and enable WinRM in the config (`winrm.enable`). The Helm chart has `setup.winrm`, `service.ports.winrm`, `service.ports.winrmHttp`, `winrm.httpPort`, `winrm.proxyProtocol` and a `winrm.kerberos` block that mounts the keytab Secret read-only (`defaultMode: 0400`, pod `fsGroup: 1000`). The chart writes `http_listen`, `proxy_protocol` and the Kerberos keys into the config only when it renders the config itself (a shared database without a volume, or any of these options); otherwise it fails with an explanation.

With `replicaCount` above 1 the chart already requires a shared database. For WinRM the chart prints the requirements of [Several Warpgate nodes](#several-warpgate-nodes) after install and warns when neither `winrm.proxyProtocol` nor `service.externalTrafficPolicy: Local` is set. It cannot check the recording storage or the balancer. A suitable starting point for a LoadBalancer Service:

```yaml
replicaCount: 2
postgresql:
  enabled: true        # or setup.databaseUrl for an external database
setup:
  winrm: 5986
service:
  type: LoadBalancer
  externalTrafficPolicy: Local   # keeps the client address
  sessionAffinity: ClientIP      # optional, see the requirements
  ports:
    winrm: 5986
```

Behind a balancer that sends PROXY protocol, set `winrm.proxyProtocol: true` instead of `externalTrafficPolicy: Local`. A pod that stops ends the WinRM sessions it owns, so a rolling update ends every session once (see [Node loss, restart and rolling updates](#node-loss-restart-and-rolling-updates)).

## Kerberos and channel binding

On the TLS listener a Kerberos login is checked against the channel binding (`tls-server-end-point`) of its connection, so a login made for the plain-HTTP listener cannot be replayed against TLS by an on-path attacker. Windows PowerShell, PowerShell 7, pypsrp and curl bind by themselves. pywinrm's first login on a connection has none: Warpgate answers it once with a new 401 challenge and the client logs in again with the binding. Clients that never bind (pywinrm with `send_cbt=False`, pypsrp with `negotiate_send_cbt=False`) are refused under `auto` and `required`: use the plain listener, which is as private as TLS because messages are sealed, or set `tls_channel_binding: when_present` knowing it reopens that relay for clients without bindings.

Rotating the account password: append the new key to the keytab, replace the file (it is polled every 10 s) and remove the old key later (see Admin setup, Rotating the key). New logins work at once, and a ticket the client obtained before the change keeps working while the previous key is in the file; a ticket older than that is refused with a reason that names the key versions (`klist purge` on the client fixes it).

## What is refused, and why

| Refused | Why |
|---|---|
| **NTLM from clients** (also by IP address, from a machine outside the domain) | An NTLM acceptor verifies a response keyed with the user's NT hash. Warpgate stores Argon2 hashes for its own users and nothing for Active Directory users. The workarounds (storing NT hashes, domain-joining with Netlogon pass-through, relaying) either weaken a bastion or leave Warpgate unable to read and audit the traffic. The client gets `401` with an explanation; Windows shows `Access is denied`. Use Kerberos from domain clients and Basic over HTTPS from the rest |
| **Basic over plain HTTP** | Basic sends the password on every request. The plain listener answers 403 |
| **A plaintext request on the plain listener after Negotiate or Kerberos login** | Message encryption is mandatory there, and Warpgate can read and audit sealed traffic only because it holds the session key. curl cannot seal and is stopped with 400 |
| **CredSSP** | It would hand Warpgate the user's plaintext password and needs client policy changes. Not implemented on either leg |
| **WMI/CIM and other non-shell WS-Man requests** | A different protocol on the same port that Warpgate does not decode; see `allow_wmi` in [Admin setup](01-admin-setup.md#wmicim) |
| **Shell enumeration** (`Get-PSSession -ComputerName`, `Enumerate`, `Get`, `Put`, `Pull` on shell resources) | It would list other users' shells. Reconnecting your own session object (`Disconnect-PSSession`, `Connect-PSSession`) works |
| **A shell the user did not create** | All users of a target share one Windows account, so Windows cannot tell them apart. Warpgate keeps the ownership table itself and answers the same fault for foreign and unknown shells |
| **What it cannot audit**: unparseable requests, a charset other than UTF-8 or UTF-16, `Content-Encoding`, bodies over the limit, a missing or unknown action or resource URI, a repeated element (`wsa:RelatesTo` may repeat), more than 256 arguments | 400, 408, 413 or 415, audited as `WinRmUnknownRequest1` |
| **RC4 tickets** | Only AES keys are used. Fix the account's encryption types |
| **A Kerberos credential for another account SID than the ticket's** | See binding in [Admin setup](01-admin-setup.md#bind-a-principal-to-its-account-sid) |

Other properties to know: PowerShell output is decoded for audit and recording, but formatted tables are shown as `Name : value` blocks and a shell joined from another session starts mid-stream. WS-Man compression (`xpress`) is forwarded untouched and decoded by the PSRP decoder. A native Windows client shows only the status code (`HTTP status code of 403`), not Warpgate's explanatory text.

## Troubleshooting by symptom

The audit log (Log viewer, search `WinRm`) has the reason the client never sees.

| Symptom (client) | Cause | Check |
|---|---|---|
| Every new PowerShell connection waits about 21 s before it works (`New-PSSession` takes 80+ s with `-ComputerName localhost`) | `localhost` resolves to IPv6 `::1` first, nothing listens there and the packets are dropped, so Windows waits out its connect timeout before it tries `127.0.0.1`. Warpgate is not slow | Add `listen_also: ['[::1]:<port>']` under `winrm:` (`unattended-setup --listen-address 127.0.0.1` writes it), or connect to `127.0.0.1` instead of `localhost`. Warpgate inside WSL2 in mirrored mode: Windows cannot reach `[::1]` there, so `listen_also` does not help; connect to `127.0.0.1` |
| `Access is denied` | Several causes with the same text: a wrong Warpgate password on Basic; an NTLM-only client (by IP, outside the domain); an RC4 ticket; a ticket for a service name not in the keytab; clock skew; a key version mismatch | `UserAuthenticationFailed1` `reason` and the warning `A Kerberos login was refused` |
| `HTTP status code of 403` | Authenticated, but the target is unknown, not WinRM, or not allowed. Or no Kerberos principal credential for the user. Or no target in the URL | `WinRmTargetRefused1` `reason`; `UserAuthenticationFailed1` |
| `The computer <name> is unknown to Kerberos ... an SPN with the format HTTP/<name> is not configured` | No SPN for the name, or a Windows 11 client asked for `HOST/` and only `HTTP/` is registered. Nothing reaches Warpgate | `setspn -Q HTTP/<name>` and `HOST/<name>`; register both on the account; the keytab needs one of them |
| `0x8009030e`, `Kerberos authentication cannot be used when the destination is an IP address` | The client connected by IP or a short name. Nothing reaches Warpgate | Use the FQDN that has the SPN |
| `Default credentials with Negotiate over HTTP can be used only if ... TrustedHosts` | Windows 11 refuses implicit credentials with Negotiate over plain HTTP | `-Authentication Kerberos`, HTTPS, or explicit credentials |
| `winrs -ssl`: `The server certificate ... has the following errors` (12175) | The listener certificate does not name the host typed or is not trusted; `winrs` cannot skip the check | Install a certificate with the DNS name in its SAN, import its CA on the client |
| Kerberos refused with `the ticket is for WSMAN/... which is not in the keytab` | The keytab lacks that service class (`HTTP/` and `HOST/` stand in for each other, `WSMAN/` does not) | Export a `WSMAN/` entry (Admin setup, section 3) and reload |
| Kerberos refused with `encrypted with key version N but the keytab holds version M` | Password changed or `ktpass` re-run after the keytab was exported, or the client holds an old ticket | Export the keytab again and append it (the file is polled), `klist purge` |
| `clock skew: the client's authenticator is N s ahead/behind` | Clocks differ by more than the tolerance (5 minutes) | Fix the time on the client, the KDC or Warpgate |
| `the ticket is for the account with SID ... but this credential is bound to ...` | The account was recreated, or the binding was typed wrongly | Compare `Get-ADUser <name> | select SID` with the credential |
| `carries no PAC ... require_pac is on` | The KDC makes no PACs (MIT, Heimdal), or the PAC signature does not verify | Use a Windows KDC, set `require_pac: false`, or export the keytab again |
| 401 `This Kerberos authenticator was already used` | A replayed authenticator (each node has its own replay cache, so a replay that reaches a second node is not recognised there) | See [Several Warpgate nodes](#several-warpgate-nodes) |
| 429 | A connection cap, or more than 30 failed Kerberos logins from one address in a minute | The connection caps and Kerberos limits are fixed, see [Limits](#limits) |
| 502 `Could not connect to the target` | A problem on the target leg: credentials, certificate (pin mismatch), KDC, SPN | The Warpgate log has the cause; `WinRmTargetAuthentication1`, `WinRmCertificateMismatch1` |
| 503 for up to a minute after a session was closed | The administrator's kill, or the loss of the node that owned the session, refuses the same login for about 50 s (a node that is stopped on purpose does not) | Retry; `WinRmSessionEndedRefused1` |
| Client prints `network connection ... has been interrupted` | The session ended under an open PowerShell session | See Session lifetime |
| `Get-PSSession -ComputerName` prints a Warpgate refusal | Shell enumeration is refused | Reuse the session object |
| A command fails with a message that it continues a PowerShell message that was not started through this Warpgate node | The client's connections reached two nodes in the middle of one message | Run the command again; keep a client's connections on one node, see [Several Warpgate nodes](#several-warpgate-nodes). `WinRmRequestBlocked1` has the reason |
| The log has `WinRM is enabled on several Warpgate nodes` | A second node joined with WinRM enabled | The requirements in [Several Warpgate nodes](#several-warpgate-nodes) |
| Warning at the top of the admin UI: `WinRM Kerberos keytab was not loaded` | A keytab others can read, an unreadable secret, bad base64 or a damaged file | Fix the file mode or content; the message clears when the keytab loads |
| After swapping the Warpgate binary the browser keeps showing the old admin page (the footer shows the old version, the Targets page errors) | The browser cached the old web files of the previous build | Hard refresh (Ctrl+Shift+R) or open the admin UI in a private window |
| Admin UI login succeeds but the page stays on the login screen (`Session cookie rejected: request host ... is not authorized`) | The session cookie is bound to `external_host`. Opening the admin UI by another name, such as `127.0.0.1` when `external_host` is `localhost`, is rejected | Open the admin UI with the `external_host` name (for example `https://localhost:18888/@warpgate/admin`). WinRM clients are not affected and can use `127.0.0.1` |

## Upgrading

Fresh installs only. Upgrade instructions will be added with the first release that can be upgraded from.
