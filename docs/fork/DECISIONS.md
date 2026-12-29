# Design decisions

Each entry says what the WinRM support does and why. They are the answers to questions where a reasonable reader could expect something else.

## Warpgate terminates WinRM instead of relaying it

To write audit events and recordings Warpgate must read the plaintext SOAP, so there are two security contexts per client connection: client to Warpgate, and Warpgate to the target with the target's stored account. It is a WS-Management-aware proxy, never a TCP relay. Warpgate refuses what it cannot audit (unparseable requests, other charsets, encoded bodies, bodies over the limit) with 400, 413 or 415 instead of forwarding it unrecorded. The same holds for answers: an answer that cannot be read whole, audited and recorded is not sent to the client.

## NTLM is refused from clients

An NTLM acceptor verifies a response keyed with the user's NT hash. Warpgate stores Argon2 hashes for its own users and nothing for Active Directory users. Storing NT hashes, joining the domain for Netlogon pass-through, or relaying the exchange (after which Warpgate never learns the session key and cannot read the traffic) are not acceptable for a bastion. Clients that can only do NTLM are answered with 401 and an explanation, and use Basic over HTTPS. The old `winrm.kerberos.allow_ntlm` key no longer exists; a config that still sets it logs a warning and the key is ignored.

## No CredSSP

CredSSP would hand Warpgate the user's plaintext password and requires client policy changes. It is not implemented on either leg.

## Basic is accepted only over TLS

Basic sends the password on every request. The plain HTTP listener accepts only Negotiate and Kerberos with message encryption, and a Basic target is never contacted over plain HTTP.

## The plain listener needs Kerberos

Windows clients seal every body after authentication on plain HTTP. Warpgate can read, and so audit, such traffic only if it holds the session key, which it does as a Kerberos acceptor on the client leg and as the initiator of its own Negotiate session on the target leg.

## Both `HTTP/` and `HOST/` service classes

The WinRM client of Windows 11 24H2 asks the KDC for `HOST/<name>`, other clients for `HTTP/<name>`. Both are registered on the service account. All SPNs of one account share one key, so Warpgate opens a `HOST/<name>` ticket with the key of `HTTP/<name>` and the other way round (same host and realm); one `ktpass` export is enough, and running it per SPN changes the key each time and invalidates the earlier entries. The previous key version is kept too, so a rotation does not log users out.

## The keytab and its account are tier 0

The keytab is a forgery key: whoever holds it can mint a ticket for any user. Warpgate restricts the file to its own user, refuses to load a keytab that others can read, wipes the bytes after parsing and can take the keytab from a secret backend. The PAC's server signature is checked with the service key; the KDC and ticket signatures need the `krbtgt` key and cannot be checked by a service.

## Kerberos principals map to users explicitly

A user has a `KerberosPrincipal` credential. Group membership from the PAC is never read or trusted. Automatic mapping of principals to users (a WinRM setting in the admin UI) is off by default and never maps a user who holds an administrative role. `realm_aliases` take only dotless NetBIOS-style names, the form Windows clients send. Principals compare without regard to ASCII letter case, the realm is stored in upper case as AD writes it, and the realm of a keytab, an alias, a ticket and a stored credential are all compared that way (an earlier rule that compared real realms exactly is replaced: one stored credential already matched in any case). A keytab with two spellings of one realm is refused, and a ticket that matches only after folding is audited.

## Credentials can be bound to the account SID

A principal is a name; a deleted and recreated account has the same name and a new SID. A credential bound to the SID from the PAC is refused for a ticket with another SID, whatever `require_pac` says. A ticket without a usable PAC (an MIT or Heimdal KDC) is refused for a bound credential while `require_pac` is on.

## Channel binding on the TLS listener

A Kerberos login made for the plain listener could be replayed against the TLS listener by an on-path attacker. With `tls_channel_binding: auto`, a login on the TLS listener must carry the `tls-server-end-point` binding while the plain listener is enabled. A binding for another certificate is always refused.

## A live Kerberos connection is re-checked

A client may never log in again on a connection. Warpgate resolves the user and credential again at every re-login and on the first request after 5 s without a check, so a deleted credential, a locked user or a changed binding stops a live session at its next request. A re-login never binds a SID.

## Shell ownership is per user and target

All users of a target share one Windows account, so Windows cannot tell them apart. Warpgate keeps a table of which Warpgate user created which shell, refuses any request that names another user's or an unknown shell with the same fault (no existence oracle), and refuses shell enumeration. The table is per user and target, not per session, so `Disconnect-PSSession` and `Connect-PSSession` from another window work. It is kept in the database that all nodes share (the `winrm_shells` table), so a restart or another node still knows who owns a shell.

## WMI/CIM is refused unless a target opts in

WMI over WS-Man is a different protocol on the same port. It can read the whole machine and start processes, and Warpgate does not decode it. The refusal is the default; `allow_wmi` is per target and means all WMI. Each forwarded request is audited.

## Certificate pinning is confirmed by an administrator

With Basic, Warpgate sends the stored account's password on every request, so an unverified TLS connection hands it to whoever intercepts it. For a self-signed or private-CA target the administrator presses Check certificate, compares the fingerprint with the server's, and pins it. There is no trust on first use and no prompt to the connecting user, because WinRM clients have no interactive channel and a user must not accept a certificate for everyone. Pinning replaces verification and is honoured by every protocol that uses the shared TLS block.

## NTLM fallback to a target is off by default

The KDC's error answers are not authenticated. Whoever can disturb the KDC traffic could push a Negotiate connection to NTLM and obtain a crackable or relayable proof of the stored account, so a target with a KDC URL uses Kerberos only unless `allow_ntlm_fallback` is set.

## Recordings are not redacted, and a global switch drops bodies

Pattern-based redaction of recordings is unreliable and does not exist. The control is the global parameter `record_winrm_bodies`, like `record_scp`: when off the exchange metadata is kept and no PowerShell terminal recording is made, because the terminal recording holds commands and output. The audit command text has its own setting, `redacted` by default, which is a net with holes. Recordings can hold secrets for every protocol.

## Audit before forwarding, record after

A command is audited before the request is forwarded, and its start row is committed to the database first: the row is inserted directly (not through the audit queue) with a 3 s limit, and a request whose start row cannot be committed is refused with a 503 and not forwarded, with the audit's effect on the shell state undone. Every other audit row goes through the bounded, retrying queue, so it can still be lost after the retries or on a kill. The exchange is recorded after the response comes back. If Warpgate or the recorder fails between the two, that one exchange is missing from the recording and the session ends at that point.

## Recording fails closed with backpressure

Writes go through the core writer and wait for it; there is no private queue that can drop exchanges. A recording that cannot be written always ends the session; there is no setting to continue unrecorded (the old `fail_on_recording_error` key is removed and only warns).

## Admin kill closes the session's shells

A WS-Man shell belongs to the target and keeps running after the client connections close, until its idle timeout. When a session is killed, a background task closes the shells that session was using, over a fresh connection, and audits each. Detached shells are left alone. A kill ends a session; it does not ban the user, so a new login is allowed after a short refusal that stops clients' immediate reconnects from restarting the session.

## Correlated sessions have a maximum age

PowerShell opens several TCP connections per session. Warpgate folds them into one session so that approvals are asked once and the recording is whole. `session_max_age` bounds how long an approval is remembered, in the same way as for Kubernetes (default 12 h). At the maximum age the session takes in no new connection; the connections it has finish.

## Answers are held whole and audited before release

There is no process-wide or per-user memory budget. Warpgate reads the target's answer into a hold of at most 4 MiB, audits it, records it, stores the shell state and only then sends it to the client; at most four answers above 64 KiB are held per session. When the audit cannot be completed (the answer is over the cap, cannot be read, the session ended) the client does not get the answer and the refusal is audited as `WinRmResponseRefused1`. Warpgate never forwards an answer unaudited, and never writes a "forwarded unaudited" row. A request it cannot decode and audit is refused in the same way.

## `hyper` for the listener

Kerberos needs per-connection GSS state and sealing keys, and `hyper` gives one state struct per TCP connection.

## Defaults

`tls_channel_binding: auto`, command text `redacted`, `allow_ntlm_fallback` off, automatic user mapping off, `require_pac` on, `record_winrm_bodies` on, `allow_wmi` off.
