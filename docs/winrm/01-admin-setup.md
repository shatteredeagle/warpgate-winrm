# WinRM: admin setup

Warpgate can proxy Windows Remote Management (WinRM, WS-Management). A client such as PowerShell, `winrs`, pywinrm, pypsrp or Ansible connects to Warpgate instead of to the Windows host. Warpgate authenticates the user, applies the same target authorization, credential policy and approval rules as for SSH or RDP, opens its own connection to the Windows target with the target's stored account, and relays the traffic. It reads every WS-Man request on the way, so it can write audit events and a recording.

```
PowerShell / winrs / Ansible / pywinrm / pypsrp
   |  HTTPS 5986: Basic, Negotiate, Kerberos
   |  HTTP  5985: Negotiate, Kerberos only, messages sealed
   v
Warpgate: identity, roles, credential policy, approvals
   |  decrypted SOAP: audit events and recording
   |  separate authentication with the target's stored account
   v
Windows target, WinRM service (5985 / 5986)
```

Clients prove who they are to Warpgate in one of two ways:

- **Kerberos or Negotiate** with a domain ticket. This is the way for domain-joined Windows clients, and it needs an Active Directory service account and a keytab (sections 1 to 3).
- **Basic over HTTPS** with the user's Warpgate password. This needs no Active Directory at all (section 4 skips straight to it).

This page covers everything an administrator sets up. How users connect is in [Connecting](02-connecting.md).

## 1. Enable the listener

During `warpgate setup` Warpgate asks for a WinRM listener. For an unattended setup:

```
export WARPGATE_ADMIN_PASSWORD='<choose one>'
warpgate --config /etc/warpgate.yaml unattended-setup \
  --data-path /var/lib/warpgate --http-port 8888 --ssh-port 2222 \
  --winrm-port 5986 --external-host warpgate.example.com
```

Setup generates a self-signed certificate and writes it into the config. Use `--tls-certificate` and `--tls-key` to install your own. Or edit `warpgate.yaml` of an existing instance:

```yaml
winrm:
  enable: true
  listen: "[::]:5986"       # HTTPS
  certificate: /data/tls.certificate.pem
  key: /data/tls.key.pem
  external_host: warpgate.example.com   # only used for the instructions shown in the UI
  # http_listen: "[::]:5985"            # plain HTTP, Kerberos only, see section 3
```

For a loopback-only listener (a lab, or a gateway reached through a tunnel), `unattended-setup --listen-address 127.0.0.1` writes `listen: 127.0.0.1:<port>` and also `listen_also: ['[::1]:<port>']`. Windows resolves `localhost` to IPv6 `::1` first, and when nothing listens there each new client connection waits about 21 s before it falls back to IPv4. Warpgate now listens on both. For other addresses (`0.0.0.0`, one interface) setup adds nothing.

Use a certificate that clients can verify and that names the host clients type. The TLS listener also takes `sni_certificates` (the same shape as `http.sni_certificates`) to present a different certificate per host name. Warpgate logs `WinRM protocol listening` when the listener is up, and rebinds when `listen`, `listen_also`, `http_listen`, `http_listen_also` or `enable` change in the config file.

The full set of keys under `winrm:` and their defaults is in `config-schema.json`. The ones most administrators touch:

| Key | Default | Meaning |
|---|---|---|
| `enable` | `false` | Turns WinRM on |
| `listen` | `[::]:5986` | HTTPS listener |
| `listen_also` | empty | More addresses the HTTPS listener also binds, for example `['[::1]:5986']` next to `127.0.0.1:5986`. Same handler and certificates. If one of them cannot be bound (no IPv6 on the host, address in use) Warpgate logs a warning naming it and starts anyway; a failure on `listen` itself still stops that listener. A change rebinds the listener |
| `http_listen` | unset | Plain HTTP listener, conventionally `5985`. Needs a keytab |
| `http_listen_also` | empty | The same for the plain HTTP listener; ignored while `http_listen` is unset |
| `proxy_protocol` | `false` | Expect HAProxy PROXY protocol headers from the listener's peer, on both WinRM listeners. Needed behind a balancer that hides the client address, see [Several Warpgate nodes](03-operations-and-limits.md#several-warpgate-nodes) |
| `session_max_age` | `12h` | How long a correlated session takes in new connections; an older one keeps its connections until it is idle, see [Operations](03-operations-and-limits.md#session-lifetime) |

Three policies are not in the config file. They are settings of the admin UI, under **Config > WinRM**, so they change at run time and each change is audited: the command text in the audit log (`redacted`, `full` or `off`, see [Operations](03-operations-and-limits.md#audit-events)), whether Kerberos principals are mapped to users automatically, and whether Warpgate closes a session's shells on the target when an administrator ends the session or when it expires. Declarative deployments (Helm values, GitOps) cannot set them. An existing config file that still sets one of the old keys (`audit.command_text`, `kerberos.auto_map_username`, `cleanup_shells_on`) logs a warning at start-up and the key is ignored.

Limits and caps are fixed, see [Operations and limits](03-operations-and-limits.md#limits).

## 2. Prepare Active Directory (Kerberos clients)

Skip to section 4 if every client uses Basic.

**Name.** Pick a DNS name for Warpgate in a zone your clients resolve, for example `warpgate.example.com`. Clients must type this name: connecting by IP address, or by a name without an SPN, makes Windows fall back to NTLM, which Warpgate refuses.

**Service account.** A domain user account is simplest. Run this on a domain controller or with RSAT:

```powershell
New-ADUser -Name svc-warpgate -SamAccountName svc-warpgate `
  -AccountPassword (Read-Host -AsSecureString "password") -Enabled $true `
  -PasswordNeverExpires $true
Set-ADUser svc-warpgate -KerberosEncryptionType AES256,AES128
setspn -S HTTP/warpgate.example.com EXAMPLE\svc-warpgate
setspn -S HOST/warpgate.example.com EXAMPLE\svc-warpgate
setspn -L EXAMPLE\svc-warpgate
```

- **Register both `HTTP/` and `HOST/`.** The WinRM client of Windows Server 2022 asks the KDC for `HTTP/<name>`, and so does Negotiate over TLS on Windows 11. The WinRM client of Windows 11 24H2 asks for `HOST/<name>` for Kerberos, and for Negotiate over plain HTTP. With only `HTTP/` registered, a Windows 11 client fails locally, before any packet reaches Warpgate, with `The computer warpgate.example.com is unknown to Kerberos ... an SPN with the format HTTP/warpgate.example.com is not configured` (the text names the `HTTP/` form, not the `HOST/` one it asked for).
- Warpgate accepts only **AES** tickets, and only from clients that ask for mutual authentication (Windows, pypsrp and pywinrm do). An account that supports only RC4 is refused with an audit reason that says so; fix it on the account (`Set-ADUser -KerberosEncryptionType AES256`) and export the keytab again.
- Each SPN may be registered on one account in the forest. `setspn -X` finds duplicates, a classic cause of "wrong key" failures.
- For each further name, register another `HTTP/` and `HOST/` pair on the same account.
- `WSMAN/<name>` is accepted when registered and in the keytab, but a Windows client asks for it only after `spn_prefix` is set to `WSMAN` on that client.

**Treat this account as tier 0.** Whoever can reset its password, read its keys, add SPNs to it or grant it delegation can make tickets that Warpgate accepts for any user, and so use every target credential Warpgate stores. Keep it with the domain controllers' protections, give it no delegation rights, and deny interactive logon.

Delegation **to** Warpgate is the risk SID binding cannot stop. Anyone who can write the account's `msDS-AllowedToActOnBehalfOfOtherIdentity` (resource-based constrained delegation), or who controls an account allowed to delegate to `HTTP/` or `HOST/` of Warpgate (`msDS-AllowedToDelegateTo`, protocol transition), can get a ticket for any user who is not protected, with that user's genuine PAC and SID. Warpgate accepts it, and cannot tell it from a direct login (the PAC's delegation record is not read). So: keep write access to the service account's attributes to the tier 0 administrators, audit `msDS-AllowedToActOnBehalfOfOtherIdentity` on it and `msDS-AllowedToDelegateTo` of other accounts for Warpgate's SPNs, and mark the users and administrators who use Warpgate **Account is sensitive and cannot be delegated** (or put them in Protected Users), which makes the KDC refuse to issue such tickets for them.

## 3. Export the keytab and configure Kerberos

Export a key for `HTTP/<name>` with `ktpass`, once:

```
ktpass /princ HTTP/warpgate.example.com@EXAMPLE.COM /mapuser EXAMPLE\svc-warpgate ^
  /pass * /crypto AES256-SHA1 /ptype KRB5_NT_PRINCIPAL /out warpgate.keytab /mapop set
```

That one entry is enough. All SPNs of an account share one key, and Warpgate opens a `HOST/<name>` ticket with the key of `HTTP/<name>` (and the other way round) for the same host and realm, so the keytab needs no `HOST/` entry of its own. The KDC still has to know the name: `HOST/<name>` must be registered on the account (section 2), or a Windows 11 client fails before it reaches Warpgate. A keytab that holds both classes is loaded as it is, and an entry that is really there is used before any alias. Warpgate never aliases `WSMAN/` or `CIFS/`, or a name of another host or realm.

Optional background: do not run `ktpass` once per SPN. Each run sets a new key and changes the account's `userPrincipalName` to that run's principal, so only the entry of the last run opens tickets, and a ticket for an older entry is refused with `the ticket for HTTP/... was encrypted with key version 4 but the keytab holds version 3`. Every `ktpass` run also invalidates keytabs exported earlier, and a password change does too.

On a Samba AD domain controller export each principal instead (the keys are the account's):

```
samba-tool domain exportkeytab warpgate.keytab --principal=HTTP/warpgate.example.com@EXAMPLE.COM
samba-tool domain exportkeytab warpgate.keytab --principal=HOST/warpgate.example.com@EXAMPLE.COM
```

### Rotating the key

Warpgate keeps the newest key version of each service and the one just before it, so tickets that clients obtained before a rotation still work until they expire. Older versions that the file still holds are not loaded, whatever the file contains; a ticket made with one is refused with the key-version message.

1. Change the account's key (`ktpass` again, or a password change) and export the new key.
2. Append the new entries to the keytab file, keeping the old ones, and replace the file (or the secret). Warpgate notices the change within 10 s (a secret within five minutes) and logs the keys it holds, each marked `newest` or `previous, still accepted`; a failed reload keeps the keys in use.
3. Later, when the tickets issued with the old key have expired (the ticket lifetime of the domain, 10 hours by default), remove the old entries and replace the file again.

A key version older than the previous one is refused with a reason that names the versions; `klist purge` on the client gets a fresh ticket. Replacing the file with only the new key works too, but tickets issued with the old key fail until the clients ask again.

Check the keytab with MIT tools before pointing Warpgate at it: `klist -k -e warpgate.keytab`, and `kinit -k -t warpgate.keytab HTTP/warpgate.example.com@EXAMPLE.COM`.

### Place the keytab

The keytab is a forgery key: whoever holds it can mint a ticket for any user toward Warpgate. Treat it like the TLS private key.

```
install -o warpgate -g warpgate -m 600 warpgate.keytab /etc/warpgate/winrm.keytab
```

Warpgate restricts the file to its own user before reading it (`--skip-securing-files` turns that off) and refuses a keytab that others can still read: any `other` bit, or a group bit unless the file is owned by someone else and its group is one the process is in (the Kubernetes Secret volume with `fsGroup` looks like that). A refused keytab leaves Kerberos off, or keeps the keys already in use on a reload; the reason is logged and shown as a warning at the top of the admin UI. On a read-only mount, set the mode at the source (`defaultMode` in a Secret volume).

Instead of a file, `keytab_secret` can reference a field of a KV v2 secret in a configured secret backend that holds the keytab base64 encoded (`base64 -w0 warpgate.keytab`). Set exactly one of `keytab_path` and `keytab_secret`; both set is a configuration error.

```yaml
winrm:
  enable: true
  listen: "[::]:5986"
  http_listen: "[::]:5985"        # plain HTTP: Kerberos/Negotiate only, messages sealed
  kerberos:
    keytab_path: /etc/warpgate/winrm.keytab
    # keytab_secret: secret://vault/kv/warpgate/winrm#keytab
```

Warpgate loads the keytab at start-up, when the config section changes and when the file changes (polled every 10 s). A secret is fetched again every five minutes. A failed reload keeps the keys in use; so does a keytab that holds keys for two realms whose names differ only in letter case (`EXAMPLE.TEST` and `example.test`), which is refused with both names in the message. Two realms with the same service name (`HTTP/wg.example.com@A.COM` and `HTTP/wg.example.com@B.COM`) are told apart by the realm in the ticket, each opened with its own key. `HTTP/<host>` in `spns` also keeps `HOST/<host>` of the same host and realm; with `spns` empty every AES key in the keytab is accepted.

Without a keytab the TLS listener offers only Basic, and the plain listener answers every Kerberos attempt with `503 Kerberos login is not configured on this Warpgate`.

### Other Kerberos keys

| Key | Default | Meaning |
|---|---|---|
| `kerberos.spns` | `[]` | Accept only these service principals; empty accepts every AES key in the keytab |
| `kerberos.realm_aliases` | `{}` | Dotless NetBIOS-style names that stand for a real realm, `{"EXAMPLE": "EXAMPLE.COM"}`. This is what a Windows client sends when the user types `EXAMPLE\alice`. A name with a dot, a name with other characters than ASCII, and two names that differ only in letter case are refused when the config loads. An alias that has the name of a keytab realm, or that points at a realm the keytab does not hold, is logged as a warning |
| `kerberos.tls_channel_binding` | `auto` | `auto` requires channel bindings on the TLS listener while `http_listen` is set; `required`; `when_present`. See [Operations](03-operations-and-limits.md#kerberos-and-channel-binding) |
| `kerberos.require_pac` | `true` | A credential bound to an account SID refuses tickets without a usable PAC |

### Map users to principals

With **Config > WinRM > Map Kerberos principals to users automatically** on (off by default), an unknown principal is mapped to the Warpgate user of the same name and the credential is stored. A user who holds an administrative role is never mapped.

In the admin UI open the user, **Credentials**, add a **Kerberos principal** and enter it as AD writes it, for example `alice@EXAMPLE.COM`. The user part and the realm ignore letter case (ASCII letters only), and the realm is stored in upper case. A principal may hold ASCII characters only and no white space. A principal without `@REALM` is refused; one that already belongs to another user is refused with 409. The same is available through the admin API (`POST /users/<id>/credentials/kerberos`).

The user's authentication policy (admin UI, **Authentication policy**, WinRM) decides which factor a login may use. Without a WinRM policy both work: the password on Basic, the ticket on Negotiate and Kerberos. A policy lists factors that must all be satisfied by one login: `Kerberos` alone forces Kerberos (Basic is then refused), `Password` alone refuses Kerberos, and a policy that lists both can never be satisfied.

### The realm rule

Realm names are compared ignoring letter case, everywhere: the realm of the keytab, the names in `realm_aliases`, the realm in a ticket and the realm of a stored credential (stored in upper case). Warpgate therefore cannot tell two realms apart that differ only in case. Do not let the KDC that holds the service key trust, through a cross-realm trust, another realm whose name differs from yours only in case (this cannot happen with Active Directory). Which realms may issue tickets for your realm, and along which path, is the KDC's policy; Warpgate does not check the transited realms.

A ticket whose realm matches only after case was ignored (for example `example.test` for a keytab made for `EXAMPLE.TEST`) is accepted and written to the audit log as `WinRmRealmCaseFolded1`, and once per spelling to the process log. A ticket principal is never trimmed: a name with white space, a control character, `/` or `@` inside a name part is refused.

### Bind a principal to its account SID

A credential that names `alice@EXAMPLE.COM` trusts the name. If `alice` is deleted in AD and another account named `alice` is created, it gets a new SID and the same principal, and inherits the credential. Binding the credential to the SID prevents that.

1. Get the SID: `Get-ADUser alice | select SID`.
2. Paste it into **Bound account SID** of the credential. Or tick **Bind to the SID of the next successful login**: the next login whose PAC verifies stores the SID. Use that only when you are sure the next login is the right account.

At a login, a bound credential is accepted when the ticket's PAC names the same SID. Another SID is refused with 403 whatever `require_pac` says, and audited. A ticket that has no PAC (an MIT or Heimdal KDC) is refused while `require_pac` is on and accepted by name when it is off. A ticket that has a PAC Warpgate cannot read or tie to the ticket the login was made with (a malformed authenticator checksum, two AP-REQs in the login, or any other token sequence that leaves it unsure which ticket was used) is not a ticket without a PAC: the login is refused whatever `require_pac` says. A Windows KDC always sends a PAC. Warpgate checks the PAC's server signature with the service key; the KDC and ticket signatures are made with the `krbtgt` key, which a service never has, so the PAC is trusted as far as the keytab is.

A Kerberos login is re-checked on each re-login of an open connection, and on the first request after 5 s without a check: a deleted credential, a locked user or a changed binding stops a live session at its next request. A Basic login is re-checked the same way (the password is verified again, and the lock and the allowed address ranges are applied again), so a changed password or a narrowed address range also reaches a connection that stays busy. A login by ticket is re-checked too (the ticket must still exist and be unexpired, and its user must not be locked or kept out by the address ranges).

**A login that is no longer allowed ends the whole session.** When a re-check finds a definite refusal (the user is locked or no longer allowed from the client address, the ticket expired or was deleted, the password changed, the account or the Kerberos credential is gone or now belongs to someone else), the request that noticed it is refused (401 for Basic and tickets, 403 for Kerberos, with the connection closed), and the session of that login ends: its other connections are closed at once, a new request on any of them is refused, and its open shells are closed on the target, whatever **Shell cleanup > on kill** says (shells that were detached first stay, as after a kill). The audit log has the refused login with the reason (`login no longer allowed, the session ends: ...`) and one `WinRmShellCleanup1` row per shell with trigger `login_revoked`. With several nodes the session ends on every node, through the same close an administrator's kill uses. A lock caused by failed password attempts counts: whoever can make failed attempts against an account's name can end its live sessions, as they can already stop its new logins. A re-check that could not be made (the database did not answer, or the check took too long) is not a refusal: that request gets 503 with `Retry-After`, the next requests on the connection are refused for 5 s without asking again, and nothing ends. The session goes on as soon as a re-check can be made.

## 4. Add targets and credentials

A WinRM target tells Warpgate how to reach one Windows machine's WinRM service and which account to use. In the admin UI choose **Add a target**, kind **WinRM**. Give a role access to the target as for any other target.

The admin API refuses a target that can never work when it is saved (400 with the field name): an empty host, `tls.mode: disabled` with `basic`, or a colon in the user name or domain of a `basic` target.

| Field | Default | Notes |
|---|---|---|
| `host` | empty | Host name or IP of the Windows machine |
| `port` | `5986` | The target's WinRM port (`5985` for a Negotiate target over plain HTTP) |
| `username`, `domain` | `root` (always set it), none | The Windows account, see the user name rule below |
| `auth` | `basic`, empty password | `kind` is `basic`, `negotiate` or `ask_at_connect`, see section 5. `basic` and `negotiate` carry the account's password: inline, or a secret backend reference. Inline values are encrypted at rest only when `WARPGATE_ENCRYPTION_KEY` is set. `ask_at_connect` stores no password at all |
| `tls.mode` | `preferred` | `disabled` selects plain HTTP and works only with `negotiate`. `preferred` and `required` both use TLS |
| `tls.verify` | `true` | Verify the target's certificate chain and name |
| `tls.ca` | none | PEM certificates trusted in addition to the system roots |
| `tls.pinned_sha256` | empty list | Fingerprints of the target's certificate (at most 8), see below |
| `allow_wmi` | off | Let WMI/CIM requests through, see below |

A change of a target applies to the next request of a session that is already open.

The same target as a GitOps resource file (`warpgate config validate`, `plan` and `apply` work with it):

```yaml
apiVersion: warpgate/v1
kind: Target
metadata:
  name: web-01
spec:
  options:
    winrm:
      host: web-01.example.com
      port: 5986
      tls: { mode: required, verify: true }
      username: svc-admin
      domain: example.com
      auth:
        kind: negotiate
        password: secret://vault/kv/winrm#password
        kdc_url: tcp://dc.example.com:88
        spn_host: web-01.example.com
        allow_ntlm_fallback: false
```

### On the Windows target (Basic)

- WinRM needs an HTTPS listener with a certificate valid for the name in `host`.
- Basic must be enabled on the service: `Set-Item WSMan:\localhost\Service\Auth\Basic $true`. It is off by default. Negotiate targets do not need it.
- A local account must be a member of Administrators or Remote Management Users, and remote UAC restrictions (`LocalAccountTokenFilterPolicy`) apply to local accounts other than the built-in Administrator.

### User name rule

Windows Basic accepts `user@domain` for domain accounts and not `DOMAIN\user`. Warpgate builds the Basic user name from `username` and `domain`:

| `username` | `domain` | Sent |
|---|---|---|
| `u` | none | `u` (a local account) |
| `u` | `example.com` | `u@example.com` |
| `EXAMPLE\u` or `u@example.com` | any | unchanged |

Prefer the DNS domain name. A Windows 11 target takes the user name literally with Basic: use the plain local account name and leave `domain` empty; a domain account needs `negotiate` there.

### Verify the target's certificate

With Basic, Warpgate sends the stored account's password on every request. If the TLS connection is not verified, anyone who can intercept it receives that password. Keep `tls.verify` on and trust a self-signed certificate by putting it, or its issuing CA, in `tls.ca`. With verification off Warpgate logs a warning on every connection and the target form shows a red alert.

To pin the certificate instead, press **Check certificate** on the target form. Warpgate completes a TLS handshake without verifying anything, sends no request and no credential, and shows subject, issuer, validity and SHA-256 fingerprint. Compare it with the fingerprint on the server (`openssl x509 -noout -fingerprint -sha256`, or `Get-ChildItem Cert:\LocalMachine\My`), press **Pin this certificate** and save. Only an administrator confirms a pin. At run time only a certificate with a pinned fingerprint is accepted (the chain, the name and `verify` are not consulted). A different certificate is refused with 502 `Could not connect to the target`, a warning with both fingerprints, and the audit event `WinRmCertificateMismatch1`. List two fingerprints (the **Add to pins** button, at most 8) to change a certificate over without an outage. Check certificate needs `TargetsEdit`, is rate limited and can probe any `host:port` Warpgate can reach, so keep that permission with administrators.

### WMI/CIM

WMI/CIM over WS-Man (`Get-CimInstance -ComputerName`, `wmic /node`, `Invoke-CimMethod`) is a different protocol on the same port: it reads the whole machine and starts processes, and Warpgate does not decode it. Every WS-Man request that is not about shells is refused with a SOAP fault by default and audited as `WinRmRequestBlocked1`. With `allow_wmi` (UI: **Allow WMI/CIM requests**) such requests are forwarded and audited one by one as `WinRmNonShellRequestAllowed1`. It is not an allowlist of classes: it allows all WMI, WinRM configuration and eventing. Enable it per target for users you would also give an administrator shell on that host. Listing or reading shells stays refused either way.

## 5. Per-target authentication

`auth.kind` selects how Warpgate authenticates to the target:

| Kind | Warpgate to the target | Use when |
|---|---|---|
| `basic` (default) | HTTP Basic over TLS on every request | The target has an HTTPS listener and Basic enabled |
| `negotiate` with `kdc_url` | Kerberos | Domain targets, the best choice; works over 5986 and over plain 5985 |
| `negotiate` without `kdc_url` | NTLM | A target Kerberos cannot reach; weak on plain HTTP |
| `ask_at_connect` | HTTP Basic over TLS, with a password the user supplies at connect time | Warpgate must not store the Windows password at all, see "Ask at connect" below |

**Servers that only offer plain HTTP (5985).** `basic` and `ask_at_connect` both need an HTTPS listener on the target, because Warpgate never sends a Windows password over plain HTTP. For a domain server that only has the default HTTP listener, use `negotiate` with `kdc_url`, `tls.mode` `disabled` and port `5985`. Nothing on the server changes; Warpgate needs a route to the KDC (TCP 88), and the account name must be written `user@domain.example.com` (not `DOMAIN\user`). The password is stored in Warpgate for as long as the target holds it. `ask_at_connect` with Negotiate is not available yet. This setup does not work when the post-quantum policy requires post-quantum TLS for WinRM targets: Warpgate then switches the target to `tls.mode` `required` and tries TLS on 5985, which an HTTP-only listener cannot answer.

`kdc_url`, `spn_host` and `allow_ntlm_fallback` belong to `negotiate` and sit inside `auth`. (An RDP target's `kdc_url` also makes its connection use Kerberos only and fail when Kerberos does; only a WinRM target can allow the NTLM fallback.)

For `negotiate`:

- `kdc_url` is `tcp://dc.example.com:88`, `udp://...` or a KDC proxy `https://...`. With it, Warpgate offers Kerberos only and fails when Kerberos does, so a wrong `spn_host` or an IP address fails instead of silently using NTLM. A dead KDC fails the connection after 15 s.
- `spn_host` is the host name Kerberos builds `HTTP/<name>` from when it differs from `host` (an IP address, a forwarded port). Warpgate needs a route to the KDC; it does not need the keytab for this leg.
- `allow_ntlm_fallback` lets Negotiate fall back to NTLM when Kerberos fails. It is off because the KDC's error answers are not authenticated: whoever disturbs the KDC traffic could push the connection to NTLM and obtain a crackable or relayable proof of the stored account.
- Over TLS Warpgate sends a channel binding token. Over plain HTTP every message is sealed with the negotiated session key inside Warpgate, so audit and recording are unchanged.
- `tls.mode: disabled` selects plain HTTP and works only with `negotiate`. With `basic` it stays refused, because Basic would send the password unprotected. A target with plain HTTP and no `kdc_url` authenticates with NTLM, which can be captured and guessed offline; the form warns and Warpgate logs a warning per connection.
- Every Negotiate handshake writes the audit event `WinRmTargetAuthentication1` with the mechanism used.

A target problem always reaches the client as 502 `Could not connect to the target`; the cause is in Warpgate's log.

### Ask at connect

With `auth.kind: ask_at_connect` Warpgate stores no password for the target, not in the database, not in a secret backend, not in a file. The user types it (or a password vault command line prints it) when connecting, `Connect-WarpgateSession` ([Connecting](02-connecting.md#targets-that-ask-for-the-windows-password)) hands it to Warpgate over HTTPS, and Warpgate keeps it in memory only and uses it for that user's requests to this target. It stays held after a `Remove-PSSession` (only `Disconnect-WarpgateSession` withdraws it at once). It is wiped when the user's session ends (after Warpgate has closed the session's shells on the target), when the time limit passes, when the user withdraws it, when the target refuses it, or when the node stops.

| Setting | Default | Notes |
|---|---|---|
| `auth.ttl_minutes` | `240` | 1 to 720. Counted from the moment the password was supplied; the session ending wipes it earlier. After it, the next request gets a fault that tells the user to run the wrapper again |
| `auth.protocol` | `basic` | The only value for now: Warpgate authenticates to the target with Basic over TLS |
| `username` | empty | The Windows account. Set it to fix the account for everybody who uses the target (a supplied name must then match, ignoring case, or be left out). Empty: the user names the account when supplying |
| `domain` | none | As for `basic`: `u` plus `domain` is sent as `u@domain`; a name that already has `\` or `@` is unchanged |

The same target as a GitOps resource:

```yaml
spec:
  options:
    winrm:
      host: web-01.example.com
      port: 5986
      tls: { mode: required, verify: true }
      username: ""            # or a fixed account
      auth:
        kind: ask_at_connect
        ttl_minutes: 240
```

The Windows target needs what `basic` needs (HTTPS listener, Basic enabled, an account that may use WinRM, see "On the Windows target (Basic)"). The admin API refuses `tls.mode: disabled` and a colon in `username` or `domain` for this kind, as for `basic`.

**What is checked at supply.** Warpgate sends one WS-Identify with the supplied account to the target (the request `Test-WSMan -Credential` sends: no shell, no command, nothing created). A 401 means the target refused the account or password: the supply fails with `403 target_refused`, nothing is stored and it counts toward the lockout budget below. A 403 means the target will not serve the account: `403 target_denied`, nothing is stored, not counted (it is not a wrong-password guess). A 400 or 500 that carries a SOAP envelope is a WinRM listener's fault, not a refusal of the login, so the credential is stored. Any other answer (a 404, a web page, a proxy error) does not look like a WinRM service: `502 target_not_winrm`, nothing is stored. Three refusals for one user and target in ten minutes pause supplies for that pair for ten minutes. The Windows account has a budget of its own as well (per target and account, case ignored): three refusals of the same account on a target in ten minutes, from any users, pause supplies for that account for ten minutes. The budgets are kept in memory per node. The budget is reserved before the check goes to the target (refunded when the target accepts or when nothing reached it, kept for a refusal and for a check that timed out, since the target may have counted it), so supplies sent at the same moment cannot exceed it; one that finds the budget reserved gets `429 rate_limited` and may try again in a few seconds. Through Warpgate, mistyped passwords cannot lock the Windows account out (when its lockout threshold is above three), whoever supplies them. The budgets are per node: with several nodes, a lockout threshold must leave room for three refusals on each. A good Identify proves the password, not the right to open a shell; the first command shows what else is wrong. If the target cannot be reached, the supply fails with `502` and nothing is stored.

**Limits to know before you turn it on.**

- **One Warpgate node.** A supply on an installation with more than one live node is refused with `409 cluster_mode`, and when a second node appears every held password is wiped (audit reason `cluster`). A supply while the user's session of this target lives on another node is refused with `409 session_on_other_node`. Shared state between nodes would put the password on the database, which is what this mode avoids.
- **Basic over TLS to the target only.** The target must have an HTTPS listener with Basic enabled. Negotiate and Kerberos to the target are not available for this kind. Keep `tls.verify` on or pin the certificate: the password travels to the target on every request. Warpgate refuses to save an ask-at-connect target with `tls.verify` off and no pin (the form field `options.tls.verify` says so), and the client refuses to send a supplied password to such a target in any case.
- **The key is the user and the target.** Two laptops of one user share one password for a target; a second supply replaces the first. Two users never share one.
- **PowerShell messages up to 4 MiB**, as on every WinRM target. The supply body itself is limited to 4 KiB.
- **`Disconnect-PSSession` is refused** and audited (`WinRmRequestBlocked1`); the shell stays attached and `Remove-PSSession` works. Windows PowerShell 5.1 and PowerShell 7.6 both return at once and report the session as `Disconnected` with no error (neither shows any text for the refusal; it is only in the audit), and that session cannot be used again (`Connect-PSSession` ends `Broken`): `Remove-PSSession` it and open a new one. A disconnected shell would outlive the password that could close it.
- **A shell nobody can close.** The shells of a session are closed on the target before the password is wiped, always, whatever the two cleanup settings say. When that cannot happen (the node crashed, the password was already wiped, the user was deleted) the shell is left on the target until Windows' own idle timeout, Warpgate does not retry, and the cleanup row says `impossible` with `cleanup impossible: credential gone`.
- **Memory.** The password lives in a zeroed-on-drop buffer that is never logged, formatted or written to disk. Warpgate does not lock the pages: a swap file or a core dump of the process can contain it while it is held, and so can the copies the TLS library and the kernel make for the Basic header. Disable core dumps and encrypt swap on the host if that matters to you.
- **Rate limits.** 10 supplies per user and target per minute, a 4 KiB body, 256 passwords per node.

**Kill-switch.** `winrm.ask_at_connect_enabled: false` in `warpgate.yaml` (default `true`) turns the mode off for the whole installation without touching any target: supplies are refused with `403 disabled`, a request for a held password gets a fault that says so, and a held password stops being sent within a second and is wiped within about a second (audit reason `disabled`; the wipe of a password that a session cleanup still holds is reported as pending until that cleanup is done). Looking (`GET`) and withdrawing (`DELETE`) still work.

**What is audited.** Never the password, its length or a hash of it. `WinRmCredentialSupplied1` (user, target, account, expiry, replaced, client address; written before the password is stored: if the audit log cannot take it, the supply fails with 503), `WinRmCredentialUsed1` (a summary every ten minutes and at the wipe: requests, upstream connections, refusals), `WinRmCredentialWiped1` (says `wipe pending` with `pending=true` instead of `wiped` while a cleanup of the session's shells still holds the password; the reason: `session_end`, `kill`, `stop`, `ttl`, `explicit`, `target_refused`, `cluster`, `disabled`, `unclaimed`), `WinRmCredentialRefused1` (a supply the target refused, or a request it refused), and `WinRmShellCleanup1` with `outcome impossible`. A refused `Disconnect` is a `WinRmRequestBlocked1`. The recording and the command audit work as for every WinRM target and never contain the password.

## 6. Check it

1. Connect from a client as described in [Connecting](02-connecting.md).
2. In the admin UI, **Sessions** lists one WinRM session per client run with its recording, and the **Log viewer** (search `WinRm`) shows the audit events.

Ports to open: 5986/tcp (and 5985/tcp when `http_listen` is set) from clients to Warpgate; 5986/tcp or 5985/tcp from Warpgate to the targets, and the KDC (88) for Kerberos targets. Restrict the targets' own WinRM firewall rules to Warpgate if all remote management should go through it.
