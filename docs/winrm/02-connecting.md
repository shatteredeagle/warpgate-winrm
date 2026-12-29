# WinRM: connecting

This page is for the people who use a WinRM target through Warpgate. The examples use `warpgate.example.com` with a certificate the client trusts, the Warpgate user `alice` and a target named `web-01`. Use the host name your administrator gives you, not an IP address.

## Choosing the target

The target is not part of a WinRM host name, so the client says which target it wants in one of these ways.

| Form | Works with | Example |
|---|---|---|
| In the user name: `user:target` or `user#target` | Basic | user `alice:web-01`, your Warpgate password |
| In the URL path `/<target>/wsman` | Basic, Kerberos, Negotiate | `https://warpgate.example.com:5986/web-01/wsman` with user `alice` |
| A Warpgate ticket: `ticket-<secret>` as user name or as password | Basic | the target is implied when the ticket is for one target |

A target that asks for the Windows password at connect time needs one extra step first: [supply it](#targets-that-ask-for-the-windows-password) with `Connect-WarpgateSession`, then connect in one of the ways above (the wrapper does the second part too).

Kerberos and Negotiate have no user name to carry the target, because the ticket identifies the user, so they always select the target through the URL path. In PowerShell that is `-ApplicationName web-01/wsman` with `-ComputerName`, or `-ConnectionUri`. A request that names no target (`/wsman`) is answered with 403.

With `user:target:password` forms the password may contain colons; the target name may not. A password that starts with `ticket-` and goes on with a colon (`user:ticket-prod:pw`) is the target `ticket-prod` and the password `pw`. One that has no colon after the prefix (`user:ticket-abc` with the target in the path or in `user#target`) is tried as a ticket first and, when no ticket matches, as a password (the miss is then not counted as a failed ticket login). A ticket login is checked again like a password login: when the ticket has expired or been deleted, or its user is locked or outside the allowed address ranges, the connection is refused at its next request.

Warpgate's answer to a failed target selection is deliberately the same in every case: 403 for an unknown target, a target that is not a WinRM target and a target you may not use. Windows prints `The WinRM client received an HTTP status code of 403 from the remote WS-Management service.` Ask your administrator, who can tell the cases apart in the audit log.

## Which listener

| Listener | Port | Accepts |
|---|---|---|
| HTTPS | 5986 | Basic, Negotiate, Kerberos |
| HTTP | 5985 | Negotiate and Kerberos only, with message encryption. Basic is refused |

Your administrator tells you which are on.

## Windows PowerShell 5.1 and PowerShell 7

If Warpgate runs on the machine you connect from (a lab, a tunnel), `localhost` and `127.0.0.1` both work when `winrm.listen_also` has `[::1]` (see [Admin setup](01-admin-setup.md#1-enable-the-listener)). Without it, `localhost` makes every new connection wait about 21 s, because Windows tries `::1` first and nothing answers there: enable `listen_also` or use `127.0.0.1`. When Warpgate runs inside WSL2 in mirrored networking mode, Windows cannot reach a listener on `[::1]` (the connection attempts are dropped), so `listen_also` does not help there: use `127.0.0.1` as the host name.

Kerberos from a domain-joined machine, with the name that carries the service principal:

```powershell
$cred = Get-Credential        # EXAMPLE\alice
Invoke-Command -ConnectionUri https://warpgate.example.com:5986/web-01/wsman `
   -Authentication Kerberos -Credential $cred -ScriptBlock { hostname; whoami }

# or with a session, over the plain listener
$s = New-PSSession -ComputerName warpgate.example.com -Port 5985 `
        -ApplicationName web-01/wsman -Authentication Kerberos -Credential $cred
Invoke-Command -Session $s -ScriptBlock { Get-Date }
Remove-PSSession $s
```

Without `-Credential`, `-Authentication Kerberos` uses the ticket of your logon session. `Test-WSMan` works the same way (`-ApplicationName web-01/wsman -Authentication Negotiate`).

Basic over HTTPS, with your Warpgate password, the target in the user name:

```powershell
$cred = Get-Credential        # user: alice:web-01, password: your Warpgate password
$s = New-PSSession -ComputerName warpgate.example.com -Port 5986 -UseSSL `
        -Authentication Basic -Credential $cred
Enter-PSSession -Session $s
```

or with the target in the path and the plain user name:

```powershell
$cred = Get-Credential        # user: alice
Invoke-Command -ConnectionUri https://warpgate.example.com:5986/web-01/wsman `
   -Authentication Basic -Credential $cred -ScriptBlock { whoami }
```

If the certificate of the Warpgate listener is not trusted, `New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck` gets you in, but do that only in a lab: the connection carries your password.

Rules that come from the Windows client, not from Warpgate:

- **Use the DNS name that has the service principal.** Connecting by IP address or by an unqualified name makes the client fail locally (`Kerberos authentication cannot be used when the destination is an IP address`, or `0x8009030e`) or fall back to NTLM, which Warpgate refuses. A short name is not turned into the FQDN for Kerberos.
- **Negotiate with your logon credentials over plain HTTP is refused by Windows 11 itself**: `Default credentials with Negotiate over HTTP can be used only if the target machine is part of the TrustedHosts list ...`. Use `-Authentication Kerberos`, explicit credentials, the HTTPS listener, or an administrator adds the host to `TrustedHosts` on your machine. `TrustedHosts` does not make NTLM work with Warpgate.
- Windows 11 24H2 asks for the service name `HOST/<name>` instead of `HTTP/<name>` (`winrm set winrm/config/client '@{spn_prefix="HTTP"}'` changes that per machine). The administrator registers both, so you need to do nothing.
- Keep the clocks of your machine, the KDC and Warpgate within the Kerberos tolerance (5 minutes in AD).

## winrs

`winrs` has no Basic option: it uses Negotiate. It works against both listeners with Kerberos.

```
winrs -r:http://warpgate.example.com:5985/web-01/wsman -u:EXAMPLE\alice -p:<password> hostname
winrs -ssl -r:https://warpgate.example.com:5986/web-01/wsman hostname
```

`winrs -ssl` has no switch to skip certificate checks: the listener's certificate must name the host you typed and be issued by a CA your machine trusts.

## pywinrm

```python
import winrm
from winrm.protocol import Protocol

# Basic over HTTPS, target in the user name
s = winrm.Session("https://warpgate.example.com:5986/wsman",
                  auth=("alice:web-01", "<warpgate password>"), transport="basic")
print(s.run_cmd("hostname").std_out)

# Kerberos (after kinit alice@EXAMPLE.COM, with pykerberos installed): the target in the path.
# winrm.Session drops any path other than /wsman, so use Protocol.
p = Protocol(endpoint="https://warpgate.example.com:5986/web-01/wsman",
             transport="kerberos", username=None, password=None)
shell = p.open_shell(); cmd = p.run_command(shell, "hostname")
print(p.get_command_output(shell, cmd)); p.cleanup_command(shell, cmd); p.close_shell(shell)
```

For Kerberos, the client needs a working `krb5.conf`, a ticket and the DNS name that has the service principal. If that name is not in DNS for the client, set `dns_canonicalize_hostname = false` in `[libdefaults]`, otherwise the library canonicalises the name and fails with `Server not found in Kerberos database`.

## pypsrp

```python
from pypsrp.client import Client
from pypsrp.wsman import WSMan
from pypsrp.powershell import PowerShell, RunspacePool

# Basic
c = Client("warpgate.example.com", port=5986, ssl=True, auth="basic",
           username="alice", password="<warpgate password>", path="web-01/wsman")
out, streams, had_errors = c.execute_ps("hostname")

# Kerberos: needs the gssapi package. negotiate_service must be HTTP (the default, WSMAN, asks for WSMAN/<host>)
with WSMan("warpgate.example.com", port=5985, ssl=False, path="web-01/wsman",
           auth="kerberos", negotiate_service="HTTP", username=None, password=None) as w, \
        RunspacePool(w) as pool:
    ps = PowerShell(pool); ps.add_script("$env:COMPUTERNAME"); print(ps.invoke())
```

`auth="negotiate"` works the same. The `path` has no leading slash. Over HTTPS use `port=5986, ssl=True`. Without the `gssapi` package pyspnego offers only NTLM, which Warpgate refuses.

## Ansible

```yaml
# Basic over HTTPS
ansible_connection: winrm
ansible_host: warpgate.example.com
ansible_port: 5986
ansible_winrm_scheme: https
ansible_winrm_transport: basic
ansible_user: "alice:web-01"
ansible_password: "<warpgate password>"
ansible_winrm_server_cert_validation: validate

# Kerberos: run kinit first, and select the target in the path
# ansible_winrm_transport: kerberos
# ansible_winrm_kinit_mode: manual
# ansible_winrm_path: /web-01/wsman
```

With Basic you may also use `ansible_user: alice` and `ansible_winrm_path: /web-01/wsman`. The `psrp` connection plugin is built on pypsrp and behaves like the pypsrp example.

## Targets that ask for the Windows password

Some targets do not have a Windows password stored in Warpgate (the administrator chose **Ask at connect**). You give Warpgate the password when you connect; Warpgate keeps it in memory for your session and wipes it when the session ends. A plain client gets a fault that tells you to supply it first (see "What you see" below).

`Connect-WarpgateSession.ps1` in this directory does both steps: it supplies the password and returns a normal `PSSession`. It runs in Windows PowerShell 5.1 and in PowerShell 7. Load it once per window:

```powershell
. .\Connect-WarpgateSession.ps1
```

Type both passwords (the Warpgate login first, then the Windows account; the prompts show no text):

```powershell
$s = Connect-WarpgateSession -Target web-01 -Server warpgate.example.com -TargetUserName 'adm-alice@corp.example.com'
Enter-PSSession $s
Invoke-Command -Session $s -ScriptBlock { hostname; whoami }
Disconnect-WarpgateSession $s      # Remove-PSSession, then the password is wiped
```

`Remove-PSSession` alone closes the shell but does not withdraw the password: `Get-WarpgateCredentialStatus` still says it is held, until you run `Disconnect-WarpgateSession -Target web-01 -Server warpgate.example.com`, your session ends on Warpgate, or the time limit passes. `Disconnect-WarpgateSession $s` does both, in that order (the shell is closed while Warpgate can still use the password).

With the logins in variables (a script that already has the Warpgate login), and the Windows password from a password vault command line. The script block may return a `SecureString` or a string; only its first output item is used and a trailing line break is dropped:

```powershell
$wg = Get-Credential -UserName alice -Message 'Warpgate login'
$s = Connect-WarpgateSession -Target web-01 -Server warpgate.example.com -WarpgateCredential $wg `
        -TargetUserName 'adm-alice@corp.example.com' `
        -TargetPasswordScript { vault-cli get 'adm-alice' }
```

Name a domain account as `user@domain.example.com` (or the plain name for a local account): Windows refuses `DOMAIN\user` with Basic (measured on Windows Server 2022: 401 for `EXAMPLE\user`, 200 for `user@example.test` and for the bare name on a domain controller). If the target fixes the Windows account, leave `-TargetUserName` out. Use `-TargetCredential` instead of the prompt when you hold the account as a `PSCredential`. `-Port` changes the HTTPS port (5986), `-SkipCertificateCheck` accepts a self-signed Warpgate certificate (labs only: both your passwords travel). The supply never uses the plain HTTP listener: Warpgate refuses it there.

`Get-WarpgateCredentialStatus -Target web-01 -Server warpgate.example.com` tells you whether Warpgate holds a password for you and this target, as which account and until when. It never shows the password. `Disconnect-WarpgateSession -Target web-01 -Server warpgate.example.com` withdraws a password without a session.

What the wrapper does: it `PUT`s `https://<server>:5986/<target>/warpgate/credential` with your Warpgate login as Basic and the body `{"username": "...", "password": "..."}`, then opens `New-PSSession -ComputerName <server> -Port 5986 -UseSSL -Authentication Basic -ApplicationName <target>/wsman` with your Warpgate login. If opening the session fails after the password was accepted, it withdraws the password again. It never writes a password to a file, the transcript, the verbose or debug stream or an error record. It cannot wipe what PowerShell, .NET and the operating system copied before it got the value (a plain string from your own script, the buffers of the TLS library): close the window on a shared machine. Details are in the comment-based help (`Get-Help Connect-WarpgateSession -Full`).

Other clients: do the supply yourself, then connect as in the sections above (target in the path or in the user name):

```
curl -sS -X PUT -u alice https://warpgate.example.com:5986/web-01/warpgate/credential \
     -H 'Content-Type: application/json' -d @body.json
```

where `body.json` holds `{"username": "adm-alice@corp.example.com", "password": "..."}` (a file is safer than the command line; delete it afterwards). `GET` and `DELETE` on the same address look at and withdraw the password.

### What you see

The wrapper prints Warpgate's own message, with the HTTP status and the code:

| Message (shortened) | Code, status | What to do |
|---|---|---|
| The target refused the account or password. | `target_refused` 403 | Check the account and password. Nothing was stored. Three of these in ten minutes pause you for ten minutes (`blocked_after_refusals` 429) so the Windows account is not locked out |
| The Warpgate login was not accepted | `login_failed` 401 | Your Warpgate user name or password is wrong |
| This user may not use this target, or there is no such target. | `target_not_allowed` 403 | Wrong target name, or you have no access. Ask your administrator |
| This target does not ask for a password at connect time | `not_ask_at_connect` 404 | Connect with a plain client, there is nothing to supply |
| The Windows password must only travel over TLS | `tls_required` 403 | Use port 5986 |
| An administrator turned off credentials supplied at connect time | `disabled` 403 | Ask your administrator |
| Ask-at-connect needs a single Warpgate node | `cluster_mode` 409 | Ask your administrator |
| A session of this user and target is open on another Warpgate node | `session_on_other_node` 409 | End that session or connect to the other node |
| A credential for another account is held for this target | `account_conflict` 409 | Run `Disconnect-WarpgateSession -Target <name>` first, or wait for it to end |
| This target fixes the Windows account, and the name supplied is another one | `account_mismatch` 403 | Leave `-TargetUserName` out or use the fixed account |
| This target does not fix the Windows account | `account_required` 400 | Give `-TargetUserName` |
| Too many supplies for this target in a minute | `rate_limited` 429 | Wait a moment |
| The target would not serve the account (403) | `target_denied` 403 | Nothing was stored; check that the account may use WinRM on the target |
| The target did not answer like a WinRM service | `target_not_winrm` 502 | Nothing was stored; tell your administrator |
| Warpgate could not reach the target to check the password | `target_unreachable` 502 | Nothing was stored; tell your administrator |
| This session was just ended | `session_ended` 503 | Wait a few seconds (after an administrator ended your session it takes about a minute) |
| Could not reach Warpgate at host:port | no answer | Wrong host or port, the certificate is not trusted (use `-SkipCertificateCheck` in a lab), or Warpgate is down |

Once you have a session, these appear as the error of your command or of `Enter-PSSession` (a WS-Man fault, so PowerShell prints the text):

- `Warpgate: no Windows credential is held for target "web-01" on this server. Run Connect-WarpgateSession -Target web-01 and try again.` You did not supply one, or it was wiped when your session ended.
- `Warpgate: the credential for target "web-01" expired or was withdrawn. Run Connect-WarpgateSession ...` The time limit passed, or someone withdrew it. Open a new session after supplying again; the old session cannot continue.
- `Warpgate: the target refused the supplied credential for "web-01", it was wiped. Supply it again ...` The Windows password changed or the account was disabled while you worked.
- `Warpgate: this target does not keep your credential, so Disconnect-PSSession is not available. Use Remove-PSSession ...` Disconnect is refused on these targets. Neither Windows PowerShell 5.1 nor PowerShell 7.6 shows this text (other 7.x builds are untested): `Disconnect-PSSession` returns at once without an error and the session shows `Disconnected`, although nothing was disconnected and the shell is still open on the target. The shell is not disconnected, so do not use `Connect-PSSession` on that session (it ends `Broken`): `Remove-PSSession` closes it, and `Connect-WarpgateSession` opens a new one. The refusal is only in the audit log (`WinRmRequestBlocked1`).
- `Warpgate: an administrator turned off credentials supplied at connect time ...`

These faults are HTTP 500 on purpose: a 401 would make PowerShell ask for credentials again and report "Access is denied" instead of the text.

## When a client does not work

The common causes and their symptoms are in [Operations and limits](03-operations-and-limits.md#troubleshooting-by-symptom). Warpgate refuses NTLM from clients, so a client that can only do NTLM (a machine outside the domain, a connection by IP address) must use Basic over HTTPS.
