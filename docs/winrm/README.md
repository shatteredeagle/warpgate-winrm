# WinRM

Warpgate proxies Windows Remote Management (WinRM, WS-Management): PowerShell remoting, `winrs`, pywinrm, pypsrp and Ansible connect to Warpgate, which authenticates the user, applies the usual target authorization, credential policy and approvals, and relays the traffic to the Windows target while writing audit events and a recording.

| Page | For |
|---|---|
| [Admin setup](01-admin-setup.md) | Enabling the listener, Active Directory account and keytab, users, targets and authentication modes |
| [Connecting](02-connecting.md) | Client commands for PowerShell, winrs, pywinrm, pypsrp and Ansible, and how a client names its target |
| [Operations and limits](03-operations-and-limits.md) | Audit and recording, limits, session lifetime, what is refused and why, troubleshooting |
| [Tested configurations](04-tested-configurations.md) | Appendix: which clients and targets have been tested |
