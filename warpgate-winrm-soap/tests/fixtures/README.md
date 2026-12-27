`lab_*.xml`: envelopes captured through a gateway from Windows Server 2022 and Windows 11 clients (winrs, PowerShell 5.1 and 7, pywinrm, pypsrp) as decrypted bodies; hosts, accounts and addresses are replaced with example values. `lab_target_*` are target answers seen directly, including a Keepalive document followed by the answer in one body (two documents, not parseable by `parse_envelope`).

`lab_ps7_target_keepalive_resp.xml` is a single Keepalive document of a Windows target (the one the first part of `lab_target_receive_keepalive_then_answer_resp.xml` is too).
