import {
    type ConnectionOptions,
    makeCommonSelectorUsername,
    protocolHost,
    protocolPortString,
} from './protocols'

// The snippets verify the listener's certificate by default. The `selfSigned`
// variants switch the checks off for a listener that still has a self-signed
// certificate: they send the user's Warpgate password to whoever answers, so
// they are for a lab only.
//
// A Basic login names the target in the username (`user:target`) or in the
// URL path (`/<target>/wsman`). A Kerberos login names no target in the
// credentials, so its snippets always put the target in the URL path.

const KERBEROS_PLACEHOLDER_USER = 'DOMAIN\\username'

export function makeWinRmBaseUrl(opt: ConnectionOptions): string {
    return `https://${protocolHost(opt, 'winrm')}:${protocolPortString(opt, 'winrm')}`
}

export function makeWinRmConnectionUri(opt: ConnectionOptions): string {
    const base = makeWinRmBaseUrl(opt)
    if (opt.ticketSecret) {
        return `${base}/wsman`
    }
    return `${base}/${encodeURIComponent(opt.targetName ?? 'target')}/wsman`
}

export function makeWinRmPlainUsername(opt: ConnectionOptions): string {
    if (opt.ticketSecret) {
        return `ticket-${opt.ticketSecret}`
    }
    return opt.username ?? 'username'
}

function makeWinRmPath(opt: ConnectionOptions): string {
    return `${encodeURIComponent(opt.targetName ?? 'target')}/wsman`
}

function powershellQuote(value: string): string {
    return `'${value.replaceAll("'", "''")}'`
}

function powershellSessionOption(selfSigned: boolean): {
    declaration: string
    argument: string
} {
    return selfSigned
        ? {
              declaration:
                  '$so = New-PSSessionOption -SkipCACheck -SkipCNCheck\n',
              argument: ' -SessionOption $so',
          }
        : { declaration: '', argument: '' }
}

export function makeExamplePowerShellSession(
    opt: ConnectionOptions,
    selfSigned = false,
): string {
    const username = makeCommonSelectorUsername(opt)
    const so = powershellSessionOption(selfSigned)
    return `$cred = Get-Credential -UserName ${powershellQuote(username)}
${so.declaration}$s = New-PSSession -ComputerName ${protocolHost(opt, 'winrm')} -Port ${protocolPortString(opt, 'winrm')} -UseSSL -Authentication Basic -Credential $cred${so.argument}
Enter-PSSession $s`
}

export function makeExamplePowerShellUriSession(
    opt: ConnectionOptions,
    selfSigned = false,
): string {
    const username = makeWinRmPlainUsername(opt)
    const so = powershellSessionOption(selfSigned)
    return `$cred = Get-Credential -UserName ${powershellQuote(username)}
${so.declaration}Enter-PSSession -ConnectionUri ${powershellQuote(makeWinRmConnectionUri(opt))} -Authentication Basic -Credential $cred${so.argument}`
}

export function makeExamplePowerShellKerberosSession(
    opt: ConnectionOptions,
    selfSigned = false,
): string {
    const so = powershellSessionOption(selfSigned)
    return `$cred = Get-Credential -UserName ${powershellQuote(KERBEROS_PLACEHOLDER_USER)}
${so.declaration}Enter-PSSession -ConnectionUri ${powershellQuote(makeWinRmConnectionUri(opt))} -Authentication Kerberos -Credential $cred${so.argument}`
}

export function makeExamplePowerShellKerberosCommand(
    opt: ConnectionOptions,
    selfSigned = false,
): string {
    const so = powershellSessionOption(selfSigned)
    return `$cred = Get-Credential -UserName ${powershellQuote(KERBEROS_PLACEHOLDER_USER)}
${so.declaration}Invoke-Command -ConnectionUri ${powershellQuote(makeWinRmConnectionUri(opt))} -Authentication Kerberos -Credential $cred${so.argument} -ScriptBlock { hostname }`
}

// winrs always negotiates, so it cannot log in with Basic.
export function makeExampleWinrsCommand(opt: ConnectionOptions): string {
    return `winrs -ssl -r:${makeWinRmConnectionUri(opt)} -u:${KERBEROS_PLACEHOLDER_USER} -p:<password> hostname`
}

export function makeAnsibleInventory(
    opt: ConnectionOptions,
    selfSigned = false,
): string {
    return `[warpgate_windows]
${opt.targetName ?? 'target'} ansible_host=${protocolHost(opt, 'winrm')}

[warpgate_windows:vars]
ansible_user=${makeCommonSelectorUsername(opt)}
ansible_password=<password>
ansible_connection=winrm
ansible_winrm_transport=basic
ansible_port=${protocolPortString(opt, 'winrm')}
ansible_winrm_scheme=https
ansible_winrm_server_cert_validation=${selfSigned ? 'ignore' : 'validate'}
`
}

export function makeAnsibleKerberosInventory(
    opt: ConnectionOptions,
    selfSigned = false,
): string {
    return `[warpgate_windows]
${opt.targetName ?? 'target'} ansible_host=${protocolHost(opt, 'winrm')}

[warpgate_windows:vars]
ansible_connection=winrm
ansible_winrm_transport=kerberos
ansible_winrm_kinit_mode=manual
ansible_port=${protocolPortString(opt, 'winrm')}
ansible_winrm_scheme=https
ansible_winrm_path=/${makeWinRmPath(opt)}
ansible_winrm_server_cert_validation=${selfSigned ? 'ignore' : 'validate'}
`
}

export function makePywinrmSnippet(
    opt: ConnectionOptions,
    selfSigned = false,
): string {
    return `import winrm

session = winrm.Session(
    ${JSON.stringify(`${makeWinRmBaseUrl(opt)}/wsman`)},
    auth=(${JSON.stringify(makeCommonSelectorUsername(opt))}, "<password>"),
    transport="basic",
    server_cert_validation="${selfSigned ? 'ignore' : 'validate'}",
)
result = session.run_cmd("ipconfig", ["/all"])
print(result.status_code, result.std_out.decode())
`
}

// Session() drops any URL path other than /wsman, so Protocol() carries the
// target. Run `kinit` first.
export function makePywinrmKerberosSnippet(
    opt: ConnectionOptions,
    selfSigned = false,
): string {
    return `from winrm.protocol import Protocol

p = Protocol(
    endpoint=${JSON.stringify(makeWinRmConnectionUri(opt))},
    transport="kerberos",
    username=None,
    password=None,
    server_cert_validation="${selfSigned ? 'ignore' : 'validate'}",
)
shell = p.open_shell()
command = p.run_command(shell, "hostname")
print(p.get_command_output(shell, command))
p.cleanup_command(shell, command)
p.close_shell(shell)
`
}

export function makePypsrpSnippet(
    opt: ConnectionOptions,
    selfSigned = false,
): string {
    return `from pypsrp.client import Client

client = Client(
    ${JSON.stringify(protocolHost(opt, 'winrm'))},
    port=${protocolPortString(opt, 'winrm')},
    ssl=True,
    auth="basic",
    username=${JSON.stringify(makeCommonSelectorUsername(opt))},
    password="<password>",
    cert_validation=${selfSigned ? 'False' : 'True'},
)
output, streams, had_errors = client.execute_ps("hostname")
print(output)
`
}

// Run `kinit` first. The service name must be HTTP: pypsrp's default (WSMAN)
// asks the KDC for a ticket that Warpgate's keytab does not have.
export function makePypsrpKerberosSnippet(
    opt: ConnectionOptions,
    selfSigned = false,
): string {
    return `from pypsrp.powershell import PowerShell, RunspacePool
from pypsrp.wsman import WSMan

with WSMan(
    ${JSON.stringify(protocolHost(opt, 'winrm'))},
    port=${protocolPortString(opt, 'winrm')},
    ssl=True,
    path=${JSON.stringify(makeWinRmPath(opt))},
    auth="kerberos",
    negotiate_service="HTTP",
    cert_validation=${selfSigned ? 'False' : 'True'},
) as wsman, RunspacePool(wsman) as pool:
    ps = PowerShell(pool)
    ps.add_script("hostname")
    print(ps.invoke())
`
}
