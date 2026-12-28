<#
.SYNOPSIS
    Hands your Windows password to Warpgate for one WinRM target and opens a PSSession through it.

.DESCRIPTION
    For WinRM targets whose authentication is "Ask at connect". Warpgate stores no password for such a target:
    you supply it when you connect, Warpgate keeps it in memory only, uses it for your session and wipes it when
    the session ends, when its time limit passes, or when you call Disconnect-WarpgateSession. Remove-PSSession
    alone closes the shell but leaves the password held (Get-WarpgateCredentialStatus still says so) until one of
    those happens.

    Works in Windows PowerShell 5.1 and PowerShell 7. Dot-source the file once per PowerShell window:

        . .\Connect-WarpgateSession.ps1

    That defines three commands:

        Connect-WarpgateSession      supplies the password and returns a normal PSSession
        Disconnect-WarpgateSession   removes the PSSession, then makes Warpgate forget the password (Remove-PSSession alone does not)
        Get-WarpgateCredentialStatus asks whether Warpgate holds a password for you and the target (never the value)

    What the script does with the password, honestly:
      * It reads it as a SecureString (Get-Credential), or takes it from your -TargetPasswordScript.
      * It copies it character by character into a byte array that holds the JSON body, sends that over HTTPS and
        clears the array and every character buffer it made right after the request.
      * It never writes it to a file, the verbose or debug stream, an error record or the transcript.
      * It cannot wipe: strings that PowerShell, .NET, the TLS stack or your own script made before this script got
        the value (a plain string returned by -TargetPasswordScript, anything typed on the command line, the
        buffers of the operating system). A plain string returned by -TargetPasswordScript is overwritten in place
        as far as .NET allows (so return a fresh string, not a variable you still need; a literal is left alone),
        but copies the runtime already made of it (the output pipeline, the child process
        pipe, memory the garbage collector moved) stay until the memory is reused. The Warpgate password (not the
        Windows one) is also turned into a Basic header string, which stays until the garbage collector frees it.
      * Close the PowerShell window when you are done on a shared machine.

    Warpgate needs the HTTPS WinRM listener (port 5986 by default). The password never travels over plain HTTP:
    Warpgate refuses it on the plain listener.

.PARAMETER Target
    The Warpgate target name.

.PARAMETER Server
    The host name of Warpgate (the name on its certificate). Default: localhost.
    Windows resolves localhost to ::1 first. If Warpgate listens only on 127.0.0.1,
    every new connection waits about 21 s before it falls back to IPv4. Set
    winrm.listen_also: ['[::1]:<port>'] in the Warpgate config (unattended-setup
    --listen-address 127.0.0.1 does) or pass -Server 127.0.0.1.

.PARAMETER Port
    The HTTPS WinRM port of Warpgate. Default: 5986.

.PARAMETER WarpgateCredential
    Your Warpgate user name and password. Prompted with Get-Credential when omitted.

.PARAMETER TargetCredential
    The Windows account and password for the target. Prompted with Get-Credential when neither this nor
    -TargetPasswordScript is given. Leave the user name out of the prompt only if the target fixes the account.

.PARAMETER TargetPasswordScript
    A script block that returns the Windows password (a SecureString or a string), for a password vault command
    line. Only the first output item is used; a trailing line break is dropped.

.PARAMETER TargetUserName
    The Windows account, as user@domain.example.com for a domain account or the plain name for a local one (Windows refuses DOMAIN\user with Basic). Used with -TargetPasswordScript, and as the suggested name
    in the Get-Credential prompt. Omit it when the target fixes the account.

.PARAMETER SkipCertificateCheck
    Accept the Warpgate certificate even when it is self-signed or its name does not match. For labs only: the
    connection carries your passwords. Applies to the supply request and to the PSSession.

.EXAMPLE
    # Type the passwords
    . .\Connect-WarpgateSession.ps1
    $s = Connect-WarpgateSession -Target web-01 -Server warpgate.example.com -TargetUserName 'adm-alice@corp.example.com'
    Enter-PSSession $s
    Invoke-Command -Session $s -ScriptBlock { hostname; whoami }
    Disconnect-WarpgateSession $s

.EXAMPLE
    # The Windows password comes from a password vault command line
    $wg = Get-Credential -UserName alice -Message 'Warpgate login'
    $s = Connect-WarpgateSession -Target web-01 -Server warpgate.example.com -WarpgateCredential $wg `
            -TargetUserName 'adm-alice@corp.example.com' `
            -TargetPasswordScript { vault-cli get 'adm-alice' }

.EXAMPLE
    # A lab with a self-signed certificate
    $s = Connect-WarpgateSession -Target dc-01 -Server localhost -Port 15986 -SkipCertificateCheck

.EXAMPLE
    Get-WarpgateCredentialStatus -Target web-01 -Server warpgate.example.com
#>

# Each function sets strict mode for itself; nothing is set in the scope this file is dot-sourced into.

# Accepts any certificate. Set on one request only (HttpWebRequest.ServerCertificateValidationCallback), as a
# compiled delegate because a script block cannot run on the thread the TLS stack calls it on.
function Initialize-WarpgateCertificateAccept {
    Set-StrictMode -Version 2.0
    if (-not ('WarpgateCertificateAccept' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class WarpgateCertificateAccept {
    public static readonly RemoteCertificateValidationCallback Any =
        delegate (object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) { return true; };
}
'@
    }
}

# The characters of a SecureString appended to a char buffer. The BSTR is read one character at a time so no
# .NET string of the password exists; the BSTR is zeroed and freed in the finally.
function Add-WarpgateSecureChars {
    param([System.Collections.Generic.List[char]]$Buffer, [securestring]$Secure, [switch]$JsonEscape)
    Set-StrictMode -Version 2.0
    $bstr = [IntPtr]::Zero
    try {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
        for ($i = 0; $i -lt $Secure.Length; $i++) {
            $c = [char][System.Runtime.InteropServices.Marshal]::ReadInt16($bstr, 2 * $i)
            if ($JsonEscape) {
                if ($c -eq [char]'"' -or $c -eq [char]'\') { $Buffer.Add([char]'\'); $Buffer.Add($c) }
                elseif ([int]$c -lt 32) {
                    foreach ($h in ('\u{0:x4}' -f [int]$c).ToCharArray()) { $Buffer.Add($h) }
                }
                else { $Buffer.Add($c) }
            }
            else { $Buffer.Add($c) }
        }
    }
    finally {
        if ($bstr -ne [IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
}

function Add-WarpgateText {
    param([System.Collections.Generic.List[char]]$Buffer, [string]$Text, [switch]$JsonEscape)
    Set-StrictMode -Version 2.0
    foreach ($c in $Text.ToCharArray()) {
        if ($JsonEscape -and ($c -eq [char]'"' -or $c -eq [char]'\')) { $Buffer.Add([char]'\') }
        if ($JsonEscape -and [int]$c -lt 32) {
            foreach ($h in ('\u{0:x4}' -f [int]$c).ToCharArray()) { $Buffer.Add($h) }
        }
        else { $Buffer.Add($c) }
    }
}

# Overwrites a .NET string in place (best effort: the runtime may hold other copies) and returns nothing.
function Clear-WarpgateString {
    param([string]$Text)
    Set-StrictMode -Version 2.0
    if ([string]::IsNullOrEmpty($Text)) { return }
    # a string that is also in the intern table may be a literal of someone's script: leave it
    if ($null -ne [string]::IsInterned($Text)) { return }
    $handle = $null
    try {
        $handle = [System.Runtime.InteropServices.GCHandle]::Alloc($Text, [System.Runtime.InteropServices.GCHandleType]::Pinned)
        $address = $handle.AddrOfPinnedObject()
        for ($i = 0; $i -lt $Text.Length; $i++) { [System.Runtime.InteropServices.Marshal]::WriteInt16($address, 2 * $i, 0) }
    }
    catch { }
    finally { if ($handle -and $handle.IsAllocated) { $handle.Free() } }
}

function ConvertTo-WarpgateSecureString {
    param([string]$Text)
    Set-StrictMode -Version 2.0
    $secure = New-Object System.Security.SecureString
    foreach ($c in $Text.ToCharArray()) { $secure.AppendChar($c) }
    $secure.MakeReadOnly()
    return $secure
}

function Get-WarpgateBasicHeader {
    param([pscredential]$Credential)
    Set-StrictMode -Version 2.0
    $buffer = New-Object 'System.Collections.Generic.List[char]'
    $bytes = $null
    $chars = $null
    try {
        Add-WarpgateText -Buffer $buffer -Text $Credential.UserName
        $buffer.Add([char]':')
        Add-WarpgateSecureChars -Buffer $buffer -Secure $Credential.Password
        $chars = $buffer.ToArray()
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($chars)
        return 'Basic ' + [Convert]::ToBase64String($bytes)
    }
    finally {
        $buffer.Clear()
        if ($chars) { [Array]::Clear($chars, 0, $chars.Length) }
        if ($bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    }
}

# One request to the supply route. Returns [pscustomobject]@{ Status; Json; Text }; Status 0 = no answer.
function Invoke-WarpgateCredentialRequest {
    param(
        [Parameter(Mandatory)][ValidateSet('PUT', 'GET', 'DELETE')][string]$Method,
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Server,
        [Parameter(Mandatory)][int]$Port,
        [Parameter(Mandatory)][pscredential]$WarpgateCredential,
        [byte[]]$Body,
        [switch]$SkipCertificateCheck
    )
    Set-StrictMode -Version 2.0
    $uri = 'https://{0}:{1}/{2}/warpgate/credential' -f $Server, $Port, [uri]::EscapeDataString($Target)
    $oldProtocols = [System.Net.ServicePointManager]::SecurityProtocol
    try {
      try {
        # Windows PowerShell 5.1 may default to TLS 1.0; restored below
        [System.Net.ServicePointManager]::SecurityProtocol = $oldProtocols -bor [System.Net.SecurityProtocolType]::Tls12
        $request = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($uri)
        $request.Method = $Method
        $request.Timeout = 60000
        $request.AllowAutoRedirect = $false
        $request.UserAgent = 'Connect-WarpgateSession'
        $request.Headers['Authorization'] = Get-WarpgateBasicHeader -Credential $WarpgateCredential
        if ($SkipCertificateCheck) {
            Initialize-WarpgateCertificateAccept
            $request.ServerCertificateValidationCallback = [WarpgateCertificateAccept]::Any
        }
        if ($Method -eq 'PUT') {
            $request.ContentType = 'application/json'
            $request.ContentLength = $Body.Length
            $stream = $request.GetRequestStream()
            try { $stream.Write($Body, 0, $Body.Length) } finally { $stream.Dispose() }
        }
        $response = $null
        try {
            $response = $request.GetResponse()
        }
        catch [System.Net.WebException] {
            if ($null -eq $_.Exception.Response) { throw }
            $response = $_.Exception.Response
        }
        try {
            $status = [int]$response.StatusCode
            $reader = New-Object System.IO.StreamReader($response.GetResponseStream(), [System.Text.Encoding]::UTF8)
            try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
        }
        finally { $response.Dispose() }
        $json = $null
        try { $json = $text | ConvertFrom-Json } catch { $json = $null }
        return [pscustomobject]@{ Status = $status; Json = $json; Text = $text }
      }
      catch {
        # no answer at all (refused, certificate, DNS, time-out): the exception text names no secret
        $why = $_.Exception.Message
        if ($_.Exception.InnerException) { $why = $why + ' ' + $_.Exception.InnerException.Message }
        return [pscustomobject]@{ Status = 0; Json = $null; Text = "Could not reach Warpgate at ${Server}:${Port} - $why" }
      }
    }
    finally {
        [System.Net.ServicePointManager]::SecurityProtocol = $oldProtocols
    }
}

# The line the user sees for an answer that is not a success.
function Format-WarpgateError {
    param($Result)
    Set-StrictMode -Version 2.0
    if ($Result.Status -eq 0) { return $Result.Text }
    $message = $null
    $code = $null
    if ($null -ne $Result.Json) {
        if ($Result.Json.PSObject.Properties['message']) { $message = [string]$Result.Json.message }
        if ($Result.Json.PSObject.Properties['code']) { $code = [string]$Result.Json.code }
    }
    if (-not $message) {
        # not a Warpgate JSON error (a proxy, a plain-text WS-Man refusal): show what came back, shortened
        $raw = [string]$Result.Text
        if ($raw.Length -gt 400) { $raw = $raw.Substring(0, 400) + '...' }
        $message = if ($raw) { $raw } else { 'no text in the answer' }
    }
    if ($code) { return "Warpgate refused ($($Result.Status) $code): $message" }
    return "Warpgate refused ($($Result.Status)): $message"
}

# Where a PSSession came from, so Disconnect-WarpgateSession can find the supply route again.
$script:WarpgateSessions = @{}

function Connect-WarpgateSession {
    [CmdletBinding(DefaultParameterSetName = 'Prompt')]
    [OutputType([System.Management.Automation.Runspaces.PSSession])]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Target,
        [string]$Server = 'localhost',
        [int]$Port = 5986,
        [pscredential]$WarpgateCredential,
        [Parameter(ParameterSetName = 'Prompt')][pscredential]$TargetCredential,
        [Parameter(ParameterSetName = 'Script', Mandatory)][scriptblock]$TargetPasswordScript,
        [string]$TargetUserName,
        [switch]$SkipCertificateCheck
    )
    Set-StrictMode -Version 2.0
    if (-not $WarpgateCredential) {
        $WarpgateCredential = Get-Credential -Message "Warpgate login for $Server"
        if (-not $WarpgateCredential) { return }
    }

    # The Windows password, as a SecureString from the first moment.
    $securePassword = $null
    $cred = $null
    $account = $TargetUserName
    if ($PSCmdlet.ParameterSetName -eq 'Script') {
        $items = @(& $TargetPasswordScript)
        try {
            $first = $items | Where-Object { $null -ne $_ } | Select-Object -First 1
            if ($first -is [securestring]) { $securePassword = $first }
            elseif ($null -ne $first) {
                $text = [string]$first
                $text = $text -replace "(\r\n|\n|\r)$", ''
                if ($text) { $securePassword = ConvertTo-WarpgateSecureString -Text $text }
                Clear-WarpgateString -Text $text
            }
            foreach ($item in $items) { if ($item -is [string]) { Clear-WarpgateString -Text $item } }
        }
        finally { $items = $null }
        if (-not $securePassword -or $securePassword.Length -eq 0) {
            Write-Error 'The password script returned nothing.'
            return
        }
    }
    else {
        $cred = $TargetCredential
        if (-not $cred) {
            $params = @{ Message = "Windows account and password for target $Target" }
            if ($TargetUserName) { $params.UserName = $TargetUserName }
            $cred = Get-Credential @params
            if (-not $cred) { return }
        }
        if ($cred.UserName) { $account = $cred.UserName }
        $securePassword = $cred.Password
    }

    # {"username":"...","password":"..."} in a byte array, built without a password string
    $buffer = New-Object 'System.Collections.Generic.List[char]'
    $chars = $null
    $body = $null
    $result = $null
    try {
        foreach ($c in '{'.ToCharArray()) { $buffer.Add($c) }
        if ($account) {
            Add-WarpgateText -Buffer $buffer -Text '"username":"'
            Add-WarpgateText -Buffer $buffer -Text $account -JsonEscape
            Add-WarpgateText -Buffer $buffer -Text '",'
        }
        Add-WarpgateText -Buffer $buffer -Text '"password":"'
        Add-WarpgateSecureChars -Buffer $buffer -Secure $securePassword -JsonEscape
        Add-WarpgateText -Buffer $buffer -Text '"}'
        $chars = $buffer.ToArray()
        $body = [System.Text.Encoding]::UTF8.GetBytes($chars)
        $buffer.Clear()
        [Array]::Clear($chars, 0, $chars.Length)
        $chars = $null
        $result = Invoke-WarpgateCredentialRequest -Method PUT -Target $Target -Server $Server -Port $Port `
            -WarpgateCredential $WarpgateCredential -Body $body -SkipCertificateCheck:$SkipCertificateCheck
    }
    finally {
        $buffer.Clear()
        if ($chars) { [Array]::Clear($chars, 0, $chars.Length) }
        if ($body) { [Array]::Clear($body, 0, $body.Length) }
        $body = $null
        $securePassword = $null
        $cred = $null
    }
    if ($result.Status -lt 200 -or $result.Status -ge 300) {
        Write-Error (Format-WarpgateError -Result $result)
        return
    }
    if ($null -ne $result.Json -and $result.Json.PSObject.Properties['expires_at']) {
        Write-Verbose "Warpgate holds the password for $Target until $($result.Json.expires_at)."
    }

    $session = $null
    try {
        $sessionArgs = @{
            ComputerName      = $Server
            Port              = $Port
            UseSSL            = $true
            Authentication    = 'Basic'
            Credential        = $WarpgateCredential
            ApplicationName   = "$Target/wsman"
            ErrorAction       = 'Stop'
        }
        if ($SkipCertificateCheck) {
            # PowerShell 7 on Linux and macOS has no -SkipRevocationCheck
            $optionArgs = @{ SkipCACheck = $true; SkipCNCheck = $true }
            if ((Get-Command New-PSSessionOption).Parameters.ContainsKey('SkipRevocationCheck')) { $optionArgs.SkipRevocationCheck = $true }
            $sessionArgs.SessionOption = New-PSSessionOption @optionArgs
        }
        $session = New-PSSession @sessionArgs
    }
    catch {
        # nothing will use the password now: take it back
        $failure = $_.Exception.Message
        try {
            Invoke-WarpgateCredentialRequest -Method DELETE -Target $Target -Server $Server -Port $Port `
                -WarpgateCredential $WarpgateCredential -SkipCertificateCheck:$SkipCertificateCheck | Out-Null
        }
        catch { Write-Warning "Warpgate may still hold the password for $Target; run Disconnect-WarpgateSession -Target $Target." }
        Write-Error "The password was accepted but the session could not be opened: $failure"
        return
    }
    $script:WarpgateSessions[[string]$session.InstanceId] = [pscustomobject]@{
        Target = $Target; Server = $Server; Port = $Port
        WarpgateCredential = $WarpgateCredential; SkipCertificateCheck = [bool]$SkipCertificateCheck
    }
    return $session
}

function Disconnect-WarpgateSession {
    [CmdletBinding(DefaultParameterSetName = 'Session')]
    param(
        [Parameter(ParameterSetName = 'Session', Mandatory, Position = 0)][System.Management.Automation.Runspaces.PSSession]$Session,
        [Parameter(ParameterSetName = 'Target', Mandatory)][string]$Target,
        [Parameter(ParameterSetName = 'Target')][string]$Server = 'localhost',
        [Parameter(ParameterSetName = 'Target')][int]$Port = 5986,
        [pscredential]$WarpgateCredential,
        [switch]$SkipCertificateCheck
    )
    Set-StrictMode -Version 2.0
    if ($PSCmdlet.ParameterSetName -eq 'Session') {
        $known = $script:WarpgateSessions[[string]$Session.InstanceId]
        if ($known) {
            $Target = $known.Target; $Server = $known.Server; $Port = $known.Port
            if (-not $WarpgateCredential) { $WarpgateCredential = $known.WarpgateCredential }
            if ($known.SkipCertificateCheck) { $SkipCertificateCheck = $true }
        }
        elseif ($Session.Runspace.ConnectionInfo.AppName -match '^/?(?<t>[^/]+)/wsman$') {
            $Target = $Matches.t; $Server = $Session.ComputerName; $Port = $Session.Runspace.ConnectionInfo.Port
        }
        else { Write-Error 'This session was not made by Connect-WarpgateSession; use -Target and -Server.'; return }
        # The shell is closed first: Warpgate still holds the password to close it on the target.
        Remove-PSSession -Session $Session -ErrorAction Continue
        $script:WarpgateSessions.Remove([string]$Session.InstanceId)
    }
    if (-not $WarpgateCredential) { $WarpgateCredential = Get-Credential -Message "Warpgate login for $Server" }
    if (-not $WarpgateCredential) { return }
    $result = Invoke-WarpgateCredentialRequest -Method DELETE -Target $Target -Server $Server -Port $Port `
        -WarpgateCredential $WarpgateCredential -SkipCertificateCheck:$SkipCertificateCheck
    if ($result.Status -lt 200 -or $result.Status -ge 300) { Write-Error (Format-WarpgateError -Result $result); return }
    if ($null -ne $result.Json -and $result.Json.PSObject.Properties['wiped']) {
        if ($result.Json.wiped) { Write-Verbose "Warpgate wiped the password for $Target." }
        else { Write-Verbose "Warpgate held no password for $Target (already wiped when the session ended)." }
    }
}

function Get-WarpgateCredentialStatus {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Target,
        [string]$Server = 'localhost',
        [int]$Port = 5986,
        [pscredential]$WarpgateCredential,
        [switch]$SkipCertificateCheck
    )
    Set-StrictMode -Version 2.0
    if (-not $WarpgateCredential) {
        $WarpgateCredential = Get-Credential -Message "Warpgate login for $Server"
        if (-not $WarpgateCredential) { return }
    }
    $result = Invoke-WarpgateCredentialRequest -Method GET -Target $Target -Server $Server -Port $Port `
        -WarpgateCredential $WarpgateCredential -SkipCertificateCheck:$SkipCertificateCheck
    if ($result.Status -lt 200 -or $result.Status -ge 300) { Write-Error (Format-WarpgateError -Result $result); return }
    $j = $result.Json
    [pscustomobject]@{
        Target     = $Target
        Held       = [bool]$j.held
        Account    = if ($j.PSObject.Properties['account']) { [string]$j.account } else { $null }
        SuppliedAt = if ($j.PSObject.Properties['supplied_at']) { [string]$j.supplied_at } else { $null }
        ExpiresAt  = if ($j.PSObject.Properties['expires_at']) { [string]$j.expires_at } else { $null }
    }
}
