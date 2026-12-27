// Audit log entries of the WinRM protocol, as the log stores them: every value
// is a string, absent fields are missing.

/** Identity every WinRM audit event carries. */
export interface WinRmEvent {
    user_id: string
    username: string
    target_id: string
    target_name: string
}

/** A user who logged in named a target they cannot have (the client only sees 403). */
export interface WinRmTargetRefused1 {
    _type: 'WinRmTargetRefused1'
    user_id: string
    username: string
    target_name: string
    reason: string
    client_ip?: string
}

/** A login that an administrator's kill of the same session had just made pointless. */
export interface WinRmSessionEndedRefused1 {
    _type: 'WinRmSessionEndedRefused1'
    user_id: string
    username: string
    target_name: string
    client_ip?: string
}

/** A Kerberos ticket realm accepted only because letter case was ignored. */
export interface WinRmRealmCaseFolded1 {
    _type: 'WinRmRealmCaseFolded1'
    principal: string
    matched_realm: string
    client_ip?: string
}

/** Refusals of one address that were not written one by one. */
export interface WinRmRefusalsSummary1 {
    _type: 'WinRmRefusalsSummary1'
    client_ip?: string
    suppressed: string
    window_seconds: string
}

export interface WinRmShellOpened1 extends WinRmEvent {
    _type: 'WinRmShellOpened1'
    resource_uri: string
    /** Absent when the target's response carried no shell id. */
    shell_id?: string
    message_id?: string
}

export interface WinRmCommandStarted1 extends WinRmEvent {
    _type: 'WinRmCommandStarted1'
    shell_id?: string
    /** Absent when the client left the choice to the target (see `WinRmCommandAccepted1`). */
    command_id?: string
    /**
     * `cmd` for a WinRS command, `powershell` for a decoded PowerShell command,
     * `psrp` for a PowerShell pipeline whose text is not in the request (a
     * later row with `continuation` carries it).
     */
    kind: string
    /** A prefix when `command_truncated` is `true`. Empty for `psrp`. */
    command: string
    command_truncated: string
    /** Characters of the whole command text, when it was decoded. */
    command_length?: string
    /** SHA-256 of the whole command text, when it was decoded. */
    command_sha256?: string
    body_length: string
    /** SHA-256 of the whole request body, which the recording keeps. */
    body_sha256: string
    message_id?: string
    /** The row comes from the `Send` that completed a PowerShell message. */
    continuation: string
    payload_length?: string
    payload_sha256?: string
    script?: string
}

export interface WinRmInputSent1 extends WinRmEvent {
    _type: 'WinRmInputSent1'
    shell_id?: string
    command_id?: string
    streams: string
    stream_count: string
    encoded_bytes: string
    end: string
}

export interface WinRmRequestBlocked1 extends WinRmEvent {
    _type: 'WinRmRequestBlocked1'
    action?: string
    shell_id?: string
    /** Same as the `message_id` of the `WinRmCommandStarted1` row of this request. */
    message_id?: string
    status: string
    reason: string
}

/**
 * A request was sent to the target and the client left before the answer was
 * delivered (a closing client abandons its pending `Receive`). Not a block:
 * the target may have acted on the request.
 */
export interface WinRmClientLeft1 extends WinRmEvent {
    _type: 'WinRmClientLeft1'
    action?: string
    shell_id?: string
}

/**
 * The audit of the session failed and Warpgate ended the session: nothing in
 * it can be audited any more.
 */
export interface WinRmAuditFailed1 extends WinRmEvent {
    _type: 'WinRmAuditFailed1'
    reason: string
}

/** A recording of the session could not be written and Warpgate ended the session. */
export interface WinRmRecordingFailed1 extends WinRmEvent {
    _type: 'WinRmRecordingFailed1'
}

/** The target named a command that the client did not name itself. */
export interface WinRmCommandAccepted1 extends WinRmEvent {
    _type: 'WinRmCommandAccepted1'
    shell_id?: string
    command_id: string
    message_id: string
    kind: string
}

/** The target's answer was not forwarded. The shell stays usable. */
export interface WinRmResponseRefused1 extends WinRmEvent {
    _type: 'WinRmResponseRefused1'
    action?: string
    shell_id?: string
    message_id?: string
    /** The target's HTTP status. */
    status?: string
    held_bytes: string
    reason: string
    shell_kind: 'psrp' | 'cmd' | 'other' | 'unknown'
    /** `true` when Warpgate could answer with a fault instead. */
    before_headers: string
    /** The target's Keepalive documents that reached the client first. */
    keepalives_forwarded: string
}

export interface WinRmCommandFinished1 extends WinRmEvent {
    _type: 'WinRmCommandFinished1'
    shell_id?: string
    command_id?: string
    exit_code?: string
    state?: string
}

export interface WinRmRequestRejected1 extends WinRmEvent {
    _type: 'WinRmRequestRejected1'
    action?: string
    shell_id?: string
    status: string
    fault?: string
}

export interface WinRmUnknownRequest1 extends WinRmEvent {
    _type: 'WinRmUnknownRequest1'
    method: string
    path: string
    action?: string
    content_type?: string
    body_length: string
    reason: string
    response_status?: string
}

export interface WinRmNonShellRequestAllowed1 extends WinRmEvent {
    _type: 'WinRmNonShellRequestAllowed1'
    action?: string
    resource_uri?: string
    message_id?: string
}

export interface WinRmCertificateMismatch1 extends WinRmEvent {
    _type: 'WinRmCertificateMismatch1'
    host: string
    port: string
    presented_sha256: string
    pinned_sha256: string
}

export interface WinRmTargetAuthentication1 extends WinRmEvent {
    _type: 'WinRmTargetAuthentication1'
    /** `Kerberos` or `NTLM`; absent when the login failed. */
    mechanism?: string
    kerberos_expected: string
    ntlm_fallback: string
    failure?: string
}

export interface WinRmPowerShellPipelineState1 extends WinRmEvent {
    _type: 'WinRmPowerShellPipelineState1'
    shell_id?: string
    command_id?: string
    state: string
    error?: string
    error_records: string
}

/** A user supplied the account password for an ask-at-connect target (the log never holds the password, its length or a hash of it). */
export interface WinRmCredentialSupplied1 extends WinRmEvent {
    _type: 'WinRmCredentialSupplied1'
    account: string
    expires_at: string
    replaced: string
    client_ip?: string
}

/** How a supplied credential was used: counts only. */
export interface WinRmCredentialUsed1 extends WinRmEvent {
    _type: 'WinRmCredentialUsed1'
    uses: string
    upstream_connections: string
    refusals: string
}

/** A supplied credential was wiped from memory. */
export interface WinRmCredentialWiped1 extends WinRmEvent {
    _type: 'WinRmCredentialWiped1'
    /** `session_end`, `kill`, `stop`, `ttl`, `explicit`, `target_refused`, `cluster`, `disabled` or `unclaimed` */
    reason: string
    /** Present and true while a cleanup still holds the password: the wipe is pending */
    pending?: boolean | string
}

/** A supply of a credential was refused. */
export interface WinRmCredentialRefused1 {
    _type: 'WinRmCredentialRefused1'
    user_id: string
    username: string
    target_name: string
    reason: string
    status: string
    client_ip?: string
}

export interface WinRmShellCleanup1 extends WinRmEvent {
    _type: 'WinRmShellCleanup1'
    shell_id: string
    resource_uri?: string
    /** What brought the cleanup about: `kill`, `recording_failed`, `audit_failed`, `expiry`, `shutdown`, `node_lost`, `user_deleted`, `takeover` (shells of an ended session), `commit_failed` or `client_gone` (a shell that was created and undone) */
    trigger: string
    /** `ok`, `failed`, `timeout`, `abandoned`, `unreached` or `impossible` (the credential to do it with is gone) */
    outcome: string
    commands: string
    detail?: string
}

export interface WinRmPowerShellNote1 extends WinRmEvent {
    _type: 'WinRmPowerShellNote1'
    shell_id?: string
    command_id?: string
    note: string
}

export type WinRmLogEntry =
    | WinRmShellOpened1
    | WinRmCommandStarted1
    | WinRmInputSent1
    | WinRmTargetRefused1
    | WinRmSessionEndedRefused1
    | WinRmRealmCaseFolded1
    | WinRmRefusalsSummary1
    | WinRmRequestBlocked1
    | WinRmClientLeft1
    | WinRmNonShellRequestAllowed1
    | WinRmCertificateMismatch1
    | WinRmCommandFinished1
    | WinRmRequestRejected1
    | WinRmUnknownRequest1
    | WinRmTargetAuthentication1
    | WinRmPowerShellPipelineState1
    | WinRmShellCleanup1
    | WinRmCredentialSupplied1
    | WinRmCredentialUsed1
    | WinRmCredentialWiped1
    | WinRmCredentialRefused1
    | WinRmPowerShellNote1
    | WinRmCommandAccepted1
    | WinRmResponseRefused1
    | WinRmAuditFailed1
    | WinRmRecordingFailed1

export const winRmLogTypes: readonly WinRmLogEntry['_type'][] = [
    'WinRmShellOpened1',
    'WinRmCommandStarted1',
    'WinRmInputSent1',
    'WinRmTargetRefused1',
    'WinRmSessionEndedRefused1',
    'WinRmRealmCaseFolded1',
    'WinRmRefusalsSummary1',
    'WinRmRequestBlocked1',
    'WinRmClientLeft1',
    'WinRmNonShellRequestAllowed1',
    'WinRmCertificateMismatch1',
    'WinRmCommandFinished1',
    'WinRmRequestRejected1',
    'WinRmUnknownRequest1',
    'WinRmTargetAuthentication1',
    'WinRmPowerShellPipelineState1',
    'WinRmShellCleanup1',
    'WinRmCredentialSupplied1',
    'WinRmCredentialUsed1',
    'WinRmCredentialWiped1',
    'WinRmCredentialRefused1',
    'WinRmPowerShellNote1',
    'WinRmCommandAccepted1',
    'WinRmResponseRefused1',
    'WinRmAuditFailed1',
    'WinRmRecordingFailed1',
]

/**
 * Client-supplied text (a command, a shell id, a principal, a content type) is
 * drawn with control and bidirectional characters written out, so that a
 * string cannot reorder what an administrator reads ("Trojan Source") or break
 * the line. The stored value is not changed.
 */
function isUnsafe(code: number): boolean {
    return (
        code <= 0x1f ||
        (code >= 0x7f && code <= 0x9f) ||
        code === 0x61c ||
        code === 0x200e ||
        code === 0x200f ||
        code === 0x2028 ||
        code === 0x2029 ||
        (code >= 0x202a && code <= 0x202e) ||
        (code >= 0x2066 && code <= 0x2069)
    )
}

export function visibleText(text: string | undefined | null): string {
    let out = ''
    for (const c of text ?? '') {
        const code = c.codePointAt(0) ?? 0
        out += isUnsafe(code) ? `\\u{${code.toString(16)}}` : c
    }
    return out
}
