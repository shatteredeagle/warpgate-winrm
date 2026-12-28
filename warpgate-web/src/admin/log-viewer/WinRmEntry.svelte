<script lang="ts">
    import { visibleText, type WinRmLogEntry } from './protocols.winrm'
    import TargetBadge from './TargetBadge.svelte'
    import UserBadge from './UserBadge.svelte'

    let { entry }: { entry: WinRmLogEntry } = $props()

    const cleanupReasons: Record<string, string> = {
        kill: 'after the session was ended by an administrator',
        recording_failed:
            'after the session was ended because its recording could not be written',
        audit_failed:
            'after the session was ended because its audit stopped working',
        expiry: 'after the session ended by itself',
        shutdown: 'because the node was shutting down',
        node_lost: 'because the node that owned the session was lost',
        user_deleted: 'because the user was deleted',
        takeover: 'after another node did not finish closing it',
        commit_failed: 'because its answer could not be recorded',
        client_gone: 'because the client left before it got the answer',
    }

    const wipeReasons: Record<string, string> = {
        session_end: 'because its last session ended',
        kill: 'because an administrator ended the session',
        stop: 'because the node stopped',
        ttl: 'because its time to live ran out',
        explicit: 'because the user withdrew it',
        target_refused: 'because the target refused the account',
        cluster: 'because a second node appeared',
        disabled: 'because an administrator turned the feature off',
        unclaimed: 'because no session used it in time',
    }
</script>

{#if entry._type === 'WinRmShellOpened1'}
    <UserBadge id={entry.user_id} name={entry.username} />
    opened a WinRM shell
    {#if entry.shell_id}
        <code>{visibleText(entry.shell_id)}</code>
    {/if}
    on
    <TargetBadge id={entry.target_id} name={entry.target_name} />
{:else if entry._type === 'WinRmCommandStarted1'}
    <UserBadge id={entry.user_id} name={entry.username} />
    {#if entry.kind === 'psrp'}
        started a PowerShell pipeline
        <span
            class="badge bg-secondary"
            title="The text of the pipeline is in a later message, if one is sent and audited (request {entry.body_length} bytes, SHA-256 {entry.body_sha256}). A 'blocked' row for this request means it was not forwarded."
        >
            text may follow
        </span>
    {:else}
        {entry.continuation === 'true' ? 'completed' : 'submitted'}
        <strong>{visibleText(entry.command)}</strong>
        <span
            class="badge bg-secondary"
            title="This row is written before the request is forwarded. A later 'blocked' row with the same message id (or a 'client left' row) means the command did not run."
        >
            before forwarding
        </span>
        <span class="badge bg-secondary">
            {entry.kind}
        </span>
        {#if entry.script === 'true'}
            <span class="badge bg-secondary"> script </span>
        {/if}
        {#if entry.continuation === 'true'}
            <span
                class="badge bg-secondary"
                title="The command did not fit in the first request. This row comes from the message that completed it."
            >
                continued
            </span>
        {/if}
        {#if entry.command_truncated === 'true'}
            <span
                class="badge bg-warning"
                title="Only the start of the command is shown. The recording has the whole request (SHA-256 {entry.body_sha256})."
            >
                shortened, request
                {entry.body_length} bytes
            </span>
        {/if}
    {/if}
    on
    <TargetBadge id={entry.target_id} name={entry.target_name} />
{:else if entry._type === 'WinRmInputSent1'}
    <UserBadge id={entry.user_id} name={entry.username} />
    sent input ({entry.streams}, about
    {Math.round((Number(entry.encoded_bytes) * 3) / 4)}
    bytes) to a command on
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    {#if entry.shell_id}
        in shell
        <code>{visibleText(entry.shell_id)}</code>
    {/if}
{:else if entry._type === 'WinRmTargetRefused1'}
    <span class="fw-bold text-danger-emphasis"> WinRM target refused </span>
    <UserBadge id={entry.user_id} name={entry.username} />
    asked for
    <code>{visibleText(entry.target_name)}</code>
    <span
        class="badge bg-danger-subtle border border-danger-subtle text-danger-emphasis"
        >{entry.reason}</span
    >
    {#if entry.client_ip}
        <span class="text-muted"
            >from
            {entry.client_ip}</span
        >
    {/if}
{:else if entry._type === 'WinRmCredentialSupplied1'}
    <UserBadge id={entry.user_id} name={entry.username} />
    supplied the password of
    <code>{visibleText(entry.account)}</code>
    for
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    until {entry.expires_at}
    {#if entry.replaced === 'true'}
        <span class="badge bg-warning">replaced an earlier one</span>
    {/if}
    {#if entry.client_ip}
        <span class="text-muted">from {entry.client_ip}</span>
    {/if}
{:else if entry._type === 'WinRmCredentialUsed1'}
    Credential of
    <UserBadge id={entry.user_id} name={entry.username} />
    for
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    used {entry.uses} times, {entry.upstream_connections} upstream connections,
    {entry.refusals} refusals
{:else if entry._type === 'WinRmCredentialWiped1'}
    Credential of
    <UserBadge id={entry.user_id} name={entry.username} />
    for
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    {entry.pending === true || entry.pending === 'true'
        ? 'will be wiped when the cleanup of its shells is done, '
        : 'wiped'}
    {wipeReasons[entry.reason] ?? `(${entry.reason})`}
{:else if entry._type === 'WinRmCredentialRefused1'}
    <span class="fw-bold text-danger-emphasis">
        WinRM credential supply refused
    </span>
    <UserBadge id={entry.user_id} name={entry.username} />
    for
    <code>{visibleText(entry.target_name)}</code>
    <span
        class="badge bg-danger-subtle border border-danger-subtle text-danger-emphasis"
        >{entry.reason} ({entry.status})</span
    >
    {#if entry.client_ip}
        <span class="text-muted">from {entry.client_ip}</span>
    {/if}
{:else if entry._type === 'WinRmSessionEndedRefused1'}
    <span class="fw-bold text-danger-emphasis">
        WinRM login refused after the session was ended
    </span>
    <UserBadge id={entry.user_id} name={entry.username} />
    asked for
    <code>{visibleText(entry.target_name)}</code>
    {#if entry.client_ip}
        <span class="text-muted"
            >from
            {entry.client_ip}</span
        >
    {/if}
{:else if entry._type === 'WinRmRealmCaseFolded1'}
    <span class="fw-bold text-warning-emphasis">
        WinRM Kerberos realm accepted ignoring letter case
    </span>
    <code>{visibleText(entry.principal)}</code>
    matched
    <code>{visibleText(entry.matched_realm)}</code>
    {#if entry.client_ip}
        <span class="text-muted"
            >from
            {entry.client_ip}</span
        >
    {/if}
{:else if entry._type === 'WinRmRefusalsSummary1'}
    <span class="fw-bold text-danger-emphasis">
        WinRM refusals not logged one by one
    </span>
    {entry.suppressed}
    more
    {#if entry.client_ip}
        from
        {entry.client_ip}
    {/if}
    in
    {entry.window_seconds}
    seconds
{:else if entry._type === 'WinRmCommandAccepted1'}
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    accepted a command from
    <UserBadge id={entry.user_id} name={entry.username} />
    as
    <code>{visibleText(entry.command_id)}</code>
    <span class="badge bg-secondary">
        {entry.kind}
    </span>
    {#if entry.shell_id}
        (shell
        <code>{visibleText(entry.shell_id)}</code>)
    {/if}
{:else if entry._type === 'WinRmResponseRefused1'}
    The response to a WinRM request
    {#if entry.action}
        (<code>{visibleText(entry.action)}</code>)
    {/if}
    from
    <UserBadge id={entry.user_id} name={entry.username} />
    on
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    was not forwarded
    <span class="badge bg-danger">refused</span>
    <span class="badge bg-secondary">{entry.shell_kind}</span>
    {entry.reason}
    {#if entry.status}
        <span class="badge bg-secondary">
            {entry.status}
        </span>
    {/if}
    {#if entry.keepalives_forwarded && entry.keepalives_forwarded !== '0'}
        <span class="badge bg-secondary">
            {entry.keepalives_forwarded} keepalive(s) sent
        </span>
    {/if}
    {#if entry.shell_id}
        (shell
        <code>{visibleText(entry.shell_id)}</code>)
    {/if}
{:else if entry._type === 'WinRmAuditFailed1'}
    The WinRM session of
    <UserBadge id={entry.user_id} name={entry.username} />
    on
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    was ended: it could no longer be audited
    <span class="badge bg-danger">ended</span>
    {entry.reason}
{:else if entry._type === 'WinRmRecordingFailed1'}
    The WinRM session of
    <UserBadge id={entry.user_id} name={entry.username} />
    on
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    was ended: its recording could not be written
    <span class="badge bg-danger">ended</span>
{:else if entry._type === 'WinRmRequestBlocked1'}
    Warpgate blocked a WinRM request from
    <UserBadge id={entry.user_id} name={entry.username} />
    to
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    <span class="badge bg-danger">
        {entry.status}
    </span>
    {entry.reason}
    {#if entry.action}
        (<code>{visibleText(entry.action)}</code>)
    {/if}
    {#if entry.shell_id}
        (shell
        <code>{visibleText(entry.shell_id)}</code>)
    {/if}
    {#if entry.message_id}
        (request
        <code>{visibleText(entry.message_id)}</code>, not forwarded: a command
        in it did not run)
    {/if}
{:else if entry._type === 'WinRmClientLeft1'}
    <UserBadge id={entry.user_id} name={entry.username} />
    left before
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    answered a forwarded request
    {#if entry.shell_id}
        (shell
        <code>{visibleText(entry.shell_id)}</code>)
    {/if}
{:else if entry._type === 'WinRmNonShellRequestAllowed1'}
    A WMI/CIM request from
    <UserBadge id={entry.user_id} name={entry.username} />
    was forwarded to
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    <span class="badge bg-warning"> not decoded </span>
    {#if entry.resource_uri}
        <code>{visibleText(entry.resource_uri)}</code>
    {/if}
{:else if entry._type === 'WinRmCertificateMismatch1'}
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    ({entry.host}:{entry.port}) presented a certificate that is not the pinned
    one, for
    <UserBadge id={entry.user_id} name={entry.username} />
    <span class="badge bg-danger"> refused </span>
    <code>{entry.presented_sha256}</code>
{:else if entry._type === 'WinRmCommandFinished1'}
    A command run by
    <UserBadge id={entry.user_id} name={entry.username} />
    on
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    finished
    {#if entry.exit_code !== undefined}
        <span
            class="badge {entry.exit_code === '0' ? 'bg-success' : 'bg-danger'}"
        >
            exit code {entry.exit_code}
        </span>
    {/if}
{:else if entry._type === 'WinRmRequestRejected1'}
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    rejected a WinRM request from
    <UserBadge id={entry.user_id} name={entry.username} />
    <span class="badge bg-danger">
        {entry.status}
    </span>
    {#if entry.fault}
        <code>{visibleText(entry.fault)}</code>
    {/if}
{:else if entry._type === 'WinRmUnknownRequest1'}
    <UserBadge id={entry.user_id} name={entry.username} />
    sent
    <strong
        >{visibleText(entry.method)}
        {visibleText(entry.path)}</strong
    >
    that Warpgate could not classify ({visibleText(entry.content_type) ||
        'no content type'},
    {entry.body_length}
    bytes:
    {entry.reason}) on
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    <span class="badge bg-warning"> not audited in detail </span>
    <span class="badge bg-secondary">
        {entry.response_status ?? 'no response'}
    </span>
{:else if entry._type === 'WinRmTargetAuthentication1'}
    Warpgate
    {#if entry.failure}
        could not log in to
    {:else}
        logged in to
    {/if}
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    for
    <UserBadge id={entry.user_id} name={entry.username} />
    {#if entry.mechanism}
        with
        <strong>{entry.mechanism}</strong>
    {/if}
    {#if entry.ntlm_fallback === 'true'}
        <span class="badge bg-warning"> fell back from Kerberos to NTLM </span>
    {/if}
    {#if entry.failure}
        <span class="badge bg-danger"> failed </span>
        <code>{entry.failure}</code>
    {/if}
{:else if entry._type === 'WinRmPowerShellPipelineState1'}
    A PowerShell pipeline run by
    <UserBadge id={entry.user_id} name={entry.username} />
    on
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    is
    <span
        class="badge {entry.state === 'Completed'
            ? 'bg-success'
            : entry.state === 'Failed'
              ? 'bg-danger'
              : 'bg-secondary'}"
    >
        {entry.state}
    </span>
    {#if entry.error_records !== '0'}
        <span class="badge bg-warning">
            {entry.error_records}
            error records
        </span>
    {/if}
    {#if entry.error}
        <code>{visibleText(entry.error)}</code>
    {/if}
{:else if entry._type === 'WinRmShellCleanup1'}
    {#if entry.outcome === 'ok'}
        Closed the WinRM shell
    {:else if entry.outcome === 'impossible'}
        Could not close the WinRM shell, its credential is gone:
    {:else if entry.outcome === 'timeout'}
        Could not confirm in time that the WinRM shell was closed:
    {:else}
        Failed to close the WinRM shell
    {/if}
    <code>{visibleText(entry.shell_id)}</code>
    of
    <UserBadge id={entry.user_id} name={entry.username} />
    on
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    {cleanupReasons[entry.trigger] ?? `(${entry.trigger})`}
    <span
        class="badge"
        class:bg-success={entry.outcome === 'ok'}
        class:bg-warning={entry.outcome !== 'ok'}
    >
        {entry.outcome}
    </span>
    {#if entry.outcome !== 'ok'}
        <span class="text-danger-emphasis">it may still be running</span>
    {/if}
    {#if entry.detail}
        {visibleText(entry.detail)}
    {/if}
{:else if entry._type === 'WinRmPowerShellNote1'}
    PowerShell traffic of
    <UserBadge id={entry.user_id} name={entry.username} />
    on
    <TargetBadge id={entry.target_id} name={entry.target_name} />
    <span class="badge bg-warning"> not fully audited </span>
    {entry.note}
    {#if entry.command_id}
        (command
        <code>{visibleText(entry.command_id)}</code>)
    {/if}
{/if}
