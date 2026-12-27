<script lang="ts">
    import { FormGroup, Input } from '@sveltestrap/sveltestrap'
    import type { ParameterValues, WinRmCommandText } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'
    import Section from 'admin/lib/Section.svelte'
    import ParametersForm from './ParametersForm.svelte'

    let parameters: ParameterValues | undefined = $state()
</script>

<ParametersForm
    title="WinRM"
    fields={[
        'recordWinrmBodies',
        'winrmAutoMapUsername',
        'winrmCleanupShellsOnExpiry',
        'winrmCleanupShellsOnKill',
        'winrmCommandText',
    ]}
    bind:parameters
>
    {#snippet children(parameters)}
        <Section id="audit" title="Audit and recordings">
            <FormGroup floating label="Command text in the audit log">
                <select
                    id="winrmCommandText"
                    class="form-select"
                    value={parameters.winrmCommandText ?? 'Redacted'}
                    onchange={e =>
                        (parameters.winrmCommandText = e.currentTarget
                            .value as WinRmCommandText)}
                >
                    <option value="Redacted">
                        Decoded text with obvious secrets redacted
                    </option>
                    <option value="Full">Decoded text as sent</option>
                    <option value="Off">
                        Command name, length and hash only
                    </option>
                </select>
            </FormGroup>
            {#if parameters.winrmCommandText === 'Full'}
                <HelpText class="text-danger">
                    Secrets typed into scripts will reach the audit log.
                </HelpText>
            {:else}
                <HelpText>
                    Redaction is pattern based: it catches common password,
                    credential and token forms but is not a guarantee. Applies
                    to sessions opened after the change.
                </HelpText>
            {/if}
            <label
                for="recordWinrmBodies"
                class="d-flex align-items-center mt-2"
            >
                <Input
                    id="recordWinrmBodies"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.recordWinrmBodies}
                />
                <div>Record WinRM request and response bodies</div>
            </label>
            <HelpText>
                WinRM recordings contain the full SOAP exchanges and the
                PowerShell terminal text, which can include passwords and other
                secrets typed into or printed by commands. Disable to keep only
                the metadata of each exchange (time, action, resource, ids,
                status, fault) and to stop recording the PowerShell terminal.
            </HelpText>
        </Section>

        <Section id="kerberos" title="Kerberos">
            <label for="winrmAutoMapUsername" class="d-flex align-items-center">
                <Input
                    id="winrmAutoMapUsername"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.winrmAutoMapUsername}
                />
                <div>Map Kerberos principals to users automatically</div>
            </label>
            <HelpText>
                A user whose username matches the principal name is signed in,
                and a Kerberos credential for that principal is stored for the
                user (bound to the account SID when the ticket carries a
                verified PAC). It stays in the user's credential list, and keeps
                working after this switch is turned off, until it is removed.
                Admin users are never mapped.
            </HelpText>
        </Section>

        <Section id="shells" title="Shell cleanup">
            <HelpText>
                Close the remote shells opened by a session when it ends this
                way.
            </HelpText>
            <label
                for="winrmCleanupShellsOnKill"
                class="d-flex align-items-center mb-2"
            >
                <Input
                    id="winrmCleanupShellsOnKill"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.winrmCleanupShellsOnKill}
                />
                <div>When an administrator closes the session</div>
            </label>
            <label
                for="winrmCleanupShellsOnExpiry"
                class="d-flex align-items-center"
            >
                <Input
                    id="winrmCleanupShellsOnExpiry"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.winrmCleanupShellsOnExpiry}
                />
                <div>When the session expires</div>
            </label>
        </Section>
    {/snippet}
</ParametersForm>
