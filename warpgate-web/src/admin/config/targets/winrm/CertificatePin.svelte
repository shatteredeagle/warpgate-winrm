<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import {
        api,
        type CheckTlsCertificateResponseBody,
        type Tls,
    } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'
    import AsyncButton from 'common/AsyncButton.svelte'
    import CopyableTextArea from 'common/CopyableTextArea.svelte'
    import { stringifyError } from 'common/errors'

    interface Props {
        host: string
        port: number
        tls: Tls
    }

    let { host, port, tls = $bindable() }: Props = $props()

    let certificate = $state<CheckTlsCertificateResponseBody | null>(null)
    let error: string | null = $state(null)

    // A comparison ignores case, colons and spaces
    function normalize(text: string | undefined | null): string {
        return (text ?? '')
            .replace(/^\s*sha-?256:/i, '')
            .replace(/[\s:-]/g, '')
            .toLowerCase()
    }

    let pins = $derived((tls.pinnedSha256 ?? []).map(normalize))
    let seen: string | null = $derived(
        certificate ? normalize(certificate.sha256) : null,
    )
    let matches = $derived(seen !== null && pins.includes(seen))
    let text = $state('')

    // The textarea follows the list when something else changes it
    $effect(() => {
        text = (tls.pinnedSha256 ?? []).join('\n')
    })

    function setPins(value: string) {
        tls.pinnedSha256 = value
            .split(/[\s,;]+/)
            .filter(part => part.length > 0)
    }

    // A result is only valid for the address and security level it was read from
    let checked: string | null = null
    $effect(() => {
        const current = `${host.trim()}:${port}:${tls.cryptoLevel}`
        if (checked !== null && checked !== current) {
            certificate = null
            error = null
        }
        checked = current
    })

    async function check() {
        error = null
        try {
            certificate = await api.checkTlsCertificate({
                checkTlsCertificateRequest: {
                    host: host.trim(),
                    port,
                    cryptoLevel: tls.cryptoLevel,
                },
            })
        } catch (err) {
            certificate = null
            error = await stringifyError(err)
        }
    }

    // Replaces the pins with this certificate
    function pin() {
        if (certificate) {
            tls.pinnedSha256 = [certificate.sha256]
        }
    }

    // For a certificate rollover: the old and the new one are both accepted
    function addPin() {
        if (certificate && !matches) {
            tls.pinnedSha256 = [...(tls.pinnedSha256 ?? []), certificate.sha256]
        }
    }

    function unpin() {
        tls.pinnedSha256 = []
    }
</script>

<div class="certificate-pin mt-3">
    <label class="form-label" for="pinned-sha256">
        Pinned certificates (SHA-256 fingerprints)
    </label>
    <div class="d-flex gap-2 align-items-start">
        <textarea
            id="pinned-sha256"
            class="form-control font-monospace"
            rows={Math.max(1, Math.min(pins.length, 8))}
            bind:value={text}
            placeholder="not pinned: the certificate is verified as set above"
            onblur={() => setPins(text)}
        ></textarea>
        <AsyncButton color="secondary" click={check} class="text-nowrap">
            Check certificate
        </AsyncButton>
    </div>
    <HelpText>
        With a fingerprint set, Warpgate talks to this target only if its
        certificate is exactly this one. The certificate chain, the host name
        and <em>Verify certificate</em> are then not consulted, so a self-signed
        certificate is fine. A different certificate is refused and written to
        the audit log (<code>WinRmCertificateMismatch1</code>). You confirm the
        fingerprint here: press <em>Check certificate</em>, compare what is
        shown with the certificate on the server, then
        <em>Pin this certificate</em> and save the target. The check connects to
        the host and port above without verifying anything, and sends no
        credentials. When the certificate is replaced, check again and add the
        new fingerprint to the pins, so that both are accepted during the change
        over, then remove the old one.
    </HelpText>

    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}

    {#if certificate}
        <Alert color={matches ? 'success' : pins.length ? 'danger' : 'warning'}>
            {#if matches}
                <strong>This is the pinned certificate.</strong>
            {:else if pins.length}
                <strong>
                    This is not the pinned certificate. Connections to this
                    target are refused while the pin is set.
                </strong>
            {:else}
                <strong>This certificate is not pinned.</strong>
                Check that the fingerprint is the one of the target's
                certificate before pinning it: if the connection is being
                intercepted now, this is the interceptor's certificate.
            {/if}
            <dl class="mt-2 mb-0">
                <dt>Subject</dt>
                <dd>{certificate.subject}</dd>
                <dt>Issuer</dt>
                <dd>
                    {certificate.issuer}
                    {#if certificate.selfSigned}
                        (self-signed)
                    {/if}
                </dd>
                <dt>Valid</dt>
                <dd>{certificate.notBefore} to {certificate.notAfter}</dd>
                <dt>Names</dt>
                <dd>
                    {certificate.subjectAltNames.length
                        ? certificate.subjectAltNames.join(', ')
                        : 'none'}
                </dd>
                <dt>Certificates sent</dt>
                <dd>{certificate.chainLength}</dd>
            </dl>
            <CopyableTextArea
                class="mt-2"
                label="SHA-256 fingerprint"
                value={certificate.sha256}
            />
            {#if !matches}
                <button
                    type="button"
                    class="btn btn-primary mt-2"
                    onclick={pin}
                >
                    {pins.length
                        ? 'Replace the pins with this certificate'
                        : 'Pin this certificate'}
                </button>
                {#if pins.length}
                    <button
                        type="button"
                        class="btn btn-outline-primary mt-2"
                        onclick={addPin}
                    >
                        Add to pins
                    </button>
                {/if}
            {/if}
        </Alert>
    {/if}
    {#if pins.length}
        <button type="button" class="btn btn-sm btn-link" onclick={unpin}>
            Remove the pins
        </button>
    {/if}
</div>

<style lang="scss">
    dl {
        display: grid;
        grid-template-columns: max-content 1fr;
        gap: 0.1rem 1rem;
    }

    dd {
        margin: 0;
        overflow-wrap: anywhere;
    }
</style>
