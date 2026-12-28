<script lang="ts">
    import { FormGroup, Input } from '@sveltestrap/sveltestrap'
    import {
        PostQuantumTargetProtocol,
        type TargetOptionsTargetWinRmOptions,
        TlsMode,
        WinRmAskProtocol,
    } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'
    import Section from 'admin/lib/Section.svelte'
    import { DEFAULT_PORTS, WINRM_HTTP_PORT } from 'admin/lib/targetAddress'
    import SecretRefInput from 'common/SecretRefInput.svelte'
    import TlsConfiguration from '../../../TlsConfiguration.svelte'
    import CertificatePin from './CertificatePin.svelte'

    interface Props {
        id: string
        name: string
        options: TargetOptionsTargetWinRmOptions
    }

    let { id, name, options = $bindable() }: Props = $props()

    const ASK_MAX_TTL_MINUTES = 720
    const ASK_DEFAULT_TTL_MINUTES = 240

    type Auth = TargetOptionsTargetWinRmOptions['auth']

    let negotiateAuth = $derived(
        options.auth.kind === 'Negotiate' ? options.auth : undefined,
    )
    let negotiate = $derived(negotiateAuth !== undefined)
    let askAuth = $derived(
        options.auth.kind === 'AskAtConnect' ? options.auth : undefined,
    )
    let ask = $derived(askAuth !== undefined)
    let storedAuth = $derived(
        options.auth.kind === 'AskAtConnect' ? undefined : options.auth,
    )
    // Mirrors the server's checks, which refuse to save the target
    let askTtlInvalid = $derived(
        askAuth !== undefined &&
            !(
                Number.isInteger(askAuth.ttlMinutes) &&
                (askAuth.ttlMinutes ?? 0) >= 1 &&
                (askAuth.ttlMinutes ?? 0) <= ASK_MAX_TTL_MINUTES
            ),
    )
    let colonInAccount = $derived(
        ask &&
            ((options.username ?? '').includes(':') ||
                (options.domain ?? '').includes(':')),
    )
    let plainHttp = $derived(options.tls.mode === TlsMode.Disabled)

    // Plain HTTP sent to the HTTPS listener (or the other way round) makes the
    // target drop the connection. Ports can be non-standard, so this only warns.
    let portMismatch = $derived.by(() => {
        if (plainHttp && options.port === DEFAULT_PORTS.WinRm) {
            return 'TLS is disabled but the port is 5986, the HTTPS port of WinRM. The target will probably drop the connection. Use port 5985, or turn TLS on.'
        }
        if (!plainHttp && options.port === WINRM_HTTP_PORT) {
            return 'TLS is on but the port is 5985, the plain HTTP port of WinRM. The target will probably drop the connection. Use port 5986, or disable TLS.'
        }
        return undefined
    })

    // Switching TLS off moves a port that still has the HTTPS default to the
    // plain HTTP one, and back. Any other port is left alone, and so is a
    // target that is only opened.
    let lastPlainHttp: boolean | undefined
    $effect(() => {
        const previous = lastPlainHttp
        lastPlainHttp = plainHttp
        if (previous === undefined || previous === plainHttp) {
            return
        }
        if (plainHttp && options.port === DEFAULT_PORTS.WinRm) {
            options.port = WINRM_HTTP_PORT
        } else if (!plainHttp && options.port === WINRM_HTTP_PORT) {
            options.port = DEFAULT_PORTS.WinRm
        }
    })

    // The kinds carry different options: switching keeps the password and
    // drops what the new kind does not have. Ask at connect has no password,
    // so it never carries one over and a stored kind picked afterwards starts
    // with an empty one.
    function setKind(kind: Auth['kind']) {
        if (options.auth.kind === kind) {
            return
        }
        if (kind === 'AskAtConnect') {
            options.auth = {
                kind,
                protocol: WinRmAskProtocol.Basic,
                ttlMinutes: ASK_DEFAULT_TTL_MINUTES,
            }
            // An empty account name means the user supplies it. The server's
            // default for an absent name is "root", so the form always sends
            // the field.
            options.username = ''
            return
        }
        const password = storedAuth?.password ?? ''
        options.auth =
            kind === 'Negotiate'
                ? {
                      kind,
                      password,
                      allowNtlmFallback: false,
                  }
                : { kind, password }
    }
</script>

<Section title="Connection" id="connection">
    <div class="row">
        <div class="col-8">
            <FormGroup floating label="Target host">
                <input class="form-control" bind:value={options.host}>
            </FormGroup>
        </div>
        <div class="col-4">
            <FormGroup floating label="Target port">
                <input
                    class="form-control"
                    type="number"
                    bind:value={options.port}
                    min="1"
                    max="65535"
                    step="1"
                >
            </FormGroup>
        </div>
    </div>
    {#if portMismatch}
        <div class="alert alert-warning mt-2" role="alert">
            <strong>Check the port.</strong>
            {portMismatch}
        </div>
    {/if}
    <TlsConfiguration
        bind:value={options.tls}
        protocol={PostQuantumTargetProtocol.WinRm}
    />
    {#if !plainHttp}
        <CertificatePin
            host={options.host}
            port={options.port}
            bind:tls={options.tls}
        />
    {/if}
    {#if !options.tls.verify && !options.tls.pinnedSha256?.length && !plainHttp}
        <div class="alert alert-danger mt-2" role="alert">
            <strong>Certificate verification is off.</strong>
            {#if ask}
                Warpgate sends the password that the user enters when connecting
                to the target in HTTP Basic authentication, so anyone who can
                intercept or redirect the connection (a spoofed address or DNS
                name, a rogue host) receives it.
            {:else if negotiate}
                Warpgate cannot tell the target from an impostor: anyone who can
                intercept or redirect the connection (a spoofed address or DNS
                name, a rogue host) can answer the commands that clients send
                and read their output.
            {:else}
                Warpgate sends this target's stored password to the target in
                HTTP Basic authentication, so anyone who can intercept or
                redirect the connection (a spoofed address or DNS name, a rogue
                host) receives it.
            {/if}
            Turn verification on, and add the issuing CA with the certificate
            button if the target's certificate is a private one, or pin the
            target's certificate below.
        </div>
    {/if}
    <HelpText>
        Certificate verification is on by default. WinRM over HTTPS (port 5986)
        often starts with a self-signed certificate: add it, or its issuing CA,
        as a custom CA instead of switching verification off. With
        <em>Negotiate</em> authentication Warpgate can also use plain HTTP (port
        5985): set TLS to disabled, and every message is encrypted with the key
        of the authenticated session. Basic authentication always needs TLS.
    </HelpText>
    {#if plainHttp && ask}
        <div class="alert alert-danger mt-2" role="alert">
            <strong>Ask at connect needs TLS.</strong>
            It sends the password the user enters to the target in HTTP Basic
            authentication, which is never allowed over plain HTTP, so the
            target cannot be saved this way. Turn TLS on.
        </div>
    {:else if plainHttp && !negotiate}
        <div class="alert alert-danger mt-2" role="alert">
            <strong>Basic authentication needs TLS.</strong>
            It would send the stored password over plain HTTP, so the target
            cannot be saved this way. Turn TLS on, or choose Negotiate.
        </div>
    {/if}
    {#if plainHttp && negotiateAuth && !negotiateAuth.kdcUrl}
        <div class="alert alert-warning mt-2" role="alert">
            <strong>NTLM over plain HTTP.</strong>
            Without a KDC URL, Negotiate uses NTLM, and over port 5985 the
            exchange can be captured on the network and the account's password
            guessed offline from it. Messages are encrypted, but NTLM itself is
            weak. Prefer HTTPS (port 5986) or set a KDC URL for Kerberos.
            Warpgate logs a warning each time it connects to this target this
            way.
        </div>
    {/if}
</Section>

<Section title="Authentication" id="authentication">
    <FormGroup floating label="Authentication">
        <select
            class="form-control"
            value={options.auth.kind}
            onchange={e => {
                setKind(
                    (e.currentTarget as HTMLSelectElement)
                        .value as Auth['kind'],
                )
            }}
        >
            <option value="Basic">
                Basic (HTTPS only, must be enabled on the target)
            </option>
            <option value="Negotiate">Negotiate (Kerberos or NTLM)</option>
            <option value="ask_at_connect">
                Ask at connect (password not stored, HTTPS only)
            </option>
        </select>
    </FormGroup>
    <HelpText>
        {#if ask}
            The Windows password is <strong>not stored</strong>. The user enters
            it when connecting, with the
            <code>Connect-WarpgateSession</code> script. Warpgate keeps it in
            memory only, never writes it to disk, the database or the logs, and
            wipes it when the session ends or after the time limit below,
            whichever comes first. Warpgate then sends it to the target in HTTP
            Basic authentication over TLS (other methods are not available yet),
            so Basic has to be enabled on the target. This works on a
            single-node installation only: with several nodes the password
            cannot be supplied.
        {:else if negotiate}
            Negotiate works like a Windows client does: Kerberos when a KDC URL
            is set below, NTLM otherwise. The password is never sent, and
            WinRM's default settings accept it over both HTTP (5985) and HTTPS
            (5986).
        {:else}
            Basic sends the stored password to the target on every request. The
            target's WinRM service has to allow it (<code
                >winrm set winrm/config/service/auth
                @&#123;Basic="true"&#125;</code
            >), which Windows does not by default.
        {/if}
    </HelpText>

    <FormGroup floating label={ask ? 'Account name (optional)' : 'Username'}>
        <input
            class="form-control"
            bind:value={options.username}
            placeholder={ask ? 'asked at connect' : undefined}
            class:is-invalid={colonInAccount}
        >
    </FormGroup>
    {#if ask}
        <HelpText>
            Leave it empty and the user supplies the account name when
            connecting. Fill it in to pin the account: the user then can only
            supply the password for this account.
        </HelpText>
    {/if}

    <FormGroup floating label="Domain (optional)">
        <input class="form-control" bind:value={options.domain}>
    </FormGroup>

    {#if colonInAccount}
        <div class="alert alert-danger mt-2" role="alert">
            <strong>No colon in the account name or domain.</strong>
            Basic authentication separates the user name and the password with a
            colon, so the target cannot be saved with one here.
        </div>
    {/if}

    {#if askAuth}
        <FormGroup floating label="Keep the password for (minutes)">
            <input
                class="form-control"
                type="number"
                bind:value={askAuth.ttlMinutes}
                min="1"
                max={ASK_MAX_TTL_MINUTES}
                step="1"
            >
        </FormGroup>
        <HelpText>
            The longest time Warpgate holds the password after the user supplied
            it, from 1 to {ASK_MAX_TTL_MINUTES} minutes (12 hours). The default
            is {ASK_DEFAULT_TTL_MINUTES} (4 hours). Ending the session wipes it
            sooner, and after it expires the user has to run the script again.
            Terminal recordings can still hold what a user types in the session.
        </HelpText>
        {#if askTtlInvalid}
            <div class="alert alert-danger mt-2" role="alert">
                <strong
                    >The time must be from 1 to
                    {ASK_MAX_TTL_MINUTES} minutes.</strong
                >
            </div>
        {/if}
    {/if}

    {#if negotiateAuth}
        <FormGroup floating label="Kerberos KDC URL (optional)">
            <input
                class="form-control"
                bind:value={negotiateAuth.kdcUrl}
                placeholder="tcp://dc.example.com:88"
                pattern="(tcp|udp|https?)://.+"
                maxlength="2048"
            >
        </FormGroup>
        <HelpText>
            With a KDC URL (<code>tcp://dc:88</code>, <code>udp://dc:88</code>
            or a KDC proxy <code>https://</code> URL) Warpgate asks for a
            Kerberos ticket for <code>HTTP/&lt;host&gt;</code> and uses Kerberos
            only: when the ticket cannot be had, or the KDC cannot be reached,
            the connection fails unless you allow the NTLM fallback below.
            Without a KDC URL it uses NTLM. Kerberos needs a domain account (the
            domain above, or a user name like
            <code>user@corp.example.com</code>) and the host name below. An RDP
            target's KDC URL never falls back to NTLM.
        </HelpText>

        <FormGroup floating label="Kerberos host name (optional)">
            <input
                class="form-control"
                bind:value={negotiateAuth.spnHost}
                placeholder="server.corp.example.com"
                maxlength="253"
            >
        </FormGroup>
        <HelpText>
            The name the service principal <code>HTTP/&lt;name&gt;</code> is
            built from. Leave it empty to use the target host above. Set it when
            you connect by IP address or through a forwarded port, since
            Kerberos only works with the target's real host name.
        </HelpText>

        <FormGroup check>
            <input
                class="form-check-input"
                type="checkbox"
                id="allow-ntlm-fallback"
                bind:checked={negotiateAuth.allowNtlmFallback}
                disabled={!negotiateAuth.kdcUrl}
            >
            <label class="form-check-label" for="allow-ntlm-fallback">
                Allow falling back to NTLM when Kerberos fails
            </label>
        </FormGroup>
        <HelpText>
            Off by default. The KDC's error answers are not authenticated, so
            anyone who can disturb the traffic between Warpgate and the KDC
            could push the connection to NTLM and obtain a proof of the stored
            account that can be cracked offline or relayed. Turn this on only if
            the target must stay reachable when Kerberos is broken. Every
            fallback and every failed login to the target is written to the
            audit log (<code>WinRmTargetAuthentication1</code>). Without a KDC
            URL the connection uses NTLM anyway and this option does nothing.
        </HelpText>
    {/if}

    {#if storedAuth}
        <SecretRefInput
            bind:value={storedAuth.password}
            inlineLabel="Password"
            intendedUsage={{
                kind: 'Target',
                id,
                name,
            }}
        />
    {/if}
</Section>

<Section title="Requests" id="requests">
    <Input
        type="switch"
        label="Allow WMI/CIM requests"
        bind:checked={options.allowWmi}
    />
    <HelpText>
        Warpgate decodes shell traffic for the audit log but not WMI/CIM
        requests (<code>Get-CimInstance -ComputerName</code>,
        <code>wmic /node</code>), which can read the whole machine and start
        processes. They are refused unless you allow them here; allowed ones are
        logged with their action and resource, but not decoded.
    </HelpText>
</Section>
