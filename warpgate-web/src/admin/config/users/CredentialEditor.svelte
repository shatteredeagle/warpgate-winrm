<script lang="ts" module>
    export type ExistingCredential =
        | ({
              kind: typeof CredentialKind.Password
          } & ExistingPasswordCredential)
        | ({ kind: typeof CredentialKind.Sso } & ExistingSsoCredential)
        | ({
              kind: typeof CredentialKind.KerberosPrincipal
          } & ExistingKerberosCredential)
        | ({
              kind: typeof CredentialKind.PublicKey
          } & ExistingPublicKeyCredential)
        | ({
              kind: typeof CredentialKind.Certificate
          } & ExistingCertificateCredential)
        | ({ kind: typeof CredentialKind.Totp } & ExistingOtpCredential)
</script>

<script lang="ts">
    import {
        faCertificate,
        faIdBadge,
        faKey,
        faKeyboard,
        faMobileScreen,
        faTicket,
    } from '@fortawesome/free-solid-svg-icons'
    import { Button, Tooltip } from '@sveltestrap/sveltestrap'
    import {
        api,
        CredentialKind,
        type ExistingCertificateCredential,
        type ExistingKerberosCredential,
        type ExistingOtpCredential,
        type ExistingPasswordCredential,
        type ExistingPublicKeyCredential,
        type ExistingSsoCredential,
        type ParameterValues,
        type UserRequireCredentialsPolicy,
    } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import CredentialUsedStateBadge from 'common/CredentialUsedStateBadge.svelte'
    import EmptyState from 'common/EmptyState.svelte'
    import Loadable from 'common/Loadable.svelte'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import {
        abbreviatePublicKey,
        getEffectivePossibleCredentials,
    } from 'common/protocols'
    import Fa from 'svelte-fa'
    import CertificateCredentialModal from '../../CertificateCredentialModal.svelte'
    import CreateOtpModal from '../../CreateOtpModal.svelte'
    import CreatePasswordModal from '../../CreatePasswordModal.svelte'
    import KerberosCredentialModal from '../../KerberosCredentialModal.svelte'
    import PublicKeyCredentialModal from '../../PublicKeyCredentialModal.svelte'
    import SsoCredentialModal from '../../SsoCredentialModal.svelte'
    import AuthPolicyEditor from './AuthPolicyEditor.svelte'

    interface Props {
        userId: string
        username: string
        credentialPolicy: UserRequireCredentialsPolicy
        ldapLinked?: boolean
    }
    let {
        userId,
        username,
        credentialPolicy = $bindable(),
        ldapLinked = false,
    }: Props = $props()

    let credentials: ExistingCredential[] = $state([])
    let globalParameters: ParameterValues | undefined = $state()

    let creatingPassword = $state(false)
    let creatingOtp = $state(false)
    let editingSsoCredential = $state(false)
    let editingSsoCredentialInstance: ExistingSsoCredential | null =
        $state(null)
    let editingKerberosCredential = $state(false)
    let editingKerberosCredentialInstance: ExistingKerberosCredential | null =
        $state(null)
    let editingPublicKeyCredential = $state(false)
    let editingPublicKeyCredentialInstance: ExistingPublicKeyCredential | null =
        $state(null)
    let editingCertificateCredential = $state(false)

    const loadPromise = load()

    async function load() {
        await Promise.all([
            loadPasswords(),
            loadSso(),
            loadKerberos(),
            loadPublicKeys(),
            loadCertificates(),
            loadOtp(),
            loadParameters(),
        ])
    }

    async function loadParameters() {
        globalParameters = await api.getParameters({})
    }

    async function loadPasswords() {
        credentials.push(
            ...(await api.getPasswordCredentials({ userId })).map(c => ({
                kind: CredentialKind.Password,
                ...c,
            })),
        )
    }

    async function loadSso() {
        credentials.push(
            ...(await api.getSsoCredentials({ userId })).map(c => ({
                kind: CredentialKind.Sso,
                ...c,
            })),
        )
    }

    async function loadKerberos() {
        credentials.push(
            ...(await api.getKerberosCredentials({ userId })).map(c => ({
                kind: CredentialKind.KerberosPrincipal,
                ...c,
            })),
        )
    }

    async function loadPublicKeys() {
        credentials.push(
            ...(await api.getPublicKeyCredentials({ userId })).map(c => ({
                kind: CredentialKind.PublicKey,
                ...c,
            })),
        )
    }

    async function loadCertificates() {
        credentials.push(
            ...(await api.getCertificateCredentials({ userId })).map(c => ({
                kind: CredentialKind.Certificate,
                ...c,
            })),
        )
    }

    async function loadOtp() {
        credentials.push(
            ...(await api.getOtpCredentials({ userId })).map(c => ({
                kind: CredentialKind.Totp,
                ...c,
            })),
        )
    }

    async function deleteCredential(credential: ExistingCredential) {
        if (credential.kind === CredentialKind.Certificate) {
            if (
                !confirm(
                    'Permanently revoke certificate? This cannot be undone.',
                )
            ) {
                return
            }
        }

        credentials = credentials.filter(c => c !== credential)

        if (credential.kind === CredentialKind.Password) {
            await api.deletePasswordCredential({
                id: credential.id,
                userId,
            })
        }
        if (credential.kind === CredentialKind.Sso) {
            await api.deleteSsoCredential({
                id: credential.id,
                userId,
            })
        }
        if (credential.kind === CredentialKind.KerberosPrincipal) {
            await api.deleteKerberosCredential({
                id: credential.id,
                userId,
            })
        }
        if (credential.kind === CredentialKind.PublicKey) {
            await api.deletePublicKeyCredential({
                id: credential.id,
                userId,
            })
        }
        if (credential.kind === CredentialKind.Certificate) {
            await api.revokeCertificateCredential({
                id: credential.id,
                userId,
            })
        }
        if (credential.kind === CredentialKind.Totp) {
            await api.deleteOtpCredential({
                id: credential.id,
                userId,
            })
        }
    }

    async function createPassword(password: string) {
        const credential = await api.createPasswordCredential({
            userId,
            newPasswordCredential: {
                password,
            },
        })
        credentials.push({
            kind: CredentialKind.Password,
            ...credential,
        })
    }

    async function createOtp(secretKey: number[]) {
        const credential = await api.createOtpCredential({
            userId,
            newOtpCredential: {
                secretKey,
            },
        })
        credentials.push({
            kind: CredentialKind.Totp,
            ...credential,
        })

        // Automatically set up a 2FA policy when adding an OTP
        for (const protocol of ['http', 'ssh'] as ('http' | 'ssh')[]) {
            for (const ck of [
                CredentialKind.Password,
                CredentialKind.PublicKey,
            ]) {
                const effectiveCreds = getEffectivePossibleCredentials(
                    protocol,
                    globalParameters,
                )
                if (
                    !credentialPolicy[protocol] &&
                    credentials.some(x => x.kind === ck) &&
                    effectiveCreds.has(ck)
                ) {
                    credentialPolicy = {
                        ...(credentialPolicy ?? {}),
                        [protocol]: [ck, CredentialKind.Totp],
                    }
                }
            }
        }
    }

    async function saveSsoCredential(
        provider: string | null,
        email: string | null,
        subject: string | null,
    ) {
        if (editingSsoCredentialInstance) {
            editingSsoCredentialInstance.provider = provider ?? undefined
            editingSsoCredentialInstance.email = email ?? undefined
            editingSsoCredentialInstance.subject = subject ?? undefined
            await api.updateSsoCredential({
                userId,
                id: editingSsoCredentialInstance.id,
                newSsoCredential: editingSsoCredentialInstance,
            })
        } else {
            const credential = await api.createSsoCredential({
                userId,
                newSsoCredential: {
                    provider: provider ?? undefined,
                    email: email ?? undefined,
                    subject: subject ?? undefined,
                },
            })
            credentials.push({
                kind: CredentialKind.Sso,
                ...credential,
            })
        }
        editingSsoCredential = false
        editingSsoCredentialInstance = null
    }

    async function saveKerberosCredential(
        principal: string,
        boundSid: string,
        bindOnNextLogin: boolean,
    ) {
        const newKerberosCredential = {
            principal,
            // an empty value removes an existing binding on update; omitting the field would keep it
            boundSid,
            bindOnNextLogin: !boundSid && bindOnNextLogin,
        }
        if (editingKerberosCredentialInstance) {
            const updated = await api.updateKerberosCredential({
                userId,
                id: editingKerberosCredentialInstance.id,
                updateKerberosCredential: newKerberosCredential,
            })
            editingKerberosCredentialInstance.principal = updated.principal
            editingKerberosCredentialInstance.boundSid = updated.boundSid
            editingKerberosCredentialInstance.bindOnNextLogin =
                updated.bindOnNextLogin
        } else {
            const credential = await api.createKerberosCredential({
                userId,
                newKerberosCredential,
            })
            credentials.push({
                kind: CredentialKind.KerberosPrincipal,
                ...credential,
            })
        }
        editingKerberosCredential = false
        editingKerberosCredentialInstance = null
    }

    async function savePublicKeyCredential(
        label: string,
        opensshPublicKey: string,
    ) {
        if (editingPublicKeyCredentialInstance) {
            editingPublicKeyCredentialInstance.label = label
            editingPublicKeyCredentialInstance.opensshPublicKey =
                opensshPublicKey
            await api.updatePublicKeyCredential({
                userId,
                id: editingPublicKeyCredentialInstance.id,
                newPublicKeyCredential: editingPublicKeyCredentialInstance,
            })
        } else {
            const credential = await api.createPublicKeyCredential({
                userId,
                newPublicKeyCredential: {
                    label,
                    opensshPublicKey,
                },
            })
            credentials.push({
                kind: CredentialKind.PublicKey,
                ...credential,
            })
        }
        editingPublicKeyCredential = false
        editingPublicKeyCredentialInstance = null
    }

    async function saveCertificateCredential(
        label: string,
        publicKeyPem: string,
    ) {
        const response = await api.issueCertificateCredential({
            userId,
            issueCertificateCredentialRequest: {
                label,
                publicKeyPem,
            },
        })

        credentials.push({
            kind: CredentialKind.Certificate,
            ...response.credential,
        })

        return response
    }
</script>

<div class="d-flex mt-4 mb-2 header">
    <h4 class="m-0">Credentials</h4>
    <span class="ms-auto"></span>
    {#if $adminPermissions.usersEdit}
        <Button
            size="sm"
            color="link"
            on:click={() => (creatingPassword = true)}
        >
            Add password
        </Button>
        <Button
            size="sm"
            color="link"
            on:click={() => {
                editingCertificateCredential = true
            }}
        >
            Issue certificate
        </Button>
        <Button
            id="addPublicKeyCredentialButton"
            size="sm"
            color="link"
            on:click={() => {
                if (ldapLinked) {
                    return
                }
                editingPublicKeyCredentialInstance = null
                editingPublicKeyCredential = true
            }}
            title={ldapLinked ? 'SSH keys are managed by LDAP' : ''}
        >
            Add public key
        </Button>
        <Tooltip delay="250" target="addPublicKeyCredentialButton" animation>
            Public key credentials will be loaded from LDAP
        </Tooltip>

        <Button size="sm" color="link" on:click={() => (creatingOtp = true)}>
            Add OTP
        </Button>
        <Button
            size="sm"
            color="link"
            on:click={() => {
                editingSsoCredentialInstance = null
                editingSsoCredential = true
            }}
        >
            Add SSO
        </Button>
        <Button
            size="sm"
            color="link"
            on:click={() => {
                editingKerberosCredentialInstance = null
                editingKerberosCredential = true
            }}
        >
            Add Kerberos principal
        </Button>
    {/if}
</div>

<OnboardingHint>
    This is how this user will authenticate themselves against Warpgate's native
    protocol endpoints.
</OnboardingHint>

<Loadable promise={loadPromise}>
    {#if credentials.length === 0}
        <EmptyState
            title="No credentials added"
            hint="Users need credentials to authenticate with Warpgate"
        />
    {/if}
    <div class="list-group list-group-flush mb-3">
        {#each credentials as credential (credential.id)}
            <div class="list-group-item credential gap-2">
                {#if credential.kind === CredentialKind.Password}
                    <Fa fw icon={faKeyboard} />
                    <span class="label me-auto">Password</span>
                {/if}
                {#if credential.kind === 'PublicKey'}
                    <Fa fw icon={faKey} />
                    <div class="main me-auto">
                        <div class="label d-flex align-items-center">
                            {credential.label}
                        </div>
                        <small class="d-block text-muted"
                            >{abbreviatePublicKey(
                                credential.opensshPublicKey,
                            )}</small
                        >
                    </div>
                    <CredentialUsedStateBadge {credential} />
                {/if}
                {#if credential.kind === CredentialKind.Certificate}
                    <Fa fw icon={faCertificate} />
                    <div class="main me-auto abbreviate">
                        <div class="label d-flex align-items-center">
                            {credential.label}
                        </div>
                        <small class="d-block text-muted abbreviate">
                            SHA-256:
                            <code>{credential.fingerprint}</code>
                        </small>
                    </div>
                    <CredentialUsedStateBadge {credential} />
                {/if}
                {#if credential.kind === 'Totp'}
                    <Fa fw icon={faMobileScreen} />
                    <span class="label me-auto">One-time password</span>
                {/if}
                {#if credential.kind === CredentialKind.Sso}
                    <Fa fw icon={faIdBadge} />
                    <span class="label">Single sign-on</span>
                    <span class="text-muted me-auto">
                        {[
                            credential.email,
                            credential.subject && `sub ${credential.subject}`,
                        ]
                            .filter(Boolean)
                            .join(' · ')}
                        {#if credential.provider}
                            ({credential.provider})
                        {/if}
                    </span>
                {/if}

                {#if credential.kind === CredentialKind.KerberosPrincipal}
                    <Fa fw icon={faTicket} />
                    <span class="label">Kerberos principal</span>
                    <span class="text-muted me-auto"
                        >{credential.principal}
                        {#if credential.boundSid}
                            <span class="ms-2" title="Bound to this account SID"
                                >({credential.boundSid})</span
                            >
                        {:else if credential.bindOnNextLogin}
                            <span class="ms-2"
                                >(binds to the SID of the next login)</span
                            >
                        {:else}
                            <span class="ms-2">(not bound to an SID)</span>
                        {/if}</span
                    >
                {/if}

                {#if credential.kind === CredentialKind.PublicKey ||
                    credential.kind === CredentialKind.Sso ||
                    credential.kind === CredentialKind.KerberosPrincipal}
                    <Button
                        class="px-0"
                        color="link"
                        disabled={credential.kind ===
                            CredentialKind.PublicKey &&
                            (ldapLinked || !$adminPermissions.usersEdit)}
                        onclick={e => {
                            if (
                                credential.kind ===
                                CredentialKind.KerberosPrincipal
                            ) {
                                editingKerberosCredentialInstance = credential
                                editingKerberosCredential = true
                            }
                            if (credential.kind === CredentialKind.Sso) {
                                editingSsoCredentialInstance = credential
                                editingSsoCredential = true
                            }
                            if (credential.kind === CredentialKind.PublicKey) {
                                editingPublicKeyCredentialInstance = credential
                                editingPublicKeyCredential = true
                            }
                            e.preventDefault()
                        }}
                    >
                        Change
                    </Button>
                {/if}
                <Button
                    class="px-0"
                    color="link"
                    disabled={credential.kind === CredentialKind.PublicKey &&
                        (ldapLinked || !$adminPermissions.usersEdit)}
                    onclick={e => {
                        deleteCredential(credential)
                        e.preventDefault()
                    }}
                >
                    Delete
                </Button>
            </div>
        {/each}
    </div>

    <h4>Auth policy</h4>

    <OnboardingHint>
        Auth policy decides which minimum set of credentials is required for
        each protocol. For example, you can force SSH authentication to require
        both a key and an OTP (given the user has them).
    </OnboardingHint>

    <AuthPolicyEditor
        bind:value={credentialPolicy}
        existingCredentials={credentials}
        {globalParameters}
    />
</Loadable>

{#if creatingPassword}
    <CreatePasswordModal
        bind:isOpen={creatingPassword}
        create={createPassword}
    />
{/if}

{#if creatingOtp}
    <CreateOtpModal bind:isOpen={creatingOtp} {username} create={createOtp} />
{/if}

{#if editingSsoCredential}
    <SsoCredentialModal
        bind:isOpen={editingSsoCredential}
        instance={editingSsoCredentialInstance}
        save={saveSsoCredential}
    />
{/if}

{#if editingKerberosCredential}
    <KerberosCredentialModal
        bind:isOpen={editingKerberosCredential}
        instance={editingKerberosCredentialInstance}
        save={saveKerberosCredential}
    />
{/if}

{#if editingPublicKeyCredential}
    <PublicKeyCredentialModal
        bind:isOpen={editingPublicKeyCredential}
        instance={editingPublicKeyCredentialInstance ?? undefined}
        save={savePublicKeyCredential}
    />
{/if}

{#if editingCertificateCredential}
    <CertificateCredentialModal
        bind:isOpen={editingCertificateCredential}
        save={saveCertificateCredential}
        {username}
        onClose={() => {
            editingCertificateCredential = false
        }}
    />
{/if}

<style lang="scss">
    .credential {
        display: flex;
        align-items: center;

        .label:not(:first-child), .main {
            margin-left: .75rem;
        }
    }

    .header {
        align-items: center;
    }

    @media (max-width: 720px) {
        .header {
            flex-direction: column;
            align-items: start;
        }
    }
</style>
