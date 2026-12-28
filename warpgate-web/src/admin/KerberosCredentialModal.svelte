<script lang="ts">
    import {
        Button,
        Form,
        FormGroup,
        Input,
        Modal,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import type { ExistingKerberosCredential } from './lib/api'

    interface Props {
        isOpen: boolean
        instance: ExistingKerberosCredential | null
        save: (
            principal: string,
            boundSid: string,
            bindOnNextLogin: boolean,
        ) => void
    }

    let { isOpen = $bindable(true), instance, save }: Props = $props()

    let principal: string = $state('')
    let boundSid: string = $state('')
    let bindOnNextLogin = $state(false)
    let validated = $state(false)

    function _save() {
        isOpen = false
        save(principal.trim(), boundSid.trim(), bindOnNextLogin)
    }

    function _cancel() {
        isOpen = false
    }
</script>

<Modal
    toggle={_cancel}
    {isOpen}
    on:open={() => {
        if (instance) {
            principal = instance.principal
            boundSid = instance.boundSid ?? ''
            bindOnNextLogin = instance.bindOnNextLogin
        }
    }}
>
    <Form
        {validated}
        on:submit={e => {
            _save()
            e.preventDefault()
        }}
    >
        <ModalBody>
            <FormGroup floating label="Kerberos principal" spacing="0">
                <Input
                    type="text"
                    required
                    maxlength={255}
                    pattern=".+@.+"
                    placeholder="alice@EXAMPLE.COM"
                    bind:value={principal}
                />
            </FormGroup>
            <FormGroup
                floating
                label="Bound account SID (optional)"
                class="mt-3"
                spacing="0"
            >
                <Input
                    type="text"
                    maxlength={255}
                    pattern={'[sS]-1-[0-9]+(-[0-9]+)+'}
                    placeholder="S-1-5-21-1111111111-2222222222-3333333333-1105"
                    bind:value={boundSid}
                />
            </FormGroup>
            <small class="text-muted d-block mt-2">
                A ticket is only accepted when the PAC in it names this SID, so
                an account that is deleted and created again under the same name
                cannot use the credential. In PowerShell:
                <code>Get-ADUser alice | select SID</code>. Leave empty to
                accept by name alone.
            </small>
            <div class="form-check form-switch mt-2">
                <input
                    class="form-check-input"
                    type="checkbox"
                    id="kerberos-bind-next"
                    disabled={boundSid.trim() !== ''}
                    bind:checked={bindOnNextLogin}
                >
                <label class="form-check-label" for="kerberos-bind-next">
                    Bind to the SID of the next successful login
                </label>
            </div>
            <small class="text-muted d-block mt-2">
                The user can log in to WinRM targets with a Kerberos ticket for
                this principal (user@REALM, ASCII only). The user part and the
                realm are compared ignoring case, and the realm is stored in
                upper case. The policy for WinRM must allow the Kerberos factor.
            </small>
        </ModalBody>
        <ModalFooter>
            <Button
                type="submit"
                color="primary"
                class="modal-button"
                on:click={() => (validated = true)}
            >
                Save
            </Button>

            <Button class="modal-button" color="secondary" on:click={_cancel}>
                Cancel
            </Button>
        </ModalFooter>
    </Form>
</Modal>
