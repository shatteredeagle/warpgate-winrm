<script lang="ts">
    import { Badge } from '@sveltestrap/sveltestrap'
    import DelayedSpinner from 'common/DelayedSpinner.svelte'
    import { stringifyError } from 'common/errors'
    import {
        type Exchange,
        type ExchangeBodies,
        formatXml,
    } from './winrmRecording'

    interface Props {
        exchange: Exchange
    }

    let { exchange }: Props = $props()

    let bodies: ExchangeBodies | null = $state(null)
    let error: string | null = $state(null)

    // Bodies are fetched on first open. A failed fetch is retried on the next open
    async function load(event: Event) {
        if (bodies || !(event.currentTarget as HTMLDetailsElement).open) {
            return
        }
        error = null
        try {
            bodies = await exchange.bodies()
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    function isSuccessStatus(status: number) {
        return status >= 200 && status < 300
    }

    // The last path segment of an action URI is its readable name
    function actionName(action: string) {
        return action.split('/').pop() || action
    }
</script>

<div class="item">
    <div class="d-flex align-items-center gap-2">
        {#if exchange.status}
            <Badge
                color={isSuccessStatus(exchange.status) ? 'success' : 'danger'}
            >
                {exchange.status}
            </Badge>
        {/if}
        {#if exchange.action}
            <Badge color="info" title={exchange.action}>
                {actionName(exchange.action)}
            </Badge>
        {/if}
        {#if exchange.fault}
            <Badge color="danger">fault</Badge>
        {/if}
        {#if exchange.resourceUri}
            <code class="text-break">{exchange.resourceUri}</code>
        {/if}
        <div class="text-muted ms-auto">
            {exchange.timestamp.toLocaleString()}
        </div>
    </div>

    {#if exchange.shellId || exchange.commandId}
        <div class="meta text-muted">
            {#if exchange.shellId}
                Shell <code>{exchange.shellId}</code>
            {/if}
            {#if exchange.commandId}
                Command <code>{exchange.commandId}</code>
            {/if}
        </div>
    {/if}
    {#if exchange.fault}
        <div class="meta text-danger">{exchange.fault}</div>
    {/if}

    <details class="contents" ontoggle={load}>
        <summary>Request and response XML</summary>
        {#if error}
            <div class="text-danger">{error}</div>
        {:else if !bodies}
            <DelayedSpinner />
        {:else}
            {#if bodies.request}
                <div>Request</div>
                <pre>{formatXml(bodies.request)}</pre>
            {/if}
            {#if bodies.response}
                <div>Response</div>
                <pre>{formatXml(bodies.response)}</pre>
            {/if}
            {#if bodies.truncated}
                <div class="text-muted">
                    A body above the size limit was cut when it was recorded.
                </div>
            {/if}
            {#if !bodies.request && !bodies.response}
                <div class="text-muted">No body</div>
            {/if}
        {/if}
    </details>
</div>

<style lang="scss">
    .item .contents {
        margin-left: 7rem;
        margin-bottom: 1rem;
    }

    .item .meta {
        margin-left: 7rem;
    }
</style>
