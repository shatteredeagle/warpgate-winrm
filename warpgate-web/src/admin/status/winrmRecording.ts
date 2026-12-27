import type { Recording } from 'admin/lib/api'
import { fetchNdjson, fetchRangedLine } from 'admin/player/rangeStream'

// A `data.ndjson` line: one WS-Man exchange. The XML bodies are size-capped
// by the recorder and absent when the exchange carried none.
interface DataLine {
    time: string
    action?: string | null
    resource_uri?: string | null
    shell_id?: string | null
    command_id?: string | null
    request_xml?: string | null
    response_xml?: string | null
    http_status?: number | null
    fault?: string | null
    request_truncated?: boolean
    response_truncated?: boolean
}

// An `index.ndjson` line: an exchange's summary and the byte range of its data line
interface IndexLine {
    time: string
    action?: string | null
    resource_uri?: string | null
    shell_id?: string | null
    command_id?: string | null
    http_status?: number | null
    fault?: string | null
    offset: number
    length: number
}

export interface ExchangeBodies {
    request?: string
    response?: string
    truncated: boolean
}

export interface Exchange {
    timestamp: Date
    action?: string
    resourceUri?: string
    shellId?: string
    commandId?: string
    status?: number
    fault?: string
    bodies: () => Promise<ExchangeBodies>
}

// Newest first
export async function loadExchanges(recording: Recording): Promise<Exchange[]> {
    const base = `/@warpgate/admin/api/recordings/${recording.id}`
    const lines = await fetchNdjson<IndexLine>(`${base}/index`)
    return lines
        .map(line =>
            exchange(line, async () =>
                bodies(
                    await fetchRangedLine<DataLine>(
                        `${base}/data`,
                        line.offset,
                        line.length,
                    ),
                ),
            ),
        )
        .sort((a, b) => b.timestamp.getTime() - a.timestamp.getTime())
}

function exchange(
    line: IndexLine,
    load: () => Promise<ExchangeBodies>,
): Exchange {
    return {
        timestamp: new Date(line.time),
        action: line.action ?? undefined,
        resourceUri: line.resource_uri ?? undefined,
        shellId: line.shell_id ?? undefined,
        commandId: line.command_id ?? undefined,
        status: line.http_status ?? undefined,
        fault: line.fault ?? undefined,
        bodies: load,
    }
}

function bodies(line: DataLine): ExchangeBodies {
    return {
        request: line.request_xml ?? undefined,
        response: line.response_xml ?? undefined,
        truncated: !!(line.request_truncated || line.response_truncated),
    }
}

function escapeXml(text: string, attribute = false): string {
    const escaped = text
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
    return attribute ? escaped.replaceAll('"', '&quot;') : escaped
}

// Pretty-prints well-formed XML, and returns anything else (including a body
// cut by the size cap) as it is. Text, CDATA and comments are kept and
// escaped again, so the output reads the same as the document.
export function formatXml(xml: string): string {
    const doc = new DOMParser().parseFromString(xml, 'application/xml')
    if (doc.getElementsByTagName('parsererror').length > 0) {
        return xml
    }
    const out: string[] = []
    const walk = (node: Element, depth: number) => {
        const pad = '  '.repeat(depth)
        const attrs = Array.from(node.attributes)
            .map(a => ` ${a.name}="${escapeXml(a.value, true)}"`)
            .join('')
        if (node.children.length === 0) {
            const text = escapeXml(node.textContent ?? '')
            out.push(
                text
                    ? `${pad}<${node.tagName}${attrs}>${text}</${node.tagName}>`
                    : `${pad}<${node.tagName}${attrs}/>`,
            )
            return
        }
        out.push(`${pad}<${node.tagName}${attrs}>`)
        for (const child of Array.from(node.childNodes)) {
            if (child.nodeType === Node.ELEMENT_NODE) {
                walk(child as Element, depth + 1)
            } else if (child.nodeType === Node.COMMENT_NODE) {
                out.push(`${pad}  <!--${child.nodeValue}-->`)
            } else {
                const text = (child.nodeValue ?? '').trim()
                if (text) {
                    out.push(`${pad}  ${escapeXml(text)}`)
                }
            }
        }
        out.push(`${pad}</${node.tagName}>`)
    }
    walk(doc.documentElement, 0)
    return out.join('\n')
}
