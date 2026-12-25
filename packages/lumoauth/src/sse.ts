import { Readable } from 'node:stream';
import type { ReadableStream as NodeReadableStream } from 'node:stream/web';

/**
 * A Server-Sent Events reader that follows the HTML standard (lines end in
 * CR LF, LF or CR), and a writer for the events that it read.
 *
 * The proxy checks the tool lists in an event stream. That check only holds
 * when the proxy and the MCP client read the same events from the same
 * bytes. So the proxy does not pass the upstream's bytes on: it reads each
 * event, checks it, and writes it again in one plain form. What the client
 * receives is then exactly what the proxy read.
 */

export interface SseEvent {
    /** The event type; `undefined` means `message`. */
    event?: string;
    /** The data lines, joined with a line feed; `undefined` when the event has none. */
    data?: string;
    id?: string;
    retry?: string;
    /** Comment lines (they start with a colon), as keep-alives use them. */
    comments?: string[];
}

function emptyEvent(): SseEvent & { touched: boolean } {
    return { touched: false };
}

/** Read the events of a stream. An event that the stream does not finish is left out, as a client does. */
export async function* readSse(body: ReadableStream<Uint8Array>): AsyncGenerator<SseEvent> {
    const decoder = new TextDecoder('utf-8');
    let buffer = '';
    let first = true;
    let current = emptyEvent();

    function takeLine(line: string): SseEvent | undefined {
        if (line === '') {
            if (!current.touched) return undefined;
            const { touched: _touched, ...event } = current;
            current = emptyEvent();
            return event;
        }
        current.touched = true;
        if (line.startsWith(':')) {
            (current.comments ??= []).push(line.slice(1));
            return undefined;
        }
        const colon = line.indexOf(':');
        const field = colon < 0 ? line : line.slice(0, colon);
        let value = colon < 0 ? '' : line.slice(colon + 1);
        if (value.startsWith(' ')) value = value.slice(1);
        if (field === 'data') current.data = current.data === undefined ? value : `${current.data}\n${value}`;
        else if (field === 'event') current.event = value;
        else if (field === 'id') {
            if (!value.includes('\u0000')) current.id = value;
        } else if (field === 'retry') {
            if (/^[0-9]+$/.test(value)) current.retry = value;
        }
        // Any other field is ignored, as the standard says.
        return undefined;
    }

    function* drain(final: boolean): Generator<SseEvent> {
        for (;;) {
            const match = /\r\n|\n|\r/.exec(buffer);
            if (!match) return;
            // A CR at the very end may be the first half of CR LF: wait for more.
            if (match[0] === '\r' && match.index === buffer.length - 1 && !final) return;
            const line = buffer.slice(0, match.index);
            buffer = buffer.slice(match.index + match[0].length);
            const event = takeLine(line);
            if (event) yield event;
        }
    }

    for await (const chunk of Readable.fromWeb(body as unknown as NodeReadableStream<Uint8Array>)) {
        buffer += decoder.decode(chunk as Uint8Array, { stream: true });
        if (first && buffer.length > 0) {
            if (buffer.startsWith('\uFEFF')) buffer = buffer.slice(1);
            first = false;
        }
        yield* drain(false);
    }
    buffer += decoder.decode();
    yield* drain(true);
}

/** One line of a field value: a value cannot hold a line end. */
function oneLine(value: string): string {
    return value.replace(/[\r\n]+/g, ' ');
}

/** Write one event in a plain form: comments, `event`, `id`, `retry`, then the data lines. */
export function writeSse(event: SseEvent): string {
    const lines: string[] = [];
    for (const comment of event.comments ?? []) lines.push(`:${oneLine(comment)}`);
    if (event.event !== undefined) lines.push(`event: ${oneLine(event.event)}`);
    if (event.id !== undefined) lines.push(`id: ${oneLine(event.id)}`);
    if (event.retry !== undefined) lines.push(`retry: ${event.retry}`);
    if (event.data !== undefined) {
        for (const line of event.data.split(/\r\n|\n|\r/)) lines.push(`data: ${line}`);
    }
    return `${lines.join('\n')}\n\n`;
}
