/**
 * A refusal with its HTTP status, `WWW-Authenticate` value and JSON body.
 *
 * `answer` is set for a refused `tools/call`: the adapters then send its
 * `document` (a JSON-RPC tool result with `isError`) in place of `body`, with
 * the status of the challenge (200), so that the client shows the refusal as
 * a tool error. `body` names the reason in both cases.
 */
export class LumoAuthChallenge extends Error {
    constructor(
        public readonly status: number,
        public readonly wwwAuthenticate: string | undefined,
        public readonly body: { error: string; error_description?: string },
        public readonly answer?: { document: unknown; headers?: Record<string, string> },
    ) {
        super(body.error_description ?? body.error);
        this.name = 'LumoAuthChallenge';
    }
}

/** A small HTTP answer that the Node and fetch adapters render. */
export interface SimpleResponse {
    status: number;
    headers: Record<string, string>;
    body?: string;
}
