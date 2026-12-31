import { spawn, type ChildProcess } from 'node:child_process';
import { connect } from 'node:net';

/** The credentials that `lumoauth` itself uses. The MCP server that it starts does not need them. */
const OWN_SECRETS = [
    'LUMOAUTH_MCP_SERVER_KEY',
    'LUMOAUTH_MCP_CLIENT_SECRET',
    'LUMOAUTH_AGENT_CLIENT_SECRET',
    'LUMOAUTH_AGENT_TOKEN',
    'AGENT_CLIENT_SECRET',
    // An administrator's key, which `lumoauth dev` uses to explain a refused request.
    'LUMOAUTH_API_KEY',
];

/**
 * The environment of the MCP server that `lumoauth` starts: our own, without
 * the credentials of `lumoauth`. `pass` names those that the server is to
 * have all the same (`--pass-env`).
 */
export function childEnvironment(pass: readonly string[] = []): Record<string, string> {
    const env: Record<string, string> = {};
    for (const [name, value] of Object.entries(process.env)) {
        // Windows ignores the case of a variable's name.
        if (value !== undefined && (!OWN_SECRETS.includes(name.toUpperCase()) || pass.includes(name))) env[name] = value;
    }
    return env;
}

/** Start the command that runs the upstream MCP server, sharing our stdio. */
export function startUpstream(command: string[], passEnv?: readonly string[]): ChildProcess {
    const [file, ...args] = command;
    return spawn(file, args, { stdio: 'inherit', env: childEnvironment(passEnv) });
}

function canConnect(host: string, port: number): Promise<boolean> {
    return new Promise((resolve) => {
        const socket = connect({ host, port });
        socket.setTimeout(1000);
        socket.once('connect', () => {
            socket.destroy();
            resolve(true);
        });
        socket.once('timeout', () => {
            socket.destroy();
            resolve(false);
        });
        socket.once('error', () => resolve(false));
    });
}

/** Wait until the upstream accepts TCP connections, or fail when its process exits. */
export async function waitForUpstream(url: string, child: ChildProcess | undefined, timeoutMs = 30_000): Promise<void> {
    const target = new URL(url);
    const host = target.hostname.replace(/^\[|\]$/g, '');
    const port = Number(target.port) || (target.protocol === 'https:' ? 443 : 80);
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (child && child.exitCode !== null) {
            throw new Error(`the upstream command exited with code ${child.exitCode} before it started listening`);
        }
        if (await canConnect(host, port)) return;
        await new Promise((resolve) => setTimeout(resolve, 250));
    }
    throw new Error(`nothing accepted connections at ${target.host} within ${Math.round(timeoutMs / 1000)} s`);
}
