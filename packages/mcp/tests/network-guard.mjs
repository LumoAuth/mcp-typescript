// Nothing in a test may leave this machine.
//
// The tests name the hosted address of LumoAuth as their issuer
// (`https://app.lumoauth.dev/orgs/acme/api/v1`) and answer every request to
// it from a fake. This module makes that a rule of the process: a connection
// to any host but this machine fails before a name is looked up or a byte is
// sent. Every test file of both packages imports it first, the `test`
// scripts load it with `--import`, and the processes that a test starts
// (the `lumoauth` binary, the stdio fixtures) load it through NODE_OPTIONS.
//
// The guard sits at the lowest level that Node offers: `Socket.connect`.
// `fetch`, `node:http`, `node:https`, `node:tls` and every library open
// their connections there. `fetch` is wrapped too, for an error that names
// the address.
import { appendFileSync } from 'node:fs';
import net from 'node:net';

const INSTALLED = Symbol.for('lumoauth.tests.network-guard');

/** `true` for this machine: `localhost`, `127.0.0.0/8` and `::1`. */
export function isLoopback(host) {
    if (typeof host !== 'string') return false;
    const name = host.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (name === 'localhost' || name === '::1' || name === '0:0:0:0:0:0:0:1') return true;
    const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(name);
    if (ipv4) return ipv4[1] === '127' && ipv4.slice(1).every((part) => Number(part) <= 255);
    const mapped = /^::ffff:(\d{1,3})\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.exec(name);
    return mapped !== null && mapped[1] === '127';
}

export class NetworkGuardError extends Error {
    constructor(target) {
        super(`network guard: a test tried to reach ${target}. Tests may only reach 127.0.0.1 and localhost.`);
        this.name = 'NetworkGuardError';
        this.code = 'ENETWORKGUARD';
    }
}

function refuse(target) {
    const error = new NetworkGuardError(target);
    // A line for the person who runs the suite, also when the code under test catches the error.
    try {
        process.stderr.write(`${error.message}\n`);
        const log = process.env.LUMOAUTH_TEST_NETWORK_LOG;
        if (log) appendFileSync(log, `${new Date().toISOString()} pid ${process.pid} ${target}\n${new Error().stack}\n`);
    } catch {
        // The refusal does not depend on the log.
    }
    return error;
}

/** The host that `Socket.connect(...args)` would connect to; `undefined` for a pipe (a path on this machine). */
function connectTarget(args) {
    // Node's own callers pass one array of already normalized arguments.
    const list = Array.isArray(args[0]) ? args[0] : args;
    const first = list[0];
    if (typeof first === 'object' && first !== null) {
        if (typeof first.path === 'string' && first.path !== '') return undefined;
        return { host: first.host ?? first.hostname ?? 'localhost', port: first.port };
    }
    if (typeof first === 'string' && !/^\d+$/.test(first.trim())) return undefined;
    return { host: typeof list[1] === 'string' ? list[1] : 'localhost', port: first };
}

if (!globalThis[INSTALLED]) {
    globalThis[INSTALLED] = true;

    const connect = net.Socket.prototype.connect;
    net.Socket.prototype.connect = function guardedConnect(...args) {
        const target = connectTarget(args);
        if (target && !isLoopback(target.host)) throw refuse(`${target.host}:${target.port ?? ''}`);
        return connect.apply(this, args);
    };

    const realFetch = globalThis.fetch;
    globalThis.fetch = function guardedFetch(input, init) {
        let url;
        try {
            url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
        } catch {
            return realFetch(input, init);
        }
        if (url.protocol !== 'http:' && url.protocol !== 'https:') return realFetch(input, init);
        if (!isLoopback(url.hostname)) return Promise.reject(refuse(`${url.origin}${url.pathname}`));
        return realFetch(input, init);
    };

    // The processes that a test starts load the guard too.
    const option = `--import=${import.meta.url}`;
    const current = process.env.NODE_OPTIONS ?? '';
    if (!current.includes(option)) process.env.NODE_OPTIONS = `${current} ${option}`.trim();
}

/** The environment for a process that a test starts with an environment of its own. */
export function guardedEnv(env = {}) {
    return {
        ...env,
        NODE_OPTIONS: process.env.NODE_OPTIONS,
        ...(process.env.LUMOAUTH_TEST_NETWORK_LOG ? { LUMOAUTH_TEST_NETWORK_LOG: process.env.LUMOAUTH_TEST_NETWORK_LOG } : {}),
    };
}
