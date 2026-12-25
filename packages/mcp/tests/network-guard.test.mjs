// The guard that keeps every test on this machine (see ./network-guard.mjs).
// The addresses here are reserved ones that lead nowhere: a name under
// `.invalid` (RFC 6761) and an address of TEST-NET-1 (RFC 5737).
import { NetworkGuardError, guardedEnv, isLoopback } from './network-guard.mjs';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { promisify } from 'node:util';
import { describe, test } from 'node:test';

const run = promisify(execFile);

describe('network guard', () => {
    test('only this machine counts as reachable', () => {
        for (const host of ['localhost', 'LOCALHOST', '127.0.0.1', '127.8.9.10', '::1', '[::1]', '::ffff:127.0.0.1']) assert.equal(isLoopback(host), true, host);
        for (const host of ['app.lumoauth.dev', 'localhost.example.com', '128.0.0.1', '10.0.0.1', '192.168.1.1', '0.0.0.0', '::', '1.127.0.0', '127.0.0.1.example.com', '', undefined]) {
            assert.equal(isLoopback(host), false, String(host));
        }
    });

    test('fetch to another host is refused, with the address in the error', async () => {
        await assert.rejects(fetch('https://guard-test.invalid/orgs/acme/api/v1/jit/redeem', { method: 'POST', body: '{}' }), (error) => {
            assert.ok(error instanceof NetworkGuardError);
            assert.match(error.message, /https:\/\/guard-test\.invalid\/orgs\/acme\/api\/v1\/jit\/redeem/);
            return true;
        });
        await assert.rejects(fetch(new URL('http://192.0.2.1/')), NetworkGuardError);
        await assert.rejects(fetch(new Request('https://guard-test.invalid/')), NetworkGuardError);
    });

    test('node:http, node:https, node:net and node:tls are refused before a name is looked up', async () => {
        const failed = (start) =>
            new Promise((resolve) => {
                try {
                    const made = start();
                    made.on('error', resolve);
                    made.end?.();
                } catch (error) {
                    resolve(error);
                }
            });
        for (const start of [
            () => http.request('http://guard-test.invalid/'),
            () => http.get({ host: 'guard-test.invalid', port: 80, path: '/' }),
            () => https.request('https://guard-test.invalid/'),
            () => https.get({ hostname: '192.0.2.1', port: 443, path: '/' }),
            () => net.connect(443, 'guard-test.invalid'),
            () => net.connect({ host: '192.0.2.1', port: 443 }),
            () => net.createConnection(80, '192.0.2.1'),
            () => tls.connect(443, 'guard-test.invalid'),
            () => tls.connect({ host: '192.0.2.1', port: 443 }),
            () => new net.Socket().connect(80, 'guard-test.invalid'),
        ]) {
            const error = await failed(start);
            assert.equal(error?.code, 'ENETWORKGUARD', `${start}: ${error}`);
        }
    });

    test('this machine stays reachable', async () => {
        const server = http.createServer((req, res) => res.end('ok'));
        await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
        try {
            const { port } = server.address();
            assert.equal(await (await fetch(`http://127.0.0.1:${port}/`)).text(), 'ok');
            assert.equal(await (await fetch(`http://localhost:${port}/`).catch(() => fetch(`http://127.0.0.1:${port}/`))).text(), 'ok');
        } finally {
            server.close();
            server.closeAllConnections?.();
        }
    });

    test('a process that a test starts is guarded too: with the inherited environment, and with an environment of its own', async () => {
        const code = "fetch('https://guard-test.invalid/').then(() => console.log('SENT'), (error) => console.log(error.code ?? error.cause?.code ?? error.message))";
        const inherited = await run(process.execPath, ['-e', code]);
        assert.equal(inherited.stdout.trim(), 'ENETWORKGUARD');
        const own = await run(process.execPath, ['-e', code], { env: guardedEnv({ PATH: process.env.PATH }) });
        assert.equal(own.stdout.trim(), 'ENETWORKGUARD');
    });
});
