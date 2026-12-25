import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, type KeyObject } from 'node:crypto';
import { LumoAuthConfigError } from '@lumoauth/shared';

/**
 * The MCP server's key (`LUMOAUTH_MCP_SERVER_KEY`).
 *
 * The text form is `lmsk_` and the base64url form of a 32-byte Ed25519 seed.
 * The key never leaves this process. For each request to LumoAuth the
 * package signs a new short assertion (a JWT, `alg: EdDSA`) with it, and
 * LumoAuth checks the signature with the public key that it stores for the
 * MCP server. An assertion is never sent twice: LumoAuth accepts it for one
 * request where the request changes something.
 *
 * This module needs `node:crypto` with Ed25519: Node 20 or later, Bun, Deno.
 */

const KEY_PREFIX = 'lmsk_';
/** PKCS#8 header of an Ed25519 private key; the 32-byte seed follows it. */
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
/** Seconds that an assertion is valid. LumoAuth refuses a longer one. */
const ASSERTION_LIFETIME = 60;

export const SERVER_KEY_HINT =
    'Copy the key from the MCP server\'s page in the LumoAuth portal ("Server key") and set LUMOAUTH_MCP_SERVER_KEY to it.';

const b64url = (value: Buffer | string): string => Buffer.from(value).toString('base64url');

export class ServerKey {
    /** The first 16 hexadecimal characters of SHA-256 over the raw public key. */
    readonly kid: string;
    private readonly key: KeyObject;

    private constructor(seed: Buffer) {
        this.key = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: 'der', type: 'pkcs8' });
        const publicJwk = createPublicKey(this.key).export({ format: 'jwk' }) as { x?: string };
        const rawPublicKey = Buffer.from(publicJwk.x ?? '', 'base64url');
        this.kid = createHash('sha256').update(rawPublicKey).digest('hex').slice(0, 16);
    }

    /**
     * Read the text form. A value of another shape is a configuration error.
     * The message never repeats the value.
     */
    static parse(text: string): ServerKey {
        const value = typeof text === 'string' ? text.trim() : '';
        const body = value.startsWith(KEY_PREFIX) ? value.slice(KEY_PREFIX.length) : '';
        const seed = /^[A-Za-z0-9_-]{43}$/.test(body) ? Buffer.from(body, 'base64url') : undefined;
        if (!seed || seed.length !== 32) {
            throw new LumoAuthConfigError(
                `LUMOAUTH_MCP_SERVER_KEY is not a server key: a key starts with ${KEY_PREFIX} and has 48 characters. ${SERVER_KEY_HINT}`,
            );
        }
        return new ServerKey(seed);
    }

    /**
     * A new assertion for one request to LumoAuth as the MCP server
     * `serverId`: a compact JWS for the audience `issuer`, valid for 60
     * seconds, with an identifier (`jti`) of its own. Sign one for every
     * request, also when a request is tried again.
     *
     * @param now Seconds since the epoch.
     */
    assertion(serverId: string, issuer: string, now: number = Math.floor(Date.now() / 1000)): string {
        const header = b64url(JSON.stringify({ alg: 'EdDSA', typ: 'lumoauth-mcp-server+jwt', kid: this.kid }));
        const payload = b64url(
            JSON.stringify({
                iss: serverId,
                sub: serverId,
                aud: issuer,
                iat: now,
                exp: now + ASSERTION_LIFETIME,
                jti: randomBytes(16).toString('hex'),
            }),
        );
        const signature = sign(null, Buffer.from(`${header}.${payload}`, 'utf8'), this.key).toString('base64url');
        return `${header}.${payload}.${signature}`;
    }

    /** Never print key material or an assertion, also not by accident (`console.log(auth)`). */
    toJSON(): Record<string, string> {
        return { kid: this.kid };
    }

    [Symbol.for('nodejs.util.inspect.custom')](): string {
        return `ServerKey(kid ${this.kid})`;
    }
}
