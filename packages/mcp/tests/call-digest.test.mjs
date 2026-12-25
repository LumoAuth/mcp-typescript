// The digest of one exact call (`call_sha256`): the vectors that LumoAuth
// and every LumoAuth package share, the calls that have no digest, and the
// form of an amount.
import './network-guard.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import { CallDigestError, callAmount, callDigest, canonicalCall, decimalAmount } from '../dist/index.mjs';

const vectors = JSON.parse(readFileSync(new URL('./vectors/call-digest.json', import.meta.url), 'utf8'));

describe('call digest: the shared vectors', () => {
    assert.ok(vectors.cases.length >= 27, 'the vector file is complete');
    vectors.cases.forEach((vector, index) => {
        test(`${index + 1}. ${vector.description}`, () => {
            // `arguments_json: null` is a call without arguments.
            const args = vector.arguments_json === null ? undefined : JSON.parse(vector.arguments_json);
            assert.equal(canonicalCall(vector.name, args), vector.canonical);
            assert.equal(callDigest(vector.name, args), vector.call_sha256);
        });
    });
});

describe('call digest: rules', () => {
    test('a digest is 64 hex characters in lower case', () => {
        assert.match(callDigest('refund', { id: 'inv_1' }), /^[0-9a-f]{64}$/);
    });

    test('absent, undefined and null arguments are the empty object', () => {
        const empty = callDigest('ping', {});
        assert.equal(callDigest('ping', undefined), empty);
        assert.equal(callDigest('ping', null), empty);
    });

    test('a member that is undefined is not part of the call, as in JSON', () => {
        assert.equal(callDigest('refund', { id: 'inv_1', note: undefined }), callDigest('refund', { id: 'inv_1' }));
    });

    test('the tool name counts exactly as it was sent', () => {
        assert.notEqual(callDigest('refund', {}), callDigest('Refund', {}));
        assert.notEqual(callDigest('refund', {}), callDigest('refund ', {}));
    });

    test('member names sort by UTF-16 code units, which is not the order of the tool hash', () => {
        // U+10000 is the pair D800 DC00: before U+E000 by code unit, after it by code point.
        assert.equal(canonicalCall('t', { '\ue000': 1, '\u{10000}': 2 }), '{"arguments":{"\u{10000}":2,"\ue000":1},"name":"t"}');
    });

    test('a call without a digest: arguments that are not an object, text that is not Unicode, a number that is not finite, a value that is not JSON', () => {
        for (const args of [[], [1], 'text', 5, true]) {
            assert.throws(() => callDigest('refund', args), CallDigestError);
        }
        assert.throws(() => callDigest('refund', { note: '\ud800' }), CallDigestError);
        assert.throws(() => callDigest('refund', { amount: Number.POSITIVE_INFINITY }), CallDigestError);
        assert.throws(() => callDigest('refund', { amount: Number.NaN }), CallDigestError);
        assert.throws(() => callDigest('refund', { when: new Date(0) }), CallDigestError);
        assert.throws(() => callDigest('refund', { big: 10n }), CallDigestError);
        let deep = {};
        for (let i = 0; i < 70; i++) deep = { deep };
        assert.throws(() => callDigest('refund', deep), CallDigestError);
    });
});

describe('the amount of a call', () => {
    test('a decimal string is taken as it is', () => {
        assert.equal(decimalAmount('50.00'), '50.00');
        assert.equal(decimalAmount('0.5'), '0.5');
        assert.equal(decimalAmount('120'), '120');
    });

    test('a number is written without an exponent', () => {
        assert.equal(decimalAmount(50), '50');
        assert.equal(decimalAmount(50.5), '50.5');
        assert.equal(decimalAmount(1200.25), '1200.25');
    });

    test('a value without an exact form is refused', () => {
        for (const value of ['50,00', '$50', '-5', '1e3', '05', '1.23456', ' 50', '', 1e21, 0.1 + 0.2, -5, Number.NaN, null, undefined, {}, true]) {
            assert.equal(decimalAmount(value), undefined, String(value));
        }
    });

    test('an amount needs a currency code of three capital letters', () => {
        assert.deepEqual(callAmount({ amount: '50.00', currency: 'USD' }), { amount: '50.00', currency: 'USD' });
        assert.deepEqual(callAmount({ amount: 50, currency: 'EUR' }), { amount: '50', currency: 'EUR' });
        assert.equal(callAmount({ amount: '50.00', currency: 'usd' }), undefined);
        assert.equal(callAmount({ amount: '50.00' }), undefined);
        assert.equal(callAmount({ currency: 'USD' }), undefined);
    });
});
