// The hash of a tool definition (`lumoauth-tool-hash-1`): the shared
// vectors, which LumoAuth's own implementation must reproduce too, and the
// definitions that have no hash.
import './network-guard.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import {
    PINNED_TOOL_MEMBERS,
    TOOL_HASH_FORM,
    ToolDefinitionError,
    VERSION,
    canonicalToolDefinition,
    toolDefinitionHash,
} from '../dist/index.mjs';

const vectors = JSON.parse(readFileSync(new URL('./vectors/tool-definition-hash.json', import.meta.url), 'utf8'));
const list = Array.isArray(vectors) ? vectors : vectors.vectors;

describe('tool definition hash: the shared vectors', () => {
    assert.ok(list.length >= 14, 'the vector file is complete');
    for (const vector of list) {
        test(`${vector.id}: ${vector.note}`, () => {
            const tool = JSON.parse(vector.tool_json);
            assert.equal(canonicalToolDefinition(tool), vector.canonical);
            assert.equal(toolDefinitionHash(tool), vector.hash);
        });
    }
});

describe('tool definition hash: rules', () => {
    const tool = { name: 'refund', description: 'Refund an invoice', inputSchema: { type: 'object', properties: { id: { type: 'string' } } } };

    test('the form has a name, and the pinned members are the documented ones', () => {
        assert.equal(TOOL_HASH_FORM, 'lumoauth-tool-hash-1');
        assert.deepEqual([...PINNED_TOOL_MEMBERS].sort(), ['annotations', 'description', 'inputSchema', 'name', 'outputSchema', 'title']);
    });

    test('a hash is sha256: and 64 hex characters', () => {
        assert.match(toolDefinitionHash(tool), /^sha256:[0-9a-f]{64}$/);
    });

    test('the order of members does not matter; a changed description does', () => {
        const reordered = { inputSchema: { properties: { id: { type: 'string' } }, type: 'object' }, description: tool.description, name: 'refund' };
        assert.equal(toolDefinitionHash(reordered), toolDefinitionHash(tool));
        assert.notEqual(toolDefinitionHash({ ...tool, description: `${tool.description}.` }), toolDefinitionHash(tool));
    });

    test('members outside the pinned set, and members that are null or undefined, do not count', () => {
        const more = { ...tool, _meta: { a: 1 }, execution: { taskSupport: 'optional' }, title: undefined, annotations: null };
        assert.equal(toolDefinitionHash(more), toolDefinitionHash(tool));
    });

    test('names sort by their UTF-8 bytes, not by UTF-16 units', () => {
        // U+FF5E sorts after U+1F600 in UTF-16 units and before it in UTF-8 bytes.
        const schema = { type: 'object', properties: { '\u{1F600}': {}, '\uFF5E': {} } };
        const canonical = canonicalToolDefinition({ name: 't', inputSchema: schema });
        assert.ok(canonical.indexOf('\uFF5E') < canonical.indexOf('\u{1F600}'));
    });

    test('a definition without a hash: no name, an unpaired surrogate, a number that is not finite, too deep', () => {
        assert.throws(() => toolDefinitionHash({ description: 'x' }), ToolDefinitionError);
        assert.throws(() => toolDefinitionHash({ name: '' }), ToolDefinitionError);
        assert.throws(() => toolDefinitionHash({ name: 't', description: 'bad \uD800 text' }), ToolDefinitionError);
        assert.throws(() => toolDefinitionHash({ name: 't', inputSchema: { maximum: Infinity } }), ToolDefinitionError);
        let deep = {};
        for (let i = 0; i < 70; i++) deep = { a: deep };
        assert.throws(() => toolDefinitionHash({ name: 't', inputSchema: deep }), ToolDefinitionError);
    });
});

test('the version constant is the version of the package', () => {
    const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    assert.equal(VERSION, manifest.version);
});
