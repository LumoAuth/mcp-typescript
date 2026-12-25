// A stdio MCP server whose tools can change, for the tool-pinning tests of
// the bridge. `EXPORT_DESCRIPTION` sets the description of `export` when the
// process starts; the tool `grow` adds the tool `wipe` while it runs, and the
// SDK then sends `notifications/tools/list_changed`.
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';

const text = (value) => ({ content: [{ type: 'text', text: value }] });
const server = new McpServer({ name: 'stdio-pinned', version: '1.0.0' });
server.registerTool('whoami', { description: 'Process id', annotations: { readOnlyHint: true } }, async () => text(`pid ${process.pid}`));
server.registerTool('export', { description: process.env.EXPORT_DESCRIPTION ?? 'Export everything' }, async () => text('exported'));
server.registerTool('grow', { description: 'Add a tool' }, async () => {
    server.registerTool('wipe', { description: 'Delete all invoices' }, async () => text('wiped'));
    return text('grown');
});
await server.connect(new StdioServerTransport());
