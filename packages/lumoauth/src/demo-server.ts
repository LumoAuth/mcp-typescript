import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

/**
 * The MCP server that `lumoauth dev` protects when no server is named: three
 * tools with invented data, one for each kind of rule.
 */

/** The rules that the demo registers: reading is open, an agent needs a person's approval for a change, deleting is off. */
export const DEMO_PRESETS = ['read_everyone', 'writes_ask', 'block_destructive'];

const INVOICES = [
    { id: 'inv_1', customer: 'Northwind', amount: 450, status: 'open' },
    { id: 'inv_2', customer: 'Fabrikam', amount: 1200, status: 'draft' },
];

const idSchema = (name: string) => ({ type: 'object' as const, properties: { [name]: { type: 'string' } }, required: [name] });

const TOOLS = [
    { name: 'list_invoices', description: 'List the invoices.', inputSchema: { type: 'object' as const }, annotations: { readOnlyHint: true } },
    { name: 'send_invoice', description: 'Send an invoice to the customer.', inputSchema: idSchema('invoice_id'), annotations: { readOnlyHint: false, destructiveHint: false } },
    { name: 'delete_customer', description: 'Delete a customer and their invoices.', inputSchema: idSchema('customer'), annotations: { readOnlyHint: false, destructiveHint: true } },
];

export async function runDemoServer(): Promise<void> {
    const server = new Server({ name: 'lumoauth-demo', version: '1.0.0' }, { capabilities: { tools: {} } });
    server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: TOOLS }));
    server.setRequestHandler(CallToolRequestSchema, (request) => {
        const args = request.params.arguments ?? {};
        const text = (value: string, isError = false) => ({ content: [{ type: 'text' as const, text: value }], isError });
        switch (request.params.name) {
            case 'list_invoices':
                return text(JSON.stringify(INVOICES));
            case 'send_invoice':
                return INVOICES.some((invoice) => invoice.id === args.invoice_id)
                    ? text(`Invoice ${String(args.invoice_id)} was sent (demo: no email leaves this computer).`)
                    : text(`There is no invoice ${String(args.invoice_id)}. Known: inv_1, inv_2.`, true);
            case 'delete_customer':
                return text(`Customer ${String(args.customer)} was deleted (demo).`);
            default:
                return text(`Unknown tool ${request.params.name}`, true);
        }
    });
    await server.connect(new StdioServerTransport());
}
