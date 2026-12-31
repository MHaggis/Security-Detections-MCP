import './isolated-db.js';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const transport = new StdioClientTransport({
  command: process.execPath,
  args: [fileURLToPath(new URL('../dist/index.js', import.meta.url))],
  env: {
    DETECTIONS_DB_PATH: process.env.DETECTIONS_DB_PATH,
    JAMF_PROTECT_PATHS: fileURLToPath(new URL('./fixtures/jamf_protect', import.meta.url)),
  },
  stderr: 'pipe',
});
const client = new Client({ name: 'smoke-test', version: '1.0.0' });
let stderr = '';
transport.stderr?.on('data', chunk => { stderr += chunk.toString(); });
try {
  await client.connect(transport, { timeout: 30000 });
  const { tools } = await client.listTools();
  for (const name of ['search', 'get_by_id', 'list_by_source', 'get_stats']) {
    assert(tools.some(tool => tool.name === name), `Missing tool ${name}`);
  }
  const result = await client.callTool({ name: 'list_by_source', arguments: { source_type: 'jamf_protect', limit: 10 } });
  assert(!result.isError, JSON.stringify(result));
  const text = result.content.filter(item => item.type === 'text').map(item => item.text).join('\n');
  assert(text.includes('dscl'), 'Fixture data must survive indexing and a real stdio tool call');
  // Exercise the knowledge tools through the public MCP stdio entry point,
  // not just the database functions.
  const callKnowledge = async (name, args) => {
    const reply = await client.callTool({ name, arguments: args });
    assert(!reply.isError, JSON.stringify(reply));
    return JSON.parse(reply.content.filter(item => item.type === 'text').map(item => item.text).join('\n'));
  };
  const decision = await callKnowledge('log_decision', {
    decision_type: 'gap_identified', context: 'Synthetic sdclt.exe fixture',
    decision: 'Retain fixture evidence', reasoning: 'Regression check', session_id: 'mcp-smoke',
  });
  const learning = await callKnowledge('add_learning', {
    learning_type: 'detection_pattern', title: 'Synthetic fixture', insight: 'sdclt.exe regression fixture',
  });
  const decisions = await callKnowledge('get_relevant_decisions', { context_query: 'sdclt.exe', session_id: 'mcp-smoke' });
  assert(decisions.relevant_decisions.some(row => row.id === decision.decision.id), 'dotted filename decision round-trip');
  const learnings = await callKnowledge('get_learnings', { task_query: 'sdclt.exe' });
  assert(learnings.relevant_learnings.some(row => row.id === learning.learning.id), 'dotted filename learning round-trip');
  const knowledge = await callKnowledge('search_knowledge', { query: 'sdclt.exe' });
  assert(knowledge.results.some(row => row.type === 'decision' && row.id === decision.decision.id), 'combined search finds decision');
  assert(knowledge.results.some(row => row.type === 'learning' && row.id === learning.learning.id), 'combined search finds learning');
  console.log('PASS: dotted filename knowledge searches through MCP stdio');
  const invalid = await client.callTool({ name: 'nonexistent_tool', arguments: {} });
  assert(invalid.isError, 'Unknown tool must return an error');
  console.log(`PASS: MCP initialize, ${tools.length} tools, fixture query and unknown-tool rejection`);
} catch (error) {
  console.error(stderr);
  throw error;
} finally {
  await client.close();
  await transport.close();
}
