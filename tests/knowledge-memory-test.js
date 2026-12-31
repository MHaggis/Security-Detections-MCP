#!/usr/bin/env node
/**
 * Saved decisions and learnings must be findable again.
 *
 * connection.ts creates the base kg_* tables, so knowledge.ts used to see "kg_entities" and skip
 * creating the kg_*_fts search tables and their triggers. Saving worked, searching failed with
 * "no such table: kg_decisions_fts".
 */
import './isolated-db.js';
import assert from 'node:assert/strict';
import { getDb, initDb, closeDb, recreateDb } from '../dist/db/connection.js';
import { addLearning, getRelevantLearnings, getRelevantDecisions, logDecision, searchKnowledge, createEntity, createRelation, addObservation } from '../dist/db/knowledge.js';

const findDecision = word => getRelevantDecisions(word).length;
const findLearning = word => getRelevantLearnings(word).length;
const save = word => {
  logDecision('gap_identified', `context ${word}`, `decision ${word}`, 'reasoning');
  addLearning('detection_pattern', `title ${word}`, `insight ${word}`);
};

// 1. A database from an earlier version: rows were saved while the search tables were missing.
initDb();
const db = getDb();
assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name = 'kg_decisions_fts'").get().n, 0);
db.prepare('INSERT INTO kg_decisions (id, decision_type, context, decision, reasoning) VALUES (?, ?, ?, ?, ?)')
  .run('old', 'gap_identified', 'context earlier', 'decision earlier', 'reasoning');
db.prepare('INSERT INTO kg_learnings (id, learning_type, title, insight) VALUES (?, ?, ?, ?)')
  .run('old-learning', 'detection_pattern', 'title earlier', 'insight earlier');

// 1a. Simulate an interrupted migration after the FTS tables and triggers exist, but
// before rebuilding the decision index. The failed migration must be retryable.
const exec = db.exec;
db.exec = function (sql) {
  if (sql.includes("INSERT INTO kg_decisions_fts(kg_decisions_fts) VALUES ('rebuild')")) {
    throw new Error('simulated interrupted migration');
  }
  return exec.call(this, sql);
};
try {
  assert.throws(() => findDecision('earlier'), /simulated interrupted migration/);
} finally {
  db.exec = exec;
}
assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name = 'kg_decisions_fts'").get().n, 0,
  'failed schema initialization is rolled back');
assert.equal(findDecision('earlier'), 1, 'a decision saved before the fix is found');
assert.equal(findLearning('earlier'), 1, 'a learning saved before the fix is found');

// 2. New rows are found, by the specific tools and by the combined search.
save('fresh');
assert.equal(findDecision('fresh'), 1, 'a new decision is found');
assert.equal(findLearning('fresh'), 1, 'a new learning is found');
assert.ok(JSON.stringify(searchKnowledge('fresh')).includes('decision fresh'), 'the combined search finds it too');

// 2a. SQLite FTS5's bareword grammar rejects common security identifiers.
save('sdclt.exe');
save('sdclt unrelated exe');
createEntity('sdclt.exe', 'process');
createEntity('fixture-target', 'concept');
createRelation('sdclt.exe', 'fixture-target', 'associated_with', 'synthetic relation');
addObservation('sdclt.exe', 'synthetic observation');
assert.throws(
  () => db.prepare('SELECT rowid FROM kg_decisions_fts WHERE kg_decisions_fts MATCH ?').all('sdclt.exe'),
  /fts5: syntax error near/,
  'reproduce the raw SQLite parse failure before checking repaired searches'
);
for (const term of ['sdclt.exe', 'STORM-0501', 'CVE-2026-12345', 'C:\\Fixture\\example.exe', 'user@example.test', 'name"quoted']) {
  if (term !== 'sdclt.exe') save(term);
  assert.equal(findDecision(term), 1, 'literal decision lookup: ' + term);
  assert.equal(findLearning(term), 1, 'literal learning lookup: ' + term);
  const results = searchKnowledge(term);
  assert.equal(results.filter(r => r.type === 'decision').length, 1, 'combined decision lookup: ' + term);
  assert.equal(results.filter(r => r.type === 'learning').length, 1, 'combined learning lookup: ' + term);
}
assert.deepEqual(
  [...new Set(searchKnowledge('sdclt.exe').map(r => r.type))].sort(),
  ['decision', 'entity', 'learning', 'observation', 'relation'],
  'all five FTS tables support literal punctuation'
);
assert.equal(findDecision('"sdclt.exe"'), 1, 'explicit FTS phrase remains supported');
assert.equal(findDecision('sdcl*'), 2, 'valid FTS prefix remains supported');
assert.equal(findDecision('sdclt AND unrelated'), 1, 'valid FTS AND remains supported');
assert.equal(findDecision('sdclt NOT unrelated'), 1, 'valid FTS NOT remains supported');
assert.equal(findDecision('fresh OR earlier'), 2, 'valid FTS OR remains supported');
assert.equal(findDecision('sdclt.exe OR fresh'), 2, 'literal repair retains OR');
assert.equal(findDecision('context:fresh'), 1, 'valid FTS column filter remains supported');
assert.equal(findDecision('context:sdclt.exe'), 1, 'literal repair retains explicit column filter');
assert.equal(findDecision('(sdclt.exe OR fresh) NOT unrelated'), 2, 'literal repair retains Boolean grouping');
assert.deepEqual(searchKnowledge('context:sdclt.exe').map(r => r.type), ['decision'], 'repair does not broaden column filters across tables');
assert.throws(() => findDecision('unknownfield:sdclt.exe'), /no such column: unknownfield/, 'unknown explicit column filter remains an error');
assert.equal(searchKnowledge('unknownfield:sdclt.exe').length, 0, 'combined search does not reinterpret unknown fields');
save('prefixprobe.exeExtra');
assert.equal(findDecision('prefixprobe.exe'), 0, 'literal phrase is not a prefix');
assert.equal(findDecision('prefixprobe.exe*'), 1, 'literal repair retains prefix marker');
assert.equal(findDecision('NEAR(sdclt.exe context, 2)'), 1, 'literal repair retains NEAR grouping and distance');
assert.deepEqual(searchKnowledge('context:fresh').map(r => r.type), ['decision'], 'unknown columns stay unsearchable');
assert.equal(getRelevantDecisions('sdclt.exe', { decision_type: 'missing' }).length, 0, 'decision type filter applies after repair');
assert.equal(getRelevantLearnings('sdclt.exe', { learning_type: 'missing' }).length, 0, 'learning type filter applies after repair');
assert.equal(findDecision('...'), 0, 'punctuation-only searches have no tokens');
assert.equal(findLearning('   '), 0, 'whitespace-only searches have no tokens');
assert.equal(searchKnowledge('...').length, 0, 'punctuation-only combined search has no tokens');

// 3. The search tables come back after the database is rebuilt in the same process.
// Also reopen a database with an existing FTS table but a missing insert trigger.
// A row written without that trigger is otherwise permanently missing from the index.
db.exec('DROP TRIGGER kg_decisions_ai');
db.prepare('INSERT INTO kg_decisions (id, decision_type, context, decision, reasoning) VALUES (?, ?, ?, ?, ?)')
  .run('missed-trigger', 'gap_identified', 'context missedtrigger', 'decision missedtrigger', 'reasoning');
closeDb();
assert.equal(findDecision('missedtrigger'), 1, 'missing trigger is repaired and stale index is rebuilt');

recreateDb();
save('rebuilt');
assert.equal(findDecision('rebuilt'), 1, 'found after a rebuild');
assert.equal(findLearning('rebuilt'), 1, 'found after a rebuild');
console.log('Knowledge memory tests passed');
