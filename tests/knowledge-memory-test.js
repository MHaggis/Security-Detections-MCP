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
import { addLearning, getRelevantLearnings, getRelevantDecisions, logDecision, searchKnowledge } from '../dist/db/knowledge.js';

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
