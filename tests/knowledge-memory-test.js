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
import { getDb, initDb, recreateDb } from '../dist/db/connection.js';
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
assert.equal(findDecision('earlier'), 1, 'a decision saved before the fix is found');

// 2. New rows are found, by the specific tools and by the combined search.
save('fresh');
assert.equal(findDecision('fresh'), 1, 'a new decision is found');
assert.equal(findLearning('fresh'), 1, 'a new learning is found');
assert.ok(JSON.stringify(searchKnowledge('fresh')).includes('decision fresh'), 'the combined search finds it too');

// 3. The search tables come back after the database is rebuilt in the same process.
recreateDb();
save('rebuilt');
assert.equal(findDecision('rebuilt'), 1, 'found after a rebuild');
assert.equal(findLearning('rebuilt'), 1, 'found after a rebuild');
console.log('Knowledge memory tests passed');
