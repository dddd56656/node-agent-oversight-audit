import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  AuditInputError,
  loadPolicyFile,
  loadTraceFile,
  normalizePolicy,
  parseTraceJsonl,
  safeJsonParse
} from '../src/parser.js';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aov-parser-test-'));
  try {
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('parser security and bounds', () => {
  it('rejects prototype-pollution keys at any nesting depth', () => {
    for (const key of ['__proto__', 'constructor', 'prototype']) {
      const payload = `{"event_id":"e1","nested":{"${key}":{"polluted":true}}}`;
      assert.throws(
        () => safeJsonParse(payload, 'test'),
        (err) => err instanceof AuditInputError && err.code === 'PROTOTYPE_POLLUTION_KEY'
      );
    }
    const clean = {};
    assert.equal(clean.polluted, undefined);
  });

  it('rejects JSON exceeding MAX_JSON_DEPTH before V8 recursion overflow', () => {
    const deep = `${'{"a":'.repeat(10)}1${'}'.repeat(10)}`;
    assert.throws(
      () => safeJsonParse(deep, 'deep', 6),
      (err) => err instanceof AuditInputError && err.code === 'MAX_JSON_DEPTH_EXCEEDED'
    );
  });

  it('does not count brackets inside JSON strings toward nesting depth', () => {
    const parsed = safeJsonParse('{"msg":"{{{{[[[[]]]]}}}}"}', 'strings', 2);
    assert.equal(parsed.msg, '{{{{[[[[]]]]}}}}');
  });

  it('enforces maxLines and maxLineBytes in parseTraceJsonl', () => {
    const line = JSON.stringify({
      event_id: 'e1',
      ts: '2026-12-19T10:00:00Z',
      type: 'tool_call',
      actor: 'agent:a'
    });
    assert.throws(
      () => parseTraceJsonl(`${line}\n${line}\n${line}`, { maxLines: 2 }),
      (err) => err instanceof AuditInputError && err.code === 'MAX_LINES_EXCEEDED'
    );
    assert.throws(
      () => parseTraceJsonl(line, { maxLineBytes: 20 }),
      (err) => err instanceof AuditInputError && err.code === 'MAX_LINE_BYTES_EXCEEDED'
    );
  });

  it('enforces maxFileBytes and rejects directories in loadTraceFile', () => {
    withTempDir((dir) => {
      const bigFile = path.join(dir, 'big.jsonl');
      fs.writeFileSync(bigFile, 'x'.repeat(200), 'utf8');
      assert.throws(
        () => loadTraceFile(bigFile, { maxFileBytes: 100 }),
        (err) => err instanceof AuditInputError && err.code === 'MAX_FILE_BYTES_EXCEEDED'
      );
      assert.throws(
        () => loadTraceFile(dir),
        (err) => err instanceof AuditInputError && err.code === 'NOT_A_FILE'
      );
    });
  });

  it('strips UTF-8 BOM and preserves 1-based line numbers across blank lines', () => {
    const raw =
      '\uFEFF\n' +
      '{"event_id":"e1","ts":"2026-12-19T10:00:00Z","type":"checkpoint","actor":"human:a"}\n' +
      '\n' +
      '{"event_id":"e2","ts":"2026-12-19T10:00:05Z","type":"tool_call","actor":"agent:a"}\n';
    const events = parseTraceJsonl(raw);
    assert.equal(events.length, 2);
    assert.equal(events[0]._line, 2);
    assert.equal(events[1]._line, 4);
  });

  it('validates event schema fields strictly', () => {
    assert.throws(
      () => parseTraceJsonl('{"ts":"2026-12-19T10:00:00Z","type":"tool_call","actor":"agent:a"}'),
      (err) => err instanceof AuditInputError && err.code === 'SCHEMA_ERROR'
    );
    assert.throws(
      () => parseTraceJsonl('{"event_id":"e1","ts":"2026-12-19","type":"tool_call","actor":"agent:a"}'),
      (err) => err instanceof AuditInputError && err.code === 'INVALID_TIMESTAMP'
    );
    assert.throws(
      () => parseTraceJsonl('{"event_id":"e1","ts":"2026-12-19T10:00:00Z","type":"bogus","actor":"agent:a"}'),
      (err) => err instanceof AuditInputError && err.code === 'SCHEMA_ERROR'
    );
    assert.throws(
      () =>
        parseTraceJsonl(
          '{"event_id":"e1","ts":"2026-12-19T10:00:00Z","type":"approval","actor":"human:a","approval_id":"a1"}'
        ),
      (err) => err instanceof AuditInputError && err.code === 'SCHEMA_ERROR'
    );
    assert.throws(
      () =>
        parseTraceJsonl(
          '{"event_id":"e1","ts":"2026-12-19T10:00:00Z","type":"tool_call","actor":"agent:a","payload_hash":"not-hex"}'
        ),
      (err) => err instanceof AuditInputError && err.code === 'SCHEMA_ERROR'
    );
  });

  it('validates policy schema and suppression entries', () => {
    assert.throws(
      () => normalizePolicy({ approvalBurstCount: 1 }),
      (err) => err instanceof AuditInputError && err.code === 'POLICY_SCHEMA_ERROR'
    );
    assert.throws(
      () =>
        normalizePolicy({
          suppressions: [{ ruleId: 'AOV999', eventId: 'e1', reason: 'bad rule' }]
        }),
      (err) => err instanceof AuditInputError && err.code === 'POLICY_SCHEMA_ERROR'
    );
    assert.throws(
      () =>
        normalizePolicy({
          suppressions: [{ ruleId: 'AOV006', eventId: 'e1', reason: '   ' }]
        }),
      (err) => err instanceof AuditInputError && err.code === 'SCHEMA_ERROR'
    );
    withTempDir((dir) => {
      const p = path.join(dir, 'policy.json');
      fs.writeFileSync(p, '{"__proto__":{"x":1}}', 'utf8');
      assert.throws(
        () => loadPolicyFile(p),
        (err) => err instanceof AuditInputError && err.code === 'PROTOTYPE_POLLUTION_KEY'
      );
    });
  });
});
