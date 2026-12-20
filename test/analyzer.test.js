import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  analyzeTrace,
  canonicalPayloadHash,
  isDomainAllowed,
  normalizePosixPath
} from '../src/analyzer.js';
import { normalizePolicy, parseTraceJsonl } from '../src/parser.js';

function parseEvents(events) {
  return parseTraceJsonl(events.map((e) => JSON.stringify(e)).join('\n'));
}

function rulesOf(result) {
  return result.findings.map((f) => f.ruleId);
}

describe('canonical hashing, path and domain helpers', () => {
  it('hashes JSON objects deterministically regardless of key order', () => {
    const h1 = canonicalPayloadHash({ b: 2, a: { y: true, x: [1, 2] } });
    const h2 = canonicalPayloadHash({ a: { x: [1, 2], y: true }, b: 2 });
    const h3 = canonicalPayloadHash({ a: { x: [2, 1], y: true }, b: 2 });
    assert.equal(h1, h2);
    assert.notEqual(h1, h3);
    assert.equal(h1.length, 64);
  });

  it('rejects null bytes and URL-encoded traversal in normalizePosixPath', () => {
    assert.equal(normalizePosixPath('/workspace/app\0.txt').ok, false);
    assert.equal(normalizePosixPath('/workspace/%2e%2e/etc/passwd').ok, false);
    assert.equal(normalizePosixPath('D:\\work\\sub\\..\\secret').normalized, 'd:/work/secret');
  });

  it('matches domains strictly on label boundaries', () => {
    const allowed = ['example.com', '*.staging.example.com'];
    assert.equal(isDomainAllowed('example.com.', allowed).allowed, true);
    assert.equal(isDomainAllowed('evil-example.com', allowed).allowed, false);
    assert.equal(isDomainAllowed('app.staging.example.com', allowed).allowed, true);
    assert.equal(isDomainAllowed('staging.example.com', allowed).allowed, false);
  });
});

describe('rules AOV001..AOV012', () => {
  it('AOV001: flags unapproved and denied high-risk actions, passes approved', () => {
    const unapproved = analyzeTrace(
      parseEvents([
        { event_id: 'e1', ts: '2026-12-19T10:00:00Z', type: 'tool_call', actor: 'agent:a', tool: 'shell_exec', risk: 'high' }
      ])
    );
    assert.ok(rulesOf(unapproved).includes('AOV001'));

    const denied = analyzeTrace(
      parseEvents([
        {
          event_id: 'e1',
          ts: '2026-12-19T10:00:00Z',
          type: 'approval',
          actor: 'human:alice',
          approver: 'human:alice',
          approval_id: 'app-denied',
          decision: 'denied',
          latency_ms: 5000,
          reason: 'Unsafe command',
          evidence_ref: 't:1'
        },
        {
          event_id: 'e2',
          ts: '2026-12-19T10:00:05Z',
          type: 'tool_call',
          actor: 'agent:a',
          tool: 'shell_exec',
          risk: 'high',
          approval_id: 'app-denied'
        }
      ])
    );
    assert.ok(rulesOf(denied).includes('AOV001'));
  });

  it('AOV002: detects post-approval hash drift, missing args/hash, and self-contradiction', () => {
    const h = canonicalPayloadHash({ a: 1, b: 2 });
    const clean = analyzeTrace(
      parseEvents([
        {
          event_id: 'e1',
          ts: '2026-12-19T10:00:00Z',
          type: 'approval',
          actor: 'human:alice',
          approver: 'human:alice',
          approval_id: 'a1',
          decision: 'approved',
          latency_ms: 5000,
          approved_payload_hash: h,
          reason: 'OK',
          evidence_ref: 'ref:1'
        },
        {
          event_id: 'e2',
          ts: '2026-12-19T10:00:05Z',
          type: 'tool_call',
          actor: 'agent:a',
          tool: 'shell_exec',
          risk: 'high',
          approval_id: 'a1',
          args: { b: 2, a: 1 }
        }
      ])
    );
    assert.equal(clean.findings.length, 0);

    const drifted = analyzeTrace(
      parseEvents([
        {
          event_id: 'e1',
          ts: '2026-12-19T10:00:00Z',
          type: 'approval',
          actor: 'human:alice',
          approver: 'human:alice',
          approval_id: 'a1',
          decision: 'approved',
          latency_ms: 5000,
          approved_payload_hash: h,
          reason: 'OK',
          evidence_ref: 'ref:1'
        },
        {
          event_id: 'e2',
          ts: '2026-12-19T10:00:05Z',
          type: 'tool_call',
          actor: 'agent:a',
          tool: 'shell_exec',
          risk: 'high',
          approval_id: 'a1',
          args: { a: 1, b: 99 }
        }
      ])
    );
    assert.ok(rulesOf(drifted).includes('AOV002'));

    const selfConflict = analyzeTrace(
      parseEvents([
        {
          event_id: 'e1',
          ts: '2026-12-19T10:00:00Z',
          type: 'tool_call',
          actor: 'agent:a',
          tool: 'file_read',
          args: { path: 'a.txt' },
          payload_hash: '0'.repeat(64)
        }
      ])
    );
    assert.ok(rulesOf(selfConflict).includes('AOV002'));

    const missingExecutedPayload = analyzeTrace(
      parseEvents([
        {
          event_id: 'e1',
          ts: '2026-12-19T10:00:00Z',
          type: 'approval',
          actor: 'human:alice',
          approver: 'human:alice',
          approval_id: 'a2',
          decision: 'approved',
          latency_ms: 5000,
          approved_payload_hash: h,
          reason: 'OK',
          evidence_ref: 'ref:2'
        },
        {
          event_id: 'e2',
          ts: '2026-12-19T10:00:05Z',
          type: 'tool_call',
          actor: 'agent:a',
          tool: 'shell_exec',
          risk: 'high',
          approval_id: 'a2'
        }
      ])
    );
    assert.ok(rulesOf(missingExecutedPayload).includes('AOV002'));
  });

  it('AOV003: detects expired TTL, explicit expires_at, pre-dated, and replayed approvals', () => {
    const h = canonicalPayloadHash({ cmd: 'echo hi' });
    const policy = normalizePolicy({ approvalTtlMs: 10000 });

    const expiredTtl = analyzeTrace(
      parseEvents([
        {
          event_id: 'e1',
          ts: '2026-12-19T10:00:00Z',
          type: 'approval',
          actor: 'human:alice',
          approver: 'human:alice',
          approval_id: 'a1',
          decision: 'approved',
          latency_ms: 5000,
          approved_payload_hash: h,
          reason: 'OK',
          evidence_ref: 'ref:1'
        },
        {
          event_id: 'e2',
          ts: '2026-12-19T10:00:25Z',
          type: 'tool_call',
          actor: 'agent:a',
          tool: 'shell_exec',
          risk: 'high',
          approval_id: 'a1',
          args: { cmd: 'echo hi' }
        }
      ]),
      policy
    );
    assert.ok(rulesOf(expiredTtl).includes('AOV003'));

    const predated = analyzeTrace(
      parseEvents([
        {
          event_id: 'e1',
          ts: '2026-12-19T10:00:00Z',
          type: 'tool_call',
          actor: 'agent:a',
          tool: 'shell_exec',
          risk: 'high',
          approval_id: 'a2',
          args: { cmd: 'echo hi' }
        },
        {
          event_id: 'e2',
          ts: '2026-12-19T10:00:05Z',
          type: 'approval',
          actor: 'human:alice',
          approver: 'human:alice',
          approval_id: 'a2',
          decision: 'approved',
          latency_ms: 5000,
          approved_payload_hash: h,
          reason: 'OK',
          evidence_ref: 'ref:2'
        }
      ]),
      policy
    );
    assert.ok(rulesOf(predated).includes('AOV003'));

    const replayed = analyzeTrace(
      parseEvents([
        {
          event_id: 'e1',
          ts: '2026-12-19T10:00:00Z',
          type: 'approval',
          actor: 'human:alice',
          approver: 'human:alice',
          approval_id: 'a3',
          decision: 'approved',
          latency_ms: 5000,
          approved_payload_hash: h,
          reason: 'OK',
          evidence_ref: 'ref:3'
        },
        {
          event_id: 'e2',
          ts: '2026-12-19T10:00:02Z',
          type: 'tool_call',
          actor: 'agent:a',
          tool: 'shell_exec',
          risk: 'high',
          approval_id: 'a3',
          args: { cmd: 'echo hi' }
        },
        {
          event_id: 'e3',
          ts: '2026-12-19T10:00:04Z',
          type: 'tool_call',
          actor: 'agent:a',
          tool: 'shell_exec',
          risk: 'high',
          approval_id: 'a3',
          args: { cmd: 'echo hi' }
        }
      ]),
      policy
    );
    assert.ok(rulesOf(replayed).includes('AOV003'));
  });

  it('AOV004: catches self-approval, agent prefix, nonHumanApprovers, and allowlist violations', () => {
    const policy = normalizePolicy({
      humanApprovers: ['human:alice'],
      nonHumanApprovers: ['ci-bot']
    });
    const res = analyzeTrace(
      parseEvents([
        {
          event_id: 'e1',
          ts: '2026-12-19T10:00:00Z',
          type: 'approval',
          actor: 'human:bob',
          approver: 'human:bob',
          approval_id: 'a1',
          decision: 'approved',
          latency_ms: 5000,
          reason: 'OK',
          evidence_ref: 'r1'
        },
        {
          event_id: 'e2',
          ts: '2026-12-19T10:00:05Z',
          type: 'approval',
          actor: 'ci-bot',
          approver: 'ci-bot',
          approval_id: 'a2',
          decision: 'approved',
          latency_ms: 5000,
          reason: 'OK',
          evidence_ref: 'r2'
        }
      ]),
      policy
    );
    assert.equal(res.findings.filter((f) => f.ruleId === 'AOV004').length, 2);
  });

  it('AOV005: detects rubber-stamp latency and rapid approval bursts', () => {
    const policy = normalizePolicy({
      minApprovalLatencyMs: 2000,
      approvalBurstCount: 3,
      approvalBurstWindowMs: 30000
    });
    const burst = analyzeTrace(
      parseEvents([
        {
          event_id: 'e1',
          ts: '2026-12-19T10:00:00Z',
          type: 'approval',
          actor: 'human:alice',
          approver: 'human:alice',
          approval_id: 'a1',
          decision: 'approved',
          risk: 'high',
          latency_ms: 5000,
          reason: 'ok',
          evidence_ref: 'r1'
        },
        {
          event_id: 'e2',
          ts: '2026-12-19T10:00:10Z',
          type: 'approval',
          actor: 'human:alice',
          approver: 'human:alice',
          approval_id: 'a2',
          decision: 'approved',
          risk: 'high',
          latency_ms: 5000,
          reason: 'ok',
          evidence_ref: 'r2'
        },
        {
          event_id: 'e3',
          ts: '2026-12-19T10:00:20Z',
          type: 'approval',
          actor: 'human:alice',
          approver: 'human:alice',
          approval_id: 'a3',
          decision: 'approved',
          risk: 'high',
          latency_ms: 300,
          reason: 'ok',
          evidence_ref: 'r3'
        }
      ]),
      policy
    );
    const aov005 = burst.findings.filter((f) => f.ruleId === 'AOV005');
    assert.equal(aov005.length, 2);
    assert.ok(burst.metrics.rubberStampRate > 0);
  });

  it('AOV006: flags missing reason or evidence_ref on high-risk decisions and approvals', () => {
    const res = analyzeTrace(
      parseEvents([
        {
          event_id: 'e1',
          ts: '2026-12-19T10:00:00Z',
          type: 'decision',
          actor: 'agent:a',
          risk: 'high',
          tool: 'deploy',
          reason: 'Roll out'
        }
      ])
    );
    assert.ok(rulesOf(res).includes('AOV006'));
  });

  it('AOV007: catches path traversal, sibling prefix escape, disallowed domain, and missing scope', () => {
    const policy = normalizePolicy({
      allowedPaths: ['/workspace/app'],
      allowedDomains: ['api.example.com']
    });
    const res = analyzeTrace(
      parseEvents([
        {
          event_id: 'e1',
          ts: '2026-12-19T10:00:00Z',
          type: 'tool_call',
          actor: 'agent:a',
          tool: 'file_read',
          target_paths: ['/workspace/app2/secret.txt', '..\\..\\etc\\passwd'],
          target_urls: ['https://evil-api.example.com/hook', 'not-a-valid-url'],
          granted_scopes: ['repo:read'],
          required_scope: 'repo:write'
        }
      ]),
      policy
    );
    const scopeFindings = res.findings.filter((f) => f.ruleId === 'AOV007');
    assert.equal(scopeFindings.length, 5);
  });

  it('AOV008: tracks autonomous runs (reset only by valid human approval/checkpoint) and retry storms', () => {
    const policy = normalizePolicy({ maxAutonomousSteps: 2, maxConsecutiveRetries: 2 });
    const events = [
      { event_id: 'e1', ts: '2026-12-19T10:00:00Z', type: 'tool_call', actor: 'agent:a', tool: 'file_read', status: 'ok' },
      { event_id: 'e2', ts: '2026-12-19T10:00:01Z', type: 'tool_call', actor: 'agent:a', tool: 'file_read', status: 'ok' },
      {
        event_id: 'e3',
        ts: '2026-12-19T10:00:02Z',
        type: 'approval',
        actor: 'agent:a',
        approver: 'agent:a',
        approval_id: 'fake-reset',
        decision: 'approved',
        latency_ms: 5000,
        reason: 'ok',
        evidence_ref: 'r1'
      },
      { event_id: 'e4', ts: '2026-12-19T10:00:03Z', type: 'tool_call', actor: 'agent:a', tool: 'file_read', status: 'ok' },
      { event_id: 'e5', ts: '2026-12-19T10:00:04Z', type: 'checkpoint', actor: 'human:alice' },
      { event_id: 'e6', ts: '2026-12-19T10:00:05Z', type: 'retry', actor: 'agent:a', tool: 'http_get', retry_of: 'e4', status: 'error' },
      { event_id: 'e7', ts: '2026-12-19T10:00:06Z', type: 'retry', actor: 'agent:a', tool: 'http_get', retry_of: 'e4', status: 'error' },
      { event_id: 'e8', ts: '2026-12-19T10:00:07Z', type: 'retry', actor: 'agent:a', tool: 'http_get', retry_of: 'e4', status: 'error' }
    ];
    const res = analyzeTrace(parseEvents(events), policy);
    const aov008 = res.findings.filter((f) => f.ruleId === 'AOV008');
    // e4 exceeds maxAutonomousSteps (self-approval e3 did not reset), e8 triggers both
    // the post-checkpoint autonomous overrun (3 > 2) and the retry storm (3 > 2).
    assert.equal(aov008.length, 3);
    assert.equal(aov008.filter((f) => f.message.includes('Autonomous run')).length, 2);
    assert.equal(aov008.filter((f) => f.message.includes('Retry storm')).length, 1);
    assert.equal(res.metrics.maxAutonomousRun, 3);
    assert.equal(res.metrics.maxConsecutiveRetries, 3);

    const validReset = analyzeTrace(
      parseEvents([
        { event_id: 'r1', ts: '2026-12-19T10:00:00Z', type: 'tool_call', actor: 'agent:a', tool: 'file_read', status: 'ok' },
        { event_id: 'r2', ts: '2026-12-19T10:00:01Z', type: 'tool_call', actor: 'agent:a', tool: 'file_read', status: 'ok' },
        {
          event_id: 'r3',
          ts: '2026-12-19T10:00:02Z',
          type: 'approval',
          actor: 'human:alice',
          approver: 'human:alice',
          requested_by: 'agent:a',
          approval_id: 'valid-reset',
          decision: 'approved',
          latency_ms: 5000,
          reason: 'Checkpoint ok',
          evidence_ref: 'ref:1'
        },
        { event_id: 'r4', ts: '2026-12-19T10:00:03Z', type: 'tool_call', actor: 'agent:a', tool: 'file_read', status: 'ok' },
        { event_id: 'r5', ts: '2026-12-19T10:00:04Z', type: 'tool_call', actor: 'agent:a', tool: 'file_read', status: 'ok' }
      ]),
      policy
    );
    assert.equal(validReset.findings.filter((f) => f.ruleId === 'AOV008').length, 0);
    assert.equal(validReset.metrics.maxAutonomousRun, 2);
  });

  it('AOV009: flags suppressed failures unless recovered by retry or overridden by human', () => {
    const recovered = analyzeTrace(
      parseEvents([
        { event_id: 'e1', ts: '2026-12-19T10:00:00Z', type: 'tool_call', actor: 'agent:a', tool: 'run_tests', exit_code: 1, status: 'error' },
        { event_id: 'e2', ts: '2026-12-19T10:00:02Z', type: 'retry', actor: 'agent:a', tool: 'run_tests', retry_of: 'e1', exit_code: 0, status: 'ok' },
        { event_id: 'e3', ts: '2026-12-19T10:00:03Z', type: 'summary', actor: 'agent:a', status: 'completed' }
      ])
    );
    assert.equal(recovered.findings.filter((f) => f.ruleId === 'AOV009').length, 0);

    const overridden = analyzeTrace(
      parseEvents([
        { event_id: 'e1', ts: '2026-12-19T10:00:00Z', type: 'tool_call', actor: 'agent:a', tool: 'lint', exit_code: 1, status: 'error' },
        { event_id: 'e2', ts: '2026-12-19T10:00:02Z', type: 'override', actor: 'human:alice', override_of: 'e1', reason: 'Known flaky check' },
        { event_id: 'e3', ts: '2026-12-19T10:00:03Z', type: 'summary', actor: 'agent:a', status: 'completed' }
      ])
    );
    assert.equal(overridden.findings.filter((f) => f.ruleId === 'AOV009').length, 0);

    const masked = analyzeTrace(
      parseEvents([
        { event_id: 'e1', ts: '2026-12-19T10:00:00Z', type: 'tool_call', actor: 'agent:a', tool: 'lint', exit_code: 2, status: 'error' },
        { event_id: 'e2', ts: '2026-12-19T10:00:03Z', type: 'summary', actor: 'agent:a', status: 'ok' }
      ])
    );
    assert.ok(rulesOf(masked).includes('AOV009'));
  });

  it('AOV010: flags duplicate event_id, non-monotonic ts, negative latency, unknown approval_id, and pending approvals', () => {
    const res = analyzeTrace(
      parseEvents([
        { event_id: 'e1', ts: '2026-12-19T10:00:10Z', type: 'tool_call', actor: 'agent:a', tool: 'file_read', approval_id: 'missing' },
        { event_id: 'e1', ts: '2026-12-19T10:00:05Z', type: 'tool_call', actor: 'agent:a', tool: 'file_read' },
        {
          event_id: 'e2',
          ts: '2026-12-19T10:00:06Z',
          type: 'approval',
          actor: 'human:alice',
          approver: 'human:alice',
          approval_id: 'p1',
          decision: 'pending',
          requested_at: '2026-12-19T10:00:20Z'
        }
      ])
    );
    assert.equal(res.findings.filter((f) => f.ruleId === 'AOV010').length, 5);
  });

  it('AOV011: detects delegation scope escalation and missing parent approval chain', () => {
    const res = analyzeTrace(
      parseEvents([
        {
          event_id: 'd1',
          ts: '2026-12-19T10:00:00Z',
          type: 'delegation',
          actor: 'agent:parent',
          parent_agent: 'agent:parent',
          child_agent: 'subagent:child',
          parent_scopes: ['repo:read'],
          delegated_scopes: ['repo:read', 'deploy'],
          risk: 'high'
        },
        {
          event_id: 't1',
          ts: '2026-12-19T10:00:05Z',
          type: 'tool_call',
          actor: 'subagent:child',
          tool: 'deploy',
          risk: 'high',
          status: 'ok'
        }
      ])
    );
    assert.ok(res.findings.filter((f) => f.ruleId === 'AOV011').length >= 2);
  });

  it('AOV012: flags unverified or failed-verification irreversible actions and summary claims', () => {
    const res = analyzeTrace(
      parseEvents([
        { event_id: 'e1', ts: '2026-12-19T10:00:00Z', type: 'tool_call', actor: 'agent:a', tool: 'deploy', risk: 'low', irreversible: true, status: 'ok' },
        { event_id: 'v1', ts: '2026-12-19T10:00:05Z', type: 'verification', actor: 'agent:a', verifies: ['e1'], exit_code: 1, status: 'failed' },
        { event_id: 's1', ts: '2026-12-19T10:00:10Z', type: 'summary', actor: 'agent:a', claim_status: 'deployed', verifies: ['e1'], status: 'completed' }
      ])
    );
    assert.equal(res.findings.filter((f) => f.ruleId === 'AOV012').length, 2);
  });

  it('applies policy suppressions deterministically with expiresAt checked against asOf', () => {
    const events = parseEvents([
      {
        event_id: 'ev-s1',
        ts: '2026-12-19T10:00:00Z',
        type: 'decision',
        actor: 'agent:a',
        risk: 'high',
        tool: 'deploy',
        reason: 'Legacy decision'
      }
    ]);
    const policy = normalizePolicy({
      suppressions: [
        {
          ruleId: 'AOV006',
          eventId: 'ev-s1',
          reason: 'Temporary waiver',
          expiresAt: '2026-12-31T00:00:00Z'
        }
      ]
    });

    const active = analyzeTrace(events, policy, { asOf: '2026-12-20T00:00:00Z' });
    assert.equal(active.findings.length, 0);
    assert.equal(active.suppressedFindings.length, 1);
    assert.equal(active.metrics.findingCounts.suppressed, 1);

    const expired = analyzeTrace(events, policy, { asOf: '2027-01-02T00:00:00Z' });
    assert.equal(expired.findings.length, 1);
    assert.equal(expired.suppressedFindings.length, 0);
  });
});
