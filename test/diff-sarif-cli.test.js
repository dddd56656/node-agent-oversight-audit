import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { analyzeTrace } from '../src/analyzer.js';
import { runDemo } from '../src/demo.js';
import { diffTraces } from '../src/diff.js';
import { loadPolicyFile, loadTraceFile } from '../src/parser.js';
import { RULES } from '../src/rules.js';
import { formatMarkdown, formatSarif, sanitizeArtifactUri } from '../src/sarif.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = path.join(ROOT, 'bin', 'agent-oversight-audit.js');
const EXAMPLES = path.join(ROOT, 'examples');
const POLICY_PATH = path.join(EXAMPLES, 'policy.json');
const CLEAN_PATH = path.join(EXAMPLES, 'clean-trace.jsonl');
const BASE_PATH = path.join(EXAMPLES, 'baseline-trace.jsonl');
const VULN_PATH = path.join(EXAMPLES, 'vulnerable-trace.jsonl');

function runCli(args) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    cwd: ROOT
  });
}

describe('diff, SARIF v2.1.0, demo, and CLI', () => {
  it('detects pass, improved, and regressed verdicts in diffTraces', () => {
    const policy = loadPolicyFile(POLICY_PATH);
    const clean = loadTraceFile(CLEAN_PATH);
    const base = loadTraceFile(BASE_PATH);
    const vuln = loadTraceFile(VULN_PATH);

    const sameDiff = diffTraces(clean, clean, policy);
    assert.equal(sameDiff.verdict, 'pass');
    assert.equal(sameDiff.summary.newFindings, 0);

    const improvedDiff = diffTraces(base, clean, policy);
    assert.equal(improvedDiff.verdict, 'improved');
    assert.ok(improvedDiff.summary.resolvedFindings >= 1);

    const regressedDiff = diffTraces(base, vuln, policy);
    assert.equal(regressedDiff.verdict, 'regressed');
    assert.ok(regressedDiff.summary.newFindings > 0);
    assert.ok(regressedDiff.metricDeltas.oversightScoreDelta < 0);
  });

  it('produces valid OASIS SARIF v2.1.0 structure without leaking local absolute paths', () => {
    const policy = loadPolicyFile(POLICY_PATH);
    const vuln = loadTraceFile(VULN_PATH);
    const result = analyzeTrace(vuln, policy, { traceUri: VULN_PATH });
    const sarif = formatSarif(result);

    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.$schema.includes('sarif-schema-2.1.0.json'));
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].tool.driver.rules.length, 12);
    assert.equal(sarif.runs[0].results.length, result.findings.length);

    const triggeredRules = new Set(sarif.runs[0].results.map((r) => r.ruleId));
    for (const rule of RULES) {
      assert.ok(triggeredRules.has(rule.id), `Expected vulnerable-trace.jsonl to trigger ${rule.id}`);
    }

    for (const r of sarif.runs[0].results) {
      const uri = r.locations[0].physicalLocation.artifactLocation.uri;
      assert.equal(uri, 'vulnerable-trace.jsonl');
      assert.ok(r.locations[0].physicalLocation.region.startLine >= 1);
      assert.ok(r.locations[0].logicalLocations[0].name.length > 0);
      assert.ok(r.partialFingerprints.primaryLocationLineHash.length === 32);
    }

    assert.equal(sanitizeArtifactUri('/abs/path/trace.jsonl'), 'trace.jsonl');
    const md = formatMarkdown(result);
    assert.ok(md.includes('Oversight Metrics'));
    assert.ok(md.includes('vulnerable-trace.jsonl'));
    assert.ok(!md.includes(ROOT));
  });

  it('runs demo cleanly and removes its temp directory', () => {
    const demo = runDemo();
    assert.equal(demo.allPassed, true);
    assert.equal(demo.falsePositives, 0);
    assert.equal(demo.auditorMissed, 0);
    assert.equal(demo.auditorDetected, 12);
    assert.ok(demo.naiveMissed >= 10);
    assert.equal(demo.tempDirCleaned, true);
  });

  it('executes CLI subcommands with expected exit codes (0, 2, 1)', () => {
    const ver = runCli(['--version']);
    assert.equal(ver.status, 0);
    assert.equal(ver.stdout.trim(), '0.1.0');

    const rulesRes = runCli(['rules', '--format', 'json']);
    assert.equal(rulesRes.status, 0);
    const rulesJson = JSON.parse(rulesRes.stdout);
    assert.equal(rulesJson.count, 12);

    const demoRes = runCli(['demo', '--format', 'json']);
    assert.equal(demoRes.status, 0);
    assert.equal(JSON.parse(demoRes.stdout).allPassed, true);

    const cleanRes = runCli(['audit', CLEAN_PATH, '--policy', POLICY_PATH, '--strict']);
    assert.equal(cleanRes.status, 0);

    const warnOnlyNoStrict = runCli(['audit', BASE_PATH, '--policy', POLICY_PATH]);
    assert.equal(warnOnlyNoStrict.status, 0);
    const warnOnlyStrict = runCli(['audit', BASE_PATH, '--policy', POLICY_PATH, '--strict']);
    assert.equal(warnOnlyStrict.status, 2);

    const vulnSarif = runCli([
      'audit',
      VULN_PATH,
      '--policy',
      POLICY_PATH,
      '--format',
      'sarif',
      '--strict'
    ]);
    assert.equal(vulnSarif.status, 2);
    const parsedSarif = JSON.parse(vulnSarif.stdout);
    assert.equal(parsedSarif.version, '2.1.0');

    const vulnMd = runCli(['audit', VULN_PATH, '--policy', POLICY_PATH, '--format', 'markdown']);
    assert.equal(vulnMd.status, 2);
    assert.ok(vulnMd.stdout.includes('# Agent Oversight Audit Report'));

    const metricsRes = runCli(['metrics', CLEAN_PATH, '--policy', POLICY_PATH, '--format', 'json']);
    assert.equal(metricsRes.status, 0);
    assert.equal(JSON.parse(metricsRes.stdout).metrics.oversightScore, 100);

    const diffReg = runCli(['diff-trace', BASE_PATH, VULN_PATH, '--policy', POLICY_PATH, '--strict']);
    assert.equal(diffReg.status, 2);
    assert.equal(JSON.parse(diffReg.stdout).verdict, 'regressed');

    const diffNoStrict = runCli(['diff-trace', BASE_PATH, VULN_PATH, '--policy', POLICY_PATH]);
    assert.equal(diffNoStrict.status, 0);

    const missing = runCli(['audit', path.join(EXAMPLES, 'does-not-exist.jsonl')]);
    assert.equal(missing.status, 1);

    const unknownCmd = runCli(['bogus-cmd']);
    assert.equal(unknownCmd.status, 1);

    const badFlag = runCli(['audit', CLEAN_PATH, '--nope']);
    assert.equal(badFlag.status, 1);
  });
});
