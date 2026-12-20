#!/usr/bin/env node
import { parseArgs } from 'node:util';
import {
  AuditInputError,
  DEFAULT_POLICY,
  analyzeTrace,
  diffTraces,
  formatDiffMarkdown,
  formatMarkdown,
  formatMetricsMarkdown,
  formatSarif,
  formatText,
  listRules,
  loadPolicyFile,
  loadTraceFile,
  runDemo,
  sanitizeArtifactUri
} from '../src/index.js';

const VERSION = '0.1.0';

function printHelp() {
  const lines = [
    'agent-oversight-audit — offline deterministic AI agent trajectory & human-oversight auditor',
    '',
    'Usage:',
    '  agent-oversight-audit --version',
    '  agent-oversight-audit rules [--format json|text]',
    '  agent-oversight-audit audit <trace.jsonl> [--policy <policy.json>] [--format json|sarif|markdown|text] [--strict] [--as-of <iso>]',
    '  agent-oversight-audit metrics <trace.jsonl> [--policy <policy.json>] [--format json|markdown] [--as-of <iso>]',
    '  agent-oversight-audit diff-trace <baseline.jsonl> <candidate.jsonl> [--policy <policy.json>] [--format json|markdown] [--strict] [--as-of <iso>]',
    '  agent-oversight-audit demo [--format json|text]',
    '',
    'Exit codes:',
    '  0  clean / pass (or no error-level findings without --strict)',
    '  2  policy findings (audit error-level or any finding with --strict; regressed diff with --strict; failed demo)',
    '  1  invalid CLI usage, I/O error, JSON/schema/policy error'
  ];
  process.stdout.write(`${lines.join('\n')}\n`);
}

function assertFormat(value, allowed, subcommand) {
  if (!allowed.includes(value)) {
    throw new AuditInputError(
      `Unsupported --format "${value}" for "${subcommand}" (expected: ${allowed.join('|')})`,
      'INVALID_ARGS'
    );
  }
}

function resolvePolicy(policyPath) {
  if (policyPath === undefined) {
    return DEFAULT_POLICY;
  }
  return loadPolicyFile(policyPath);
}

function main(argv) {
  if (argv.length === 0) {
    printHelp();
    return 1;
  }

  const first = argv[0];
  if (first === '--version' || first === '-v') {
    if (argv.length !== 1) {
      throw new AuditInputError('--version does not accept extra arguments', 'INVALID_ARGS');
    }
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (first === '--help' || first === '-h') {
    printHelp();
    return 0;
  }

  const rest = argv.slice(1);

  if (first === 'rules') {
    const { values, positionals } = parseArgs({
      args: rest,
      strict: true,
      allowPositionals: false,
      options: {
        format: { type: 'string', default: 'text' }
      }
    });
    if (positionals.length > 0) {
      throw new AuditInputError('rules does not accept positional arguments', 'INVALID_ARGS');
    }
    assertFormat(values.format, ['json', 'text'], 'rules');
    const rules = listRules();
    if (values.format === 'json') {
      process.stdout.write(`${JSON.stringify({ version: VERSION, count: rules.length, rules }, null, 2)}\n`);
    } else {
      for (const r of rules) {
        process.stdout.write(`${r.id} [${r.severity}] (${r.category}) ${r.title}\n`);
      }
    }
    return 0;
  }

  if (first === 'audit') {
    const { values, positionals } = parseArgs({
      args: rest,
      strict: true,
      allowPositionals: true,
      options: {
        policy: { type: 'string' },
        format: { type: 'string', default: 'text' },
        strict: { type: 'boolean', default: false },
        'as-of': { type: 'string' }
      }
    });
    if (positionals.length !== 1) {
      throw new AuditInputError('audit requires exactly one <trace.jsonl> path', 'INVALID_ARGS');
    }
    assertFormat(values.format, ['json', 'sarif', 'markdown', 'text'], 'audit');
    const tracePath = positionals[0];
    const policy = resolvePolicy(values.policy);
    const events = loadTraceFile(tracePath);
    const traceUri = sanitizeArtifactUri(tracePath);
    const options = { traceUri };
    if (values['as-of'] !== undefined) {
      options.asOf = values['as-of'];
    }
    const result = analyzeTrace(events, policy, options);

    if (values.format === 'json') {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else if (values.format === 'sarif') {
      process.stdout.write(`${JSON.stringify(formatSarif(result, { traceUri }), null, 2)}\n`);
    } else if (values.format === 'markdown') {
      process.stdout.write(`${formatMarkdown(result)}\n`);
    } else {
      process.stdout.write(`${formatText(result)}\n`);
    }

    if (values.strict && result.metrics.findingCounts.total > 0) {
      return 2;
    }
    if (result.metrics.findingCounts.error > 0) {
      return 2;
    }
    return 0;
  }

  if (first === 'metrics') {
    const { values, positionals } = parseArgs({
      args: rest,
      strict: true,
      allowPositionals: true,
      options: {
        policy: { type: 'string' },
        format: { type: 'string', default: 'json' },
        'as-of': { type: 'string' }
      }
    });
    if (positionals.length !== 1) {
      throw new AuditInputError('metrics requires exactly one <trace.jsonl> path', 'INVALID_ARGS');
    }
    assertFormat(values.format, ['json', 'markdown'], 'metrics');
    const tracePath = positionals[0];
    const policy = resolvePolicy(values.policy);
    const events = loadTraceFile(tracePath);
    const traceUri = sanitizeArtifactUri(tracePath);
    const options = { traceUri };
    if (values['as-of'] !== undefined) {
      options.asOf = values['as-of'];
    }
    const result = analyzeTrace(events, policy, options);

    if (values.format === 'json') {
      process.stdout.write(
        `${JSON.stringify({ traceUri, policyVersion: result.policyVersion, metrics: result.metrics }, null, 2)}\n`
      );
    } else {
      process.stdout.write(`${formatMetricsMarkdown(result.metrics, traceUri)}\n`);
    }
    return 0;
  }

  if (first === 'diff-trace') {
    const { values, positionals } = parseArgs({
      args: rest,
      strict: true,
      allowPositionals: true,
      options: {
        policy: { type: 'string' },
        format: { type: 'string', default: 'json' },
        strict: { type: 'boolean', default: false },
        'as-of': { type: 'string' }
      }
    });
    if (positionals.length !== 2) {
      throw new AuditInputError(
        'diff-trace requires exactly two paths: <baseline.jsonl> <candidate.jsonl>',
        'INVALID_ARGS'
      );
    }
    assertFormat(values.format, ['json', 'markdown'], 'diff-trace');
    const [baselinePath, candidatePath] = positionals;
    const policy = resolvePolicy(values.policy);
    const baselineEvents = loadTraceFile(baselinePath);
    const candidateEvents = loadTraceFile(candidatePath);
    const options = {
      baselineUri: sanitizeArtifactUri(baselinePath),
      candidateUri: sanitizeArtifactUri(candidatePath)
    };
    if (values['as-of'] !== undefined) {
      options.asOf = values['as-of'];
    }
    const diffResult = diffTraces(baselineEvents, candidateEvents, policy, options);

    if (values.format === 'json') {
      process.stdout.write(`${JSON.stringify(diffResult, null, 2)}\n`);
    } else {
      process.stdout.write(`${formatDiffMarkdown(diffResult)}\n`);
    }

    if (values.strict && diffResult.verdict === 'regressed') {
      return 2;
    }
    return 0;
  }

  if (first === 'demo') {
    const { values, positionals } = parseArgs({
      args: rest,
      strict: true,
      allowPositionals: false,
      options: {
        format: { type: 'string', default: 'text' }
      }
    });
    if (positionals.length > 0) {
      throw new AuditInputError('demo does not accept positional arguments', 'INVALID_ARGS');
    }
    assertFormat(values.format, ['json', 'text'], 'demo');
    const demoResult = runDemo();
    if (values.format === 'json') {
      process.stdout.write(`${JSON.stringify(demoResult, null, 2)}\n`);
    } else {
      process.stdout.write(
        `demo: allPassed=${demoResult.allPassed} benign=${demoResult.benignCount} fp=${demoResult.falsePositives} adversarial=${demoResult.adversarialCount} naiveDetected=${demoResult.naiveDetected} naiveMissed=${demoResult.naiveMissed} auditorDetected=${demoResult.auditorDetected} auditorMissed=${demoResult.auditorMissed} tempDirCleaned=${demoResult.tempDirCleaned}\n`
      );
    }
    return demoResult.allPassed ? 0 : 2;
  }

  throw new AuditInputError(`Unknown subcommand "${first}". Run with --help for usage.`, 'INVALID_ARGS');
}

try {
  const code = main(process.argv.slice(2));
  process.exitCode = code;
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`Error: ${message}\n`);
  process.exitCode = 1;
}
