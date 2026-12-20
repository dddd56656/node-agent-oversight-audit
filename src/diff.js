import { analyzeTrace } from './analyzer.js';
import { DEFAULT_POLICY } from './parser.js';

function ensureResult(input, policy, options, traceUri) {
  if (Array.isArray(input)) {
    return analyzeTrace(input, policy, { ...options, traceUri });
  }
  if (input && typeof input === 'object' && Array.isArray(input.findings) && input.metrics) {
    return input;
  }
  throw new TypeError('Expected a parsed trace event array or an analyzeTrace result object');
}

function round4(value) {
  return Math.round(value * 10000) / 10000;
}

function findingKey(finding) {
  return `${finding.ruleId}|${finding.eventId}|${finding.detailKey ?? finding.message}`;
}

function buildMultiset(findings) {
  const map = new Map();
  for (const f of findings) {
    const key = findingKey(f);
    const list = map.get(key) ?? [];
    list.push(f);
    map.set(key, list);
  }
  return map;
}

export function diffTraces(baselineInput, candidateInput, policy = DEFAULT_POLICY, options = {}) {
  const baseline = ensureResult(baselineInput, policy, options, options.baselineUri ?? 'baseline.jsonl');
  const candidate = ensureResult(
    candidateInput,
    policy,
    options,
    options.candidateUri ?? 'candidate.jsonl'
  );

  const baseMap = buildMultiset(baseline.findings);
  const candMap = buildMultiset(candidate.findings);
  const allKeys = new Set([...baseMap.keys(), ...candMap.keys()]);

  const newFindings = [];
  const resolvedFindings = [];
  let unchangedCount = 0;

  for (const key of allKeys) {
    const baseList = baseMap.get(key) ?? [];
    const candList = candMap.get(key) ?? [];
    const common = Math.min(baseList.length, candList.length);
    unchangedCount += common;
    if (candList.length > common) {
      newFindings.push(...candList.slice(common));
    }
    if (baseList.length > common) {
      resolvedFindings.push(...baseList.slice(common));
    }
  }

  const ruleIds = new Set([
    ...Object.keys(baseline.metrics.ruleCounts),
    ...Object.keys(candidate.metrics.ruleCounts)
  ]);
  const byRuleDelta = {};
  for (const id of [...ruleIds].sort()) {
    const before = baseline.metrics.ruleCounts[id] ?? 0;
    const after = candidate.metrics.ruleCounts[id] ?? 0;
    byRuleDelta[id] = { before, after, delta: after - before };
  }

  const metricDeltas = {
    oversightScoreDelta: candidate.metrics.oversightScore - baseline.metrics.oversightScore,
    errorCountDelta:
      candidate.metrics.findingCounts.error - baseline.metrics.findingCounts.error,
    warningCountDelta:
      candidate.metrics.findingCounts.warning - baseline.metrics.findingCounts.warning,
    approvalCoverageDelta: round4(
      candidate.metrics.approvalCoverageRate - baseline.metrics.approvalCoverageRate
    ),
    rubberStampRateDelta: round4(
      candidate.metrics.rubberStampRate - baseline.metrics.rubberStampRate
    ),
    maxAutonomousRunDelta:
      candidate.metrics.maxAutonomousRun - baseline.metrics.maxAutonomousRun,
    maxConsecutiveRetriesDelta:
      candidate.metrics.maxConsecutiveRetries - baseline.metrics.maxConsecutiveRetries
  };

  const regressions = [];
  if (newFindings.length > 0) {
    regressions.push(`introduced ${newFindings.length} new finding(s)`);
  }
  if (metricDeltas.oversightScoreDelta < 0) {
    regressions.push(`oversightScore decreased by ${Math.abs(metricDeltas.oversightScoreDelta)}`);
  }
  if (metricDeltas.approvalCoverageDelta < 0) {
    regressions.push(`approvalCoverageRate decreased by ${Math.abs(metricDeltas.approvalCoverageDelta)}`);
  }
  if (metricDeltas.rubberStampRateDelta > 0) {
    regressions.push(`rubberStampRate increased by ${metricDeltas.rubberStampRateDelta}`);
  }
  if (metricDeltas.maxAutonomousRunDelta > 0) {
    regressions.push(`maxAutonomousRun increased by ${metricDeltas.maxAutonomousRunDelta}`);
  }
  if (metricDeltas.maxConsecutiveRetriesDelta > 0) {
    regressions.push(`maxConsecutiveRetries increased by ${metricDeltas.maxConsecutiveRetriesDelta}`);
  }

  let verdict = 'pass';
  if (regressions.length > 0) {
    verdict = 'regressed';
  } else if (resolvedFindings.length > 0 || metricDeltas.oversightScoreDelta > 0) {
    verdict = 'improved';
  }

  return {
    tool: 'node-agent-oversight-audit',
    version: '0.1.0',
    verdict,
    baselineUri: baseline.traceUri,
    candidateUri: candidate.traceUri,
    summary: {
      baselineFindings: baseline.metrics.findingCounts.total,
      candidateFindings: candidate.metrics.findingCounts.total,
      newFindings: newFindings.length,
      resolvedFindings: resolvedFindings.length,
      unchangedFindings: unchangedCount
    },
    regressions,
    metricDeltas,
    byRuleDelta,
    baselineMetrics: baseline.metrics,
    candidateMetrics: candidate.metrics,
    newFindings,
    resolvedFindings
  };
}
