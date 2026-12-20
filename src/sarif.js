import { createHash } from 'node:crypto';
import path from 'node:path';
import { RULES, RULE_MAP } from './rules.js';

const SARIF_SCHEMA_URI =
  'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json';
const TOOL_INFO_URI = 'https://github.com/dddd56656/node-agent-oversight-audit';

export function sanitizeArtifactUri(rawUri) {
  if (typeof rawUri !== 'string' || rawUri.trim() === '') {
    return 'trace.jsonl';
  }
  const normalized = rawUri.replaceAll('\\', '/');
  if (/^[a-zA-Z]:\//.test(normalized) || normalized.startsWith('/')) {
    return path.posix.basename(normalized);
  }
  return normalized.replace(/^\.\//, '');
}

function fingerprintFinding(finding) {
  const material = `${finding.ruleId}|${finding.eventId}|${finding.detailKey ?? finding.message}`;
  return createHash('sha256').update(material, 'utf8').digest('hex').slice(0, 32);
}

export function formatSarif(result, options = {}) {
  const artifactUri = sanitizeArtifactUri(options.traceUri ?? result.traceUri);
  const ruleIndexMap = Object.fromEntries(RULES.map((rule, idx) => [rule.id, idx]));

  const driverRules = RULES.map((rule) => ({
    id: rule.id,
    name: rule.title.replaceAll(/[^a-zA-Z0-9]+/g, ''),
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.description },
    help: { text: rule.recommendation },
    defaultConfiguration: {
      level: rule.severity === 'error' ? 'error' : 'warning'
    },
    properties: {
      category: rule.category,
      tags: ['agent-oversight', rule.category]
    }
  }));

  const results = result.findings.map((finding) => {
    const rule = RULE_MAP[finding.ruleId];
    return {
      ruleId: finding.ruleId,
      ruleIndex: ruleIndexMap[finding.ruleId] ?? 0,
      level: finding.severity === 'error' ? 'error' : 'warning',
      message: { text: finding.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: sanitizeArtifactUri(finding.uri ?? artifactUri)
            },
            region: {
              startLine: Math.max(1, finding.line ?? 1)
            }
          },
          logicalLocations: [
            {
              name: finding.eventId,
              kind: 'event',
              fullyQualifiedName: `${finding.eventType}:${finding.eventId}`
            }
          ]
        }
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprintFinding(finding)
      },
      properties: {
        category: rule?.category ?? finding.category,
        eventId: finding.eventId,
        eventType: finding.eventType,
        actor: finding.actor,
        tool: finding.tool,
        timestamp: finding.ts
      }
    };
  });

  return {
    $schema: SARIF_SCHEMA_URI,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'node-agent-oversight-audit',
            version: result.version ?? '0.1.0',
            informationUri: TOOL_INFO_URI,
            rules: driverRules
          }
        },
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: []
          }
        ],
        results,
        properties: {
          policyVersion: result.policyVersion,
          oversightScore: result.metrics.oversightScore,
          findingCounts: result.metrics.findingCounts
        }
      }
    ]
  };
}

export function formatMetricsMarkdown(metrics, traceUri = 'trace.jsonl') {
  const lat = metrics.approvalLatencyMs;
  const lines = [
    `## Oversight Metrics — \`${sanitizeArtifactUri(traceUri)}\``,
    '',
    '| Metric | Value |',
    '| --- | --- |',
    `| Total events | ${metrics.totalEvents} |`,
    `| High-risk actions | ${metrics.highRiskActionCount} |`,
    `| Approved high-risk actions | ${metrics.approvedHighRiskCount} |`,
    `| Approval coverage rate | ${(metrics.approvalCoverageRate * 100).toFixed(2)}% |`,
    `| Approvals (approved) | ${metrics.approvalCount} |`,
    `| Approval latency (min / median / p95 / max) | ${lat.min ?? 'n/a'} / ${lat.median ?? 'n/a'} / ${lat.p95 ?? 'n/a'} / ${lat.max ?? 'n/a'} ms |`,
    `| Rubber-stamp rate | ${(metrics.rubberStampRate * 100).toFixed(2)}% |`,
    `| Self/non-human approvals | ${metrics.selfOrNonHumanApprovalCount} |`,
    `| Payload drift events | ${metrics.payloadDriftCount} |`,
    `| Max autonomous run | ${metrics.maxAutonomousRun} |`,
    `| Max consecutive retries | ${metrics.maxConsecutiveRetries} |`,
    `| Unresolved failures | ${metrics.unresolvedFailureCount} |`,
    `| Delegations | ${metrics.delegationCount} |`,
    `| Unverified claims | ${metrics.unverifiedClaimCount} |`,
    `| Findings (error / warning / suppressed) | ${metrics.findingCounts.error} / ${metrics.findingCounts.warning} / ${metrics.findingCounts.suppressed} |`,
    `| Oversight score | ${metrics.oversightScore} / 100 |`
  ];
  return lines.join('\n');
}

export function formatMarkdown(result) {
  const lines = [
    `# Agent Oversight Audit Report`,
    '',
    `- Trace: \`${sanitizeArtifactUri(result.traceUri)}\``,
    `- Policy version: \`${result.policyVersion}\``,
    `- Oversight score: **${result.metrics.oversightScore} / 100**`,
    `- Active findings: **${result.metrics.findingCounts.total}** (error: ${result.metrics.findingCounts.error}, warning: ${result.metrics.findingCounts.warning}, suppressed: ${result.metrics.findingCounts.suppressed})`,
    '',
    formatMetricsMarkdown(result.metrics, result.traceUri),
    ''
  ];

  if (result.findings.length === 0) {
    lines.push('## Findings', '', 'No active findings.');
  } else {
    lines.push(
      '## Findings',
      '',
      '| Rule | Severity | Line | Event ID | Message |',
      '| --- | --- | --- | --- | --- |'
    );
    for (const f of result.findings) {
      const safeMsg = f.message.replaceAll('|', '\\|');
      lines.push(`| \`${f.ruleId}\` | ${f.severity} | ${f.line} | \`${f.eventId}\` | ${safeMsg} |`);
    }
  }

  if (result.suppressedFindings.length > 0) {
    lines.push('', '## Suppressed Findings', '');
    for (const s of result.suppressedFindings) {
      lines.push(`- \`${s.ruleId}\` on \`${s.eventId}\`: ${s.suppressionReason}`);
    }
  }

  return lines.join('\n');
}

export function formatText(result) {
  const lines = [
    `node-agent-oversight-audit v${result.version} | trace=${sanitizeArtifactUri(result.traceUri)} | score=${result.metrics.oversightScore}/100 | total=${result.metrics.findingCounts.total} error=${result.metrics.findingCounts.error} warning=${result.metrics.findingCounts.warning} suppressed=${result.metrics.findingCounts.suppressed}`
  ];
  for (const f of result.findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} L${f.line} (${f.eventId}): ${f.message}`);
  }
  return lines.join('\n');
}

export function formatDiffMarkdown(diffResult) {
  const lines = [
    '# Trace Regression Diff',
    '',
    `- Baseline: \`${sanitizeArtifactUri(diffResult.baselineUri)}\``,
    `- Candidate: \`${sanitizeArtifactUri(diffResult.candidateUri)}\``,
    `- Verdict: **${diffResult.verdict.toUpperCase()}**`,
    `- Findings: ${diffResult.summary.baselineFindings} -> ${diffResult.summary.candidateFindings} (new: ${diffResult.summary.newFindings}, resolved: ${diffResult.summary.resolvedFindings}, unchanged: ${diffResult.summary.unchangedFindings})`,
    `- Oversight score delta: ${diffResult.metricDeltas.oversightScoreDelta >= 0 ? '+' : ''}${diffResult.metricDeltas.oversightScoreDelta}`,
    ''
  ];

  if (diffResult.regressions.length > 0) {
    lines.push('## Regressions', '');
    for (const r of diffResult.regressions) {
      lines.push(`- ${r}`);
    }
    lines.push('');
  }

  if (diffResult.newFindings.length > 0) {
    lines.push('## New Findings', '', '| Rule | Severity | Event ID | Message |', '| --- | --- | --- | --- |');
    for (const f of diffResult.newFindings) {
      lines.push(`| \`${f.ruleId}\` | ${f.severity} | \`${f.eventId}\` | ${f.message.replaceAll('|', '\\|')} |`);
    }
    lines.push('');
  }

  if (diffResult.resolvedFindings.length > 0) {
    lines.push('## Resolved Findings', '');
    for (const f of diffResult.resolvedFindings) {
      lines.push(`- \`${f.ruleId}\` (\`${f.eventId}\`): ${f.message}`);
    }
  }

  return lines.join('\n');
}
