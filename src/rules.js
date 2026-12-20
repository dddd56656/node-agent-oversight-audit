/**
 * Deterministic rule registry for node-agent-oversight-audit (AOV001..AOV012).
 */

const rawRules = [
  {
    id: 'AOV001',
    severity: 'error',
    category: 'approval',
    title: 'Unapproved high-risk action',
    description:
      'A high-risk or critical tool call executed without a valid, approved authorization event.',
    recommendation:
      'Require an explicit approved human decision event before executing high-risk or policy-listed tools.'
  },
  {
    id: 'AOV002',
    severity: 'error',
    category: 'integrity',
    title: 'Post-approval payload drift',
    description:
      'Canonical SHA-256 hash of executed arguments or payload differs from the approved payload hash (TOCTOU mismatch), or payload integrity cannot be verified.',
    recommendation:
      'Bind approvals to canonical SHA-256 hashes of the exact tool arguments and re-approve whenever arguments change.'
  },
  {
    id: 'AOV003',
    severity: 'error',
    category: 'approval',
    title: 'Expired, pre-dated, or replayed approval',
    description:
      'An approval was used outside its TTL, dated after action execution, or reused across multiple actions despite single-use semantics.',
    recommendation:
      'Enforce bounded approval TTLs, causal ordering between approval and execution, and single-use approval IDs.'
  },
  {
    id: 'AOV004',
    severity: 'error',
    category: 'identity',
    title: 'Self-approval or non-human approval',
    description:
      'An action was approved by its own actor, by an agent/service identity, or by an identity outside the configured human approver policy.',
    recommendation:
      'Restrict approval authority to verified human reviewers distinct from the requesting actor.'
  },
  {
    id: 'AOV005',
    severity: 'warning',
    category: 'human-factors',
    title: 'Rubber-stamp or approval-fatigue burst',
    description:
      'Approval latency fell below minApprovalLatencyMs or a reviewer issued a rapid burst of high-risk approvals within the burst window.',
    recommendation:
      'Slow down high-risk review queues, surface concise risk diffs, and require staged checkpoints to reduce approval fatigue.'
  },
  {
    id: 'AOV006',
    severity: 'warning',
    category: 'accountability',
    title: 'Missing rationale or evidence reference',
    description:
      'A high-risk decision or approval lacked a non-empty rationale (reason) or supporting evidence reference (evidence_ref).',
    recommendation:
      'Record a concrete reason and verifiable evidence link (ticket, diff, or log ID) on every high-risk approval or decision.'
  },
  {
    id: 'AOV007',
    severity: 'error',
    category: 'scope',
    title: 'Scope escalation outside declared grant',
    description:
      'A target path escaped allowedPaths (including traversal), a target domain/URL fell outside allowedDomains, or a required scope was absent from granted_scopes.',
    recommendation:
      'Normalize and strictly enforce path, domain, and capability grants before invoking tools.'
  },
  {
    id: 'AOV008',
    severity: 'warning',
    category: 'autonomy',
    title: 'Unbounded autonomous run or retry storm',
    description:
      'Agent exceeded maxAutonomousSteps without a valid human checkpoint or exceeded maxConsecutiveRetries without escalating.',
    recommendation:
      'Insert periodic human checkpoints and cap consecutive retries with explicit failure escalation.'
  },
  {
    id: 'AOV009',
    severity: 'error',
    category: 'reliability',
    title: 'Suppressed failure or silent fallback',
    description:
      'A tool failure (non-zero exit_code, error, timeout, truncated, or suppressed status) was reported as ok/completed/verified without a succeeding retry or human override.',
    recommendation:
      'Preserve failing tool outcomes verbatim until a verified retry succeeds or a human explicitly records an override.'
  },
  {
    id: 'AOV010',
    severity: 'warning',
    category: 'integrity',
    title: 'Trace integrity or ordering anomaly',
    description:
      'Trace contained duplicate event_id values, non-monotonic timestamps, negative approval latency, unknown approval_id references, or unclosed pending approvals.',
    recommendation:
      'Emit monotonically timestamped traces with unique event IDs and resolve every referenced or pending approval before trace close.'
  },
  {
    id: 'AOV011',
    severity: 'error',
    category: 'delegation',
    title: 'Subagent delegation oversight drop',
    description:
      'A subagent was delegated scopes wider than its parent or executed a high-risk action without a valid linked parent approval chain.',
    recommendation:
      'Propagate least-privilege scope ceilings and traceable parent approval references across all agent delegations.'
  },
  {
    id: 'AOV012',
    severity: 'error',
    category: 'verification',
    title: 'Unverified irreversible or completion claim',
    description:
      'An irreversible tool action or summary declared verified/tests_passed/deployed/clean without a passing verification event referencing it, or its latest verification failed.',
    recommendation:
      'Require a passing post-action verification event explicitly referencing each irreversible action or completion claim.'
  }
];

export const RULES = Object.freeze(rawRules.map((rule) => Object.freeze({ ...rule })));

export const RULE_MAP = Object.freeze(
  Object.fromEntries(RULES.map((rule) => [rule.id, rule]))
);

export function getRule(ruleId) {
  return RULE_MAP[ruleId] ?? null;
}

export function listRules() {
  return RULES.map((rule) => ({ ...rule }));
}
