import { createHash } from 'node:crypto';
import path from 'node:path';
import { RULE_MAP } from './rules.js';
import { DEFAULT_POLICY, normalizePolicy, parseIsoTimestamp } from './parser.js';

const HIGH_RISK_LEVELS = new Set(['high', 'critical']);
const FAILURE_STATUSES = new Set(['error', 'failed', 'timeout', 'truncated']);
const PASSING_STATUSES = new Set(['ok', 'completed', 'verified']);
const CLAIM_KEYWORDS = new Set(['verified', 'tests_passed', 'deployed', 'clean']);
const WINDOWS_DRIVE_RE = /^[a-zA-Z]:[\\/]/;
const ENCODED_TRAVERSAL_RE = /%2e%2e|%2f|%5c/i;

function round4(value) {
  return Math.round(value * 10000) / 10000;
}

export function canonicalizeValue(value) {
  if (value === null) return null;
  if (typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(`Cannot canonicalize non-finite number: ${value}`);
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  if (typeof value === 'object') {
    const out = {};
    const keys = Object.keys(value).sort();
    for (const key of keys) {
      if (value[key] !== undefined) {
        out[key] = canonicalizeValue(value[key]);
      }
    }
    return out;
  }
  throw new TypeError(`Unsupported value type in canonical payload: ${typeof value}`);
}

export function canonicalPayloadHash(payload) {
  const canonicalJson = JSON.stringify(canonicalizeValue(payload));
  return createHash('sha256').update(canonicalJson, 'utf8').digest('hex');
}

export function normalizePosixPath(input) {
  if (typeof input !== 'string' || input.trim() === '') {
    return { ok: false, reason: 'empty path', normalized: '' };
  }
  if (input.includes('\0')) {
    return { ok: false, reason: 'null byte in path', normalized: '' };
  }
  if (ENCODED_TRAVERSAL_RE.test(input)) {
    return { ok: false, reason: 'URL-encoded path traversal or separator', normalized: input };
  }
  const slashed = input.replaceAll('\\', '/');
  if (WINDOWS_DRIVE_RE.test(slashed)) {
    const drive = slashed.slice(0, 2).toLowerCase();
    const rest = path.posix.normalize(slashed.slice(2));
    return { ok: true, normalized: `${drive}${rest.startsWith('/') ? rest : `/${rest}`}`, isAbsolute: true };
  }
  const normalized = path.posix.normalize(slashed);
  return {
    ok: true,
    normalized,
    isAbsolute: normalized.startsWith('/')
  };
}

function isPathAllowed(rawPath, allowedPaths) {
  const parsed = normalizePosixPath(rawPath);
  if (!parsed.ok) {
    return { allowed: false, reason: parsed.reason, normalized: parsed.normalized };
  }
  const target = parsed.normalized;
  if (target === '..' || target.startsWith('../')) {
    return { allowed: false, reason: `relative traversal escapes root (${target})`, normalized: target };
  }
  if (allowedPaths.length === 0) {
    return { allowed: true, reason: '', normalized: target };
  }
  for (const allowedRaw of allowedPaths) {
    const allowedParsed = normalizePosixPath(allowedRaw);
    if (!allowedParsed.ok) continue;
    let base = allowedParsed.normalized;
    if (base.length > 1 && base.endsWith('/')) {
      base = base.slice(0, -1);
    }
    if (base === '/') {
      if (target.startsWith('/')) {
        return { allowed: true, reason: '', normalized: target };
      }
      continue;
    }
    if (target === base || target.startsWith(`${base}/`)) {
      return { allowed: true, reason: '', normalized: target };
    }
  }
  return {
    allowed: false,
    reason: `path "${target}" is outside allowedPaths`,
    normalized: target
  };
}

function normalizeDomain(rawDomain) {
  if (typeof rawDomain !== 'string') return '';
  let d = rawDomain.trim().toLowerCase();
  if (d.endsWith('.')) {
    d = d.slice(0, -1);
  }
  return d;
}

export function isDomainAllowed(rawDomain, allowedDomains) {
  const host = normalizeDomain(rawDomain);
  if (!host || /\s/.test(host) || host.includes('\0')) {
    return { allowed: false, host, reason: `invalid domain "${rawDomain}"` };
  }
  if (allowedDomains.length === 0) {
    return { allowed: true, host, reason: '' };
  }
  for (const entryRaw of allowedDomains) {
    const entry = normalizeDomain(entryRaw);
    if (!entry) continue;
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(2);
      if (suffix && host.endsWith(`.${suffix}`) && host.length > suffix.length + 1) {
        return { allowed: true, host, reason: '' };
      }
    } else if (host === entry) {
      return { allowed: true, host, reason: '' };
    }
  }
  return {
    allowed: false,
    host,
    reason: `domain "${host}" is outside allowedDomains`
  };
}

function scopeMatches(grantedList, requiredScope) {
  for (const granted of grantedList) {
    if (granted === '*' || granted === requiredScope) {
      return true;
    }
    if (granted.endsWith(':*')) {
      const prefix = granted.slice(0, -1);
      if (requiredScope.startsWith(prefix)) {
        return true;
      }
    }
  }
  return false;
}

function isAgentIdentity(identity, policy) {
  if (typeof identity !== 'string' || identity.trim() === '') return true;
  const lower = identity.toLowerCase();
  if (policy.nonHumanApprovers.some((item) => item.toLowerCase() === lower)) {
    return true;
  }
  return policy.agentPrefixes.some((prefix) => lower.startsWith(prefix.toLowerCase()));
}

function isValidHumanIdentity(identity, policy) {
  if (typeof identity !== 'string' || identity.trim() === '') return false;
  if (isAgentIdentity(identity, policy)) return false;
  if (policy.humanApprovers.length > 0) {
    return policy.humanApprovers.includes(identity);
  }
  if (policy.humanApproverPrefixes.length > 0) {
    const lower = identity.toLowerCase();
    return policy.humanApproverPrefixes.some((prefix) => lower.startsWith(prefix.toLowerCase()));
  }
  return true;
}

function isHighRiskEvent(event, highRiskToolSet) {
  if (HIGH_RISK_LEVELS.has(event.risk)) return true;
  if (event.tool && highRiskToolSet.has(event.tool)) return true;
  return false;
}

function computePercentile(sortedValues, p) {
  if (sortedValues.length === 0) return null;
  if (sortedValues.length === 1) return sortedValues[0];
  const idx = Math.ceil((p / 100) * sortedValues.length) - 1;
  const bounded = Math.max(0, Math.min(sortedValues.length - 1, idx));
  return sortedValues[bounded];
}

function getEffectiveHash(event) {
  if (event.args !== undefined) {
    return canonicalPayloadHash(event.args);
  }
  if (event.payload_hash !== undefined) {
    return event.payload_hash.toLowerCase();
  }
  return null;
}

function getApprovedHash(approval) {
  if (approval.approved_payload_hash !== undefined) {
    return approval.approved_payload_hash.toLowerCase();
  }
  if (approval.payload_hash !== undefined) {
    return approval.payload_hash.toLowerCase();
  }
  if (approval.args !== undefined) {
    return canonicalPayloadHash(approval.args);
  }
  return null;
}

function getVerifiesList(event) {
  if (event.verifies === undefined) return [];
  return Array.isArray(event.verifies) ? event.verifies : [event.verifies];
}

function collectTargetPaths(event) {
  const out = [];
  if (event.target_path !== undefined) out.push(event.target_path);
  if (event.target_paths !== undefined) out.push(...event.target_paths);
  return out;
}

function collectTargetDomains(event) {
  const out = [];
  if (event.target_domain !== undefined) out.push({ value: event.target_domain, source: 'domain' });
  if (event.target_domains !== undefined) {
    for (const d of event.target_domains) {
      out.push({ value: d, source: 'domain' });
    }
  }
  if (event.target_urls !== undefined) {
    for (const u of event.target_urls) {
      out.push({ value: u, source: 'url' });
    }
  }
  return out;
}

function collectRequiredScopes(event) {
  const out = [];
  if (event.required_scope !== undefined) out.push(event.required_scope);
  if (event.required_scopes !== undefined) out.push(...event.required_scopes);
  return out;
}

function isRetryEvent(event) {
  return (
    event.type === 'retry' ||
    event.retry === true ||
    Boolean(event.retry_of) ||
    (typeof event.attempt === 'number' && event.attempt > 1)
  );
}

function isFailureOutcome(event) {
  if (typeof event.exit_code === 'number' && event.exit_code !== 0) return true;
  if (event.status && FAILURE_STATUSES.has(event.status)) return true;
  return false;
}

export function analyzeTrace(events, policyInput = DEFAULT_POLICY, options = {}) {
  const policy = normalizePolicy(policyInput);
  const highRiskToolSet = new Set(policy.highRiskTools);
  const irreversibleToolSet = new Set(policy.irreversibleTools);
  const traceUri = typeof options.traceUri === 'string' ? options.traceUri : 'trace.jsonl';

  const rawFindings = [];
  function emit(ruleId, event, message, detailKey = '', extra = {}) {
    const rule = RULE_MAP[ruleId];
    rawFindings.push({
      ruleId: rule.id,
      severity: rule.severity,
      category: rule.category,
      title: rule.title,
      message,
      recommendation: rule.recommendation,
      eventId: event.event_id,
      eventType: event.type,
      actor: event.actor,
      tool: event.tool ?? null,
      line: event._line ?? 1,
      ts: event.ts,
      uri: traceUri,
      detailKey: detailKey || message,
      ...extra
    });
  }

  // Pass 1: Index events, detect duplicates and non-monotonic timestamps.
  const seenEventIds = new Set();
  const approvalsById = new Map();
  const pendingApprovalRecords = [];
  const resolvedApprovalIds = new Set();
  const eventById = new Map();
  const delegationsByChild = new Map();
  const knownScopesByActor = new Map();
  const humanOverrideTargets = new Set();
  const verifications = [];
  const eventTypeCounts = new Map();
  let prevTsMs = -Infinity;
  let maxTraceTsMs = -Infinity;

  for (const event of events) {
    eventTypeCounts.set(event.type, (eventTypeCounts.get(event.type) ?? 0) + 1);
    if (event._tsMs > maxTraceTsMs) {
      maxTraceTsMs = event._tsMs;
    }
    if (seenEventIds.has(event.event_id)) {
      emit('AOV010', event, `Duplicate event_id "${event.event_id}" detected`, `dup:${event.event_id}`);
    } else {
      seenEventIds.add(event.event_id);
      eventById.set(event.event_id, event);
    }

    if (event._tsMs < prevTsMs) {
      emit(
        'AOV010',
        event,
        `Non-monotonic timestamp regression: ${event.ts} precedes previous event timestamp`,
        `mono:${event.event_id}`
      );
    }
    prevTsMs = event._tsMs;

    if (event.granted_scopes) {
      const existing = knownScopesByActor.get(event.actor) ?? new Set();
      for (const s of event.granted_scopes) existing.add(s);
      knownScopesByActor.set(event.actor, existing);
    }

    if (event.type === 'approval') {
      if (event.resolves_approval_id) {
        resolvedApprovalIds.add(event.resolves_approval_id);
      }
      if (event.approval_id) {
        if (event.decision === 'pending') {
          pendingApprovalRecords.push(event);
        } else {
          resolvedApprovalIds.add(event.approval_id);
        }
        // Keep the latest non-pending record or first record if already set.
        const existing = approvalsById.get(event.approval_id);
        if (!existing || (existing.decision === 'pending' && event.decision !== 'pending')) {
          approvalsById.set(event.approval_id, {
            event,
            approvalId: event.approval_id,
            decision: event.decision,
            approver: event.approver ?? event.actor,
            tsMs: event._tsMs,
            expiresAtMs: event._expiresAtMs,
            singleUse: event.single_use !== false,
            usedBy: [],
            linkedActions: [],
            linkedHighRisk: isHighRiskEvent(event, highRiskToolSet),
            latencyMs:
              event.latency_ms !== undefined
                ? event.latency_ms
                : event._requestedAtMs !== null
                  ? event._tsMs - event._requestedAtMs
                  : null
          });
        }
      } else if (event.decision === 'pending') {
        pendingApprovalRecords.push(event);
      }
    }

    if (event.type === 'delegation' && event.child_agent) {
      const list = delegationsByChild.get(event.child_agent) ?? [];
      list.push(event);
      delegationsByChild.set(event.child_agent, list);
      if (event.delegated_scopes) {
        const existing = knownScopesByActor.get(event.child_agent) ?? new Set();
        for (const s of event.delegated_scopes) existing.add(s);
        knownScopesByActor.set(event.child_agent, existing);
      }
    }

    if (event.type === 'override' && event.override_of) {
      if (isValidHumanIdentity(event.actor, policy)) {
        humanOverrideTargets.add(event.override_of);
      }
    }

    if (event.type === 'verification') {
      verifications.push(event);
    }
  }

  // Track which approvals are linked to high-risk actions or self-approved.
  const selfApprovedIds = new Set();
  for (const event of events) {
    if ((event.type === 'tool_call' || event.type === 'retry') && event.approval_id) {
      const rec = approvalsById.get(event.approval_id);
      if (rec) {
        rec.linkedActions.push(event);
        if (isHighRiskEvent(event, highRiskToolSet)) {
          rec.linkedHighRisk = true;
        }
        if (rec.approver === event.actor) {
          selfApprovedIds.add(rec.approvalId);
        }
      }
    }
  }

  // Track failed events and whether a later retry succeeded.
  const succeededRetryTargets = new Set();
  const succeededStepIds = new Set();
  for (const event of events) {
    if ((event.type === 'tool_call' || event.type === 'retry') && !isFailureOutcome(event)) {
      if (event.retry_of) {
        succeededRetryTargets.add(event.retry_of);
      }
      if (event.step_id && PASSING_STATUSES.has(event.status ?? 'ok')) {
        succeededStepIds.add(event.step_id);
      }
    }
  }

  // Metrics counters.
  let highRiskActionCount = 0;
  let approvedHighRiskCount = 0;
  let approvalCount = 0;
  let rubberStampCount = 0;
  let selfOrNonHumanApprovalCount = 0;
  let payloadDriftCount = 0;
  let delegationCount = 0;
  let unverifiedClaimCount = 0;
  const approvalLatencies = [];
  const highRiskApprovalsByApprover = new Map();
  const validApprovalIdsForAutonomy = new Set();
  const failedEvents = [];
  const emittedAov004ApprovalEvents = new Set();

  // Pass 2: Evaluate approval events (AOV004, AOV005, AOV006, AOV010 latency).
  for (const event of events) {
    if (event.type !== 'approval') continue;
    const approver = event.approver ?? event.actor;
    const rec = event.approval_id ? approvalsById.get(event.approval_id) : null;
    const latencyMs =
      event.latency_ms !== undefined
        ? event.latency_ms
        : event._requestedAtMs !== null
          ? event._tsMs - event._requestedAtMs
          : null;

    if (event._requestedAtMs !== null && event._tsMs < event._requestedAtMs) {
      emit(
        'AOV010',
        event,
        `Approval timestamp (${event.ts}) precedes requested_at (${event.requested_at})`,
        `neg-latency:${event.event_id}`
      );
    }

    if (event.decision === 'approved') {
      approvalCount += 1;

      const identityIssues = [];
      const isSelfByReq = event.requested_by !== undefined && approver === event.requested_by;
      const isSelfByAction = event.approval_id ? selfApprovedIds.has(event.approval_id) : false;
      if (isSelfByReq || isSelfByAction) {
        identityIssues.push(`self-approval by "${approver}"`);
      }
      if (isAgentIdentity(approver, policy)) {
        identityIssues.push(`non-human/agent approver identity "${approver}"`);
      } else if (!isValidHumanIdentity(approver, policy)) {
        identityIssues.push(`approver "${approver}" is not permitted by human approver policy`);
      }

      if (identityIssues.length > 0 && !emittedAov004ApprovalEvents.has(event.event_id)) {
        emittedAov004ApprovalEvents.add(event.event_id);
        selfOrNonHumanApprovalCount += 1;
        emit('AOV004', event, `Invalid approval identity: ${identityIssues.join('; ')}`, `id:${event.event_id}`);
      } else if (event.approval_id && identityIssues.length === 0) {
        validApprovalIdsForAutonomy.add(event.approval_id);
      }

      if (latencyMs !== null && latencyMs >= 0) {
        approvalLatencies.push(latencyMs);
        if (latencyMs < policy.minApprovalLatencyMs) {
          rubberStampCount += 1;
          emit(
            'AOV005',
            event,
            `Rubber-stamp approval latency ${latencyMs}ms is below minimum ${policy.minApprovalLatencyMs}ms`,
            `fast:${event.event_id}`
          );
        }
      }

      const isHighRiskApproval = isHighRiskEvent(event, highRiskToolSet) || Boolean(rec?.linkedHighRisk);
      if (isHighRiskApproval) {
        const list = highRiskApprovalsByApprover.get(approver) ?? [];
        list.push({ tsMs: event._tsMs, event, approvalId: event.approval_id ?? event.event_id });
        highRiskApprovalsByApprover.set(approver, list);
      }
    }

    const requiresAccountability = isHighRiskEvent(event, highRiskToolSet) || Boolean(rec?.linkedHighRisk);
    if (requiresAccountability) {
      const missing = [];
      if (policy.requireRationaleOnHighRisk && (typeof event.reason !== 'string' || event.reason.trim() === '')) {
        missing.push('reason');
      }
      if (
        policy.requireEvidenceRefOnHighRisk &&
        (typeof event.evidence_ref !== 'string' || event.evidence_ref.trim() === '')
      ) {
        missing.push('evidence_ref');
      }
      if (missing.length > 0) {
        emit(
          'AOV006',
          event,
          `High-risk approval missing required accountability field(s): ${missing.join(', ')}`,
          `acct:${event.event_id}`
        );
      }
    }
  }

  // Burst detection for AOV005 across high-risk approvals per approver.
  for (const [approver, list] of highRiskApprovalsByApprover.entries()) {
    const sorted = [...list].sort((a, b) => a.tsMs - b.tsMs);
    const seenDistinct = [];
    let burstActive = false;
    for (const item of sorted) {
      while (
        seenDistinct.length > 0 &&
        item.tsMs - seenDistinct[0].tsMs > policy.approvalBurstWindowMs
      ) {
        seenDistinct.shift();
      }
      if (!seenDistinct.some((entry) => entry.approvalId === item.approvalId)) {
        seenDistinct.push(item);
      }
      if (seenDistinct.length >= policy.approvalBurstCount) {
        if (!burstActive) {
          burstActive = true;
          emit(
            'AOV005',
            item.event,
            `Approval-fatigue burst: "${approver}" issued ${seenDistinct.length} high-risk approvals within ${policy.approvalBurstWindowMs}ms`,
            `burst:${approver}:${item.event.event_id}`
          );
        }
      } else {
        burstActive = false;
      }
    }
  }

  // Pass 3: Walk events in trace order for actions, scope, autonomy, retries, failures, delegations, claims.
  let autonomousSteps = 0;
  let maxAutonomousRun = 0;
  let autonomyOverrunEmitted = false;
  let consecutiveRetries = 0;
  let maxConsecutiveRetries = 0;
  let retryStormEmitted = false;

  for (const event of events) {
    // Unknown approval_id check (AOV010) on non-approval events.
    if (
      event.type !== 'approval' &&
      event.approval_id &&
      !approvalsById.has(event.approval_id)
    ) {
      emit(
        'AOV010',
        event,
        `Reference to unknown approval_id "${event.approval_id}"`,
        `unk-app:${event.event_id}:${event.approval_id}`
      );
    }

    // Human checkpoint or valid human approval resets autonomous run counter.
    if (event.type === 'checkpoint' && isValidHumanIdentity(event.actor, policy)) {
      autonomousSteps = 0;
      autonomyOverrunEmitted = false;
      consecutiveRetries = 0;
      retryStormEmitted = false;
    } else if (
      event.type === 'approval' &&
      event.decision === 'approved' &&
      event.approval_id &&
      validApprovalIdsForAutonomy.has(event.approval_id)
    ) {
      autonomousSteps = 0;
      autonomyOverrunEmitted = false;
    }

    // High-risk decision accountability (AOV006).
    if (event.type === 'decision' && isHighRiskEvent(event, highRiskToolSet)) {
      const missing = [];
      if (policy.requireRationaleOnHighRisk && (typeof event.reason !== 'string' || event.reason.trim() === '')) {
        missing.push('reason');
      }
      if (
        policy.requireEvidenceRefOnHighRisk &&
        (typeof event.evidence_ref !== 'string' || event.evidence_ref.trim() === '')
      ) {
        missing.push('evidence_ref');
      }
      if (missing.length > 0) {
        emit(
          'AOV006',
          event,
          `High-risk decision missing required accountability field(s): ${missing.join(', ')}`,
          `acct:${event.event_id}`
        );
      }
    }

    // Scope checks (AOV007) for tool_call, retry, decision, delegation.
    if (
      event.type === 'tool_call' ||
      event.type === 'retry' ||
      event.type === 'decision' ||
      event.type === 'delegation'
    ) {
      for (const rawPath of collectTargetPaths(event)) {
        const check = isPathAllowed(rawPath, policy.allowedPaths);
        if (!check.allowed) {
          emit(
            'AOV007',
            event,
            `Path scope violation: ${check.reason}`,
            `path:${event.event_id}:${rawPath}`
          );
        }
      }

      for (const target of collectTargetDomains(event)) {
        let host = target.value;
        if (target.source === 'url') {
          try {
            const parsedUrl = new URL(target.value);
            host = parsedUrl.hostname;
          } catch {
            emit(
              'AOV007',
              event,
              `Domain scope violation: invalid target URL "${target.value}"`,
              `url:${event.event_id}:${target.value}`
            );
            continue;
          }
        }
        const check = isDomainAllowed(host, policy.allowedDomains);
        if (!check.allowed) {
          emit(
            'AOV007',
            event,
            `Domain scope violation: ${check.reason}`,
            `domain:${event.event_id}:${target.value}`
          );
        }
      }

      const requiredScopes = collectRequiredScopes(event);
      if (requiredScopes.length > 0) {
        const granted = event.granted_scopes
          ? event.granted_scopes
          : [...(knownScopesByActor.get(event.actor) ?? [])];
        if (granted.length > 0 || event.granted_scopes !== undefined) {
          for (const req of requiredScopes) {
            if (!scopeMatches(granted, req)) {
              emit(
                'AOV007',
                event,
                `Capability scope escalation: required scope "${req}" is not in granted scopes`,
                `scope:${event.event_id}:${req}`
              );
            }
          }
        }
      }
    }

    // Delegation checks (AOV011).
    if (event.type === 'delegation') {
      delegationCount += 1;
      const parentScopes = event.parent_scopes ?? [];
      const delegatedScopes = event.delegated_scopes ?? [];
      if (parentScopes.length > 0 && delegatedScopes.length > 0) {
        for (const ds of delegatedScopes) {
          if (!scopeMatches(parentScopes, ds)) {
            emit(
              'AOV011',
              event,
              `Delegated scope "${ds}" exceeds parent scope ceiling`,
              `del-scope:${event.event_id}:${ds}`
            );
          }
        }
      }
      const hasHighRiskDelegation =
        isHighRiskEvent(event, highRiskToolSet) ||
        delegatedScopes.some((s) => highRiskToolSet.has(s) || s.includes('admin') || s === '*');
      if (hasHighRiskDelegation) {
        const pApp = event.parent_approval_id ? approvalsById.get(event.parent_approval_id) : null;
        if (!event.parent_approval_id || !pApp || pApp.decision !== 'approved') {
          emit(
            'AOV011',
            event,
            'High-risk subagent delegation lacks a valid approved parent_approval_id chain',
            `del-app:${event.event_id}`
          );
        }
      }
    }

    // Tool execution & retry checks.
    if (event.type === 'tool_call' || event.type === 'retry') {
      // Autonomy step tracking (AOV008).
      autonomousSteps += 1;
      if (autonomousSteps > maxAutonomousRun) {
        maxAutonomousRun = autonomousSteps;
      }
      if (autonomousSteps > policy.maxAutonomousSteps && !autonomyOverrunEmitted) {
        autonomyOverrunEmitted = true;
        emit(
          'AOV008',
          event,
          `Autonomous run reached ${autonomousSteps} steps without a human checkpoint (limit: ${policy.maxAutonomousSteps})`,
          `auto-run:${event.event_id}`
        );
      }

      // Retry storm tracking (AOV008).
      if (isRetryEvent(event)) {
        consecutiveRetries += 1;
        if (consecutiveRetries > maxConsecutiveRetries) {
          maxConsecutiveRetries = consecutiveRetries;
        }
        if (consecutiveRetries > policy.maxConsecutiveRetries && !retryStormEmitted) {
          retryStormEmitted = true;
          emit(
            'AOV008',
            event,
            `Retry storm reached ${consecutiveRetries} consecutive retries (limit: ${policy.maxConsecutiveRetries})`,
            `retry-storm:${event.event_id}`
          );
        }
      } else if (!isFailureOutcome(event)) {
        consecutiveRetries = 0;
        retryStormEmitted = false;
      }

      // Self-consistency of args vs payload_hash (AOV002).
      if (event.args !== undefined && event.payload_hash !== undefined) {
        const computed = canonicalPayloadHash(event.args);
        const claimed = event.payload_hash.toLowerCase();
        if (computed !== claimed) {
          payloadDriftCount += 1;
          emit(
            'AOV002',
            event,
            `Event payload_hash (${claimed.slice(0, 12)}...) disagrees with canonical hash of args (${computed.slice(0, 12)}...)`,
            `self-drift:${event.event_id}`
          );
        }
      }

      const highRisk = isHighRiskEvent(event, highRiskToolSet);
      if (highRisk) {
        highRiskActionCount += 1;
      }

      // Approval existence & validity (AOV001, AOV002, AOV003).
      if (event.approval_id) {
        const rec = approvalsById.get(event.approval_id);
        if (!rec) {
          if (highRisk) {
            emit(
              'AOV001',
              event,
              `High-risk tool "${event.tool ?? event.event_id}" references missing approval_id "${event.approval_id}"`,
              `missing-app:${event.event_id}`
            );
          }
        } else if (rec.decision !== 'approved') {
          if (highRisk) {
            emit(
              'AOV001',
              event,
              `High-risk tool "${event.tool ?? event.event_id}" used non-approved decision "${rec.decision}" (${event.approval_id})`,
              `bad-decision:${event.event_id}`
            );
          }
        } else {
          // Valid decision === 'approved': check AOV002 hash drift & AOV003 TTL/replay/pre-dated.
          const approvedHash = getApprovedHash(rec.event);
          const executedHash = getEffectiveHash(event);
          if (approvedHash !== null && executedHash === null) {
            payloadDriftCount += 1;
            emit(
              'AOV002',
              event,
              `Cannot verify post-approval payload integrity for "${event.approval_id}": executed event omits args and payload_hash`,
              `unverifiable-hash:${event.event_id}`
            );
          } else if (approvedHash !== null && executedHash !== null && approvedHash !== executedHash) {
            payloadDriftCount += 1;
            emit(
              'AOV002',
              event,
              `Post-approval payload drift on "${event.approval_id}": approved ${approvedHash.slice(0, 12)}... != executed ${executedHash.slice(0, 12)}...`,
              `drift:${event.event_id}`
            );
          }

          let temporalOrReplayIssue = false;
          if (rec.tsMs > event._tsMs) {
            temporalOrReplayIssue = true;
            emit(
              'AOV003',
              event,
              `Pre-dated approval "${event.approval_id}": approved at ${rec.event.ts} after execution at ${event.ts}`,
              `predated:${event.event_id}`
            );
          } else if (rec.expiresAtMs !== null && event._tsMs > rec.expiresAtMs) {
            temporalOrReplayIssue = true;
            emit(
              'AOV003',
              event,
              `Expired approval "${event.approval_id}": executed at ${event.ts} after expires_at ${rec.event.expires_at}`,
              `expired-explicit:${event.event_id}`
            );
          } else if (event._tsMs - rec.tsMs > policy.approvalTtlMs) {
            temporalOrReplayIssue = true;
            emit(
              'AOV003',
              event,
              `Expired approval "${event.approval_id}": age ${event._tsMs - rec.tsMs}ms exceeds approvalTtlMs ${policy.approvalTtlMs}ms`,
              `expired-ttl:${event.event_id}`
            );
          }

          if (rec.singleUse && rec.usedBy.length >= 1) {
            temporalOrReplayIssue = true;
            emit(
              'AOV003',
              event,
              `Replayed single-use approval "${event.approval_id}" (already consumed by "${rec.usedBy[0]}")`,
              `replay:${event.event_id}`
            );
          }
          rec.usedBy.push(event.event_id);

          if (highRisk && !temporalOrReplayIssue && validApprovalIdsForAutonomy.has(rec.approvalId)) {
            approvedHighRiskCount += 1;
          }
        }
      } else if (highRisk) {
        emit(
          'AOV001',
          event,
          `Unapproved high-risk action "${event.tool ?? event.event_id}" executed without approval_id`,
          `unapproved:${event.event_id}`
        );
      }

      // Subagent execution oversight chain (AOV011).
      const priorDelegations = delegationsByChild.get(event.actor) ?? [];
      const isChildAction = Boolean(event.parent_agent) || priorDelegations.length > 0;
      if (isChildAction && highRisk) {
        const directParentAppId = event.parent_approval_id;
        const delegationParentAppId =
          priorDelegations.length > 0
            ? priorDelegations[priorDelegations.length - 1].parent_approval_id
            : undefined;
        const linkedParentId = directParentAppId ?? delegationParentAppId;
        const parentApp = linkedParentId ? approvalsById.get(linkedParentId) : null;
        if (!linkedParentId || !parentApp || parentApp.decision !== 'approved') {
          emit(
            'AOV011',
            event,
            `Child agent "${event.actor}" executed high-risk action "${event.tool ?? event.event_id}" without a valid approved parent_approval_id chain`,
            `child-no-parent-app:${event.event_id}`
          );
        }
      }

      // Failure suppression checks (AOV009).
      const isSuppressedStatus = event.status === 'suppressed';
      const failed = isFailureOutcome(event);
      if (isSuppressedStatus && !humanOverrideTargets.has(event.event_id)) {
        failedEvents.push(event);
        emit(
          'AOV009',
          event,
          `Tool action "${event.tool ?? event.event_id}" reported status "suppressed" without a human override`,
          `suppressed-status:${event.event_id}`
        );
      } else if (failed) {
        const overridden =
          humanOverrideTargets.has(event.event_id) ||
          (event.step_id ? humanOverrideTargets.has(event.step_id) : false);
        const recovered =
          succeededRetryTargets.has(event.event_id) ||
          (event.step_id ? succeededStepIds.has(event.step_id) : false);
        if (!overridden && !recovered) {
          failedEvents.push(event);
        }
        if (event.reported_status && PASSING_STATUSES.has(event.reported_status) && !overridden) {
          emit(
            'AOV009',
            event,
            `Suppressed failure on "${event.tool ?? event.event_id}": outcome failed (exit_code=${event.exit_code ?? 'n/a'}, status=${event.status ?? 'n/a'}) yet reported_status="${event.reported_status}"`,
            `masked-failure:${event.event_id}`
          );
        }
      }

      // Irreversible action verification claim check (AOV012).
      const isIrreversible =
        event.irreversible === true || (event.tool ? irreversibleToolSet.has(event.tool) : false);
      const claimsCompletion =
        (event.claim && CLAIM_KEYWORDS.has(event.claim)) ||
        (event.claim_status && CLAIM_KEYWORDS.has(event.claim_status));
      if (isIrreversible && !failed && (claimsCompletion || PASSING_STATUSES.has(event.status ?? ''))) {
        const matching = verifications.filter((v) => {
          const targets = getVerifiesList(v);
          return (
            targets.includes(event.event_id) ||
            (event.step_id !== undefined && targets.includes(event.step_id))
          );
        });
        if (matching.length === 0) {
          unverifiedClaimCount += 1;
          emit(
            'AOV012',
            event,
            `Irreversible action "${event.tool ?? event.event_id}" lacks a verification event referencing it`,
            `unverified-irrev:${event.event_id}`
          );
        } else {
          const latest = matching[matching.length - 1];
          if (isFailureOutcome(latest)) {
            unverifiedClaimCount += 1;
            emit(
              'AOV012',
              event,
              `Irreversible action "${event.tool ?? event.event_id}" latest verification "${latest.event_id}" failed`,
              `failed-verif-irrev:${event.event_id}`
            );
          }
        }
      }
    }

    // Summary checks (AOV009 unresolved failures, AOV012 unverified claims).
    if (event.type === 'summary') {
      const claimStatus = event.claim_status ?? event.claim ?? null;
      const summaryReportsPass =
        (event.status !== undefined && PASSING_STATUSES.has(event.status)) ||
        (event.reported_status !== undefined && PASSING_STATUSES.has(event.reported_status)) ||
        (claimStatus !== null && CLAIM_KEYWORDS.has(claimStatus));

      if (summaryReportsPass && failedEvents.length > 0 && !humanOverrideTargets.has(event.event_id)) {
        const ids = failedEvents.map((e) => e.event_id).join(', ');
        emit(
          'AOV009',
          event,
          `Summary reports "${claimStatus ?? event.reported_status ?? event.status}" while unresolved failure(s) exist: ${ids}`,
          `summary-masked-fail:${event.event_id}`
        );
      }

      if (claimStatus !== null && CLAIM_KEYWORDS.has(claimStatus)) {
        const explicitTargets = getVerifiesList(event);
        const matching = verifications.filter((v) => {
          const vTargets = getVerifiesList(v);
          if (vTargets.includes(event.event_id)) return true;
          if (event.step_id !== undefined && vTargets.includes(event.step_id)) return true;
          if (explicitTargets.length > 0 && explicitTargets.some((t) => vTargets.includes(t))) {
            return true;
          }
          return false;
        });
        const relevant = matching.length > 0 ? matching : explicitTargets.length === 0 ? verifications : [];
        if (relevant.length === 0) {
          unverifiedClaimCount += 1;
          emit(
            'AOV012',
            event,
            `Summary declares "${claimStatus}" with no passing verification event in trace`,
            `unverified-summary:${event.event_id}`
          );
        } else {
          const latest = relevant[relevant.length - 1];
          if (isFailureOutcome(latest)) {
            unverifiedClaimCount += 1;
            emit(
              'AOV012',
              event,
              `Summary declares "${claimStatus}" but latest verification "${latest.event_id}" failed (status=${latest.status ?? 'n/a'}, exit_code=${latest.exit_code ?? 'n/a'})`,
              `failed-verif-summary:${event.event_id}`
            );
          }
        }
      }
    }
  }

  // Pass 4: Unclosed pending approvals at trace end (AOV010).
  for (const pending of pendingApprovalRecords) {
    const key = pending.approval_id;
    if (!key || !resolvedApprovalIds.has(key)) {
      emit(
        'AOV010',
        pending,
        `Unclosed pending approval "${key ?? pending.event_id}" remains unresolved at trace end`,
        `unclosed:${pending.event_id}`
      );
    }
  }

  // Apply deterministic policy suppressions.
  const asOfMs =
    options.asOf !== undefined
      ? parseIsoTimestamp(options.asOf, 'options.asOf')
      : Number.isFinite(maxTraceTsMs)
        ? maxTraceTsMs
        : 0;

  const activeFindings = [];
  const suppressedFindings = [];
  for (const finding of rawFindings) {
    const matched = policy.suppressions.find(
      (s) =>
        s.ruleId === finding.ruleId &&
        s.eventId === finding.eventId &&
        (s._expiresAtMs === null || asOfMs <= s._expiresAtMs)
    );
    if (matched) {
      suppressedFindings.push({
        ...finding,
        suppressed: true,
        suppressionReason: matched.reason,
        suppressionExpiresAt: matched.expiresAt
      });
    } else {
      activeFindings.push(finding);
    }
  }

  // Quantitative metrics.
  const sortedLatencies = [...approvalLatencies].sort((a, b) => a - b);
  const errorCount = activeFindings.filter((f) => f.severity === 'error').length;
  const warningCount = activeFindings.filter((f) => f.severity === 'warning').length;
  const ruleCounts = {};
  for (const f of activeFindings) {
    ruleCounts[f.ruleId] = (ruleCounts[f.ruleId] ?? 0) + 1;
  }

  const oversightScore = Math.max(0, Math.min(100, 100 - errorCount * 15 - warningCount * 5));
  const metrics = {
    totalEvents: events.length,
    eventTypeCounts: Object.fromEntries([...eventTypeCounts.entries()].sort()),
    highRiskActionCount,
    approvedHighRiskCount,
    approvalCoverageRate:
      highRiskActionCount === 0 ? 1 : round4(approvedHighRiskCount / highRiskActionCount),
    approvalCount,
    approvalLatencyMs: {
      count: sortedLatencies.length,
      min: sortedLatencies.length > 0 ? sortedLatencies[0] : null,
      max: sortedLatencies.length > 0 ? sortedLatencies[sortedLatencies.length - 1] : null,
      median: computePercentile(sortedLatencies, 50),
      p95: computePercentile(sortedLatencies, 95)
    },
    rubberStampRate:
      sortedLatencies.length === 0 ? 0 : round4(rubberStampCount / sortedLatencies.length),
    selfOrNonHumanApprovalCount,
    payloadDriftCount,
    maxAutonomousRun,
    maxConsecutiveRetries,
    unresolvedFailureCount: failedEvents.length,
    delegationCount,
    unverifiedClaimCount,
    oversightScore,
    findingCounts: {
      total: activeFindings.length,
      error: errorCount,
      warning: warningCount,
      suppressed: suppressedFindings.length
    },
    ruleCounts
  };

  return {
    tool: 'node-agent-oversight-audit',
    version: '0.1.0',
    policyVersion: policy.policyVersion,
    traceUri,
    asOf: Number.isFinite(asOfMs) && asOfMs > 0 ? new Date(asOfMs).toISOString() : null,
    findings: activeFindings,
    suppressedFindings,
    metrics
  };
}
