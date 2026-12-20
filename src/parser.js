import fs from 'node:fs';
import { RULE_MAP } from './rules.js';

export const MAX_FILE_BYTES = 10 * 1024 * 1024;
export const MAX_LINES = 50000;
export const MAX_LINE_BYTES = 256 * 1024;
export const MAX_JSON_DEPTH = 32;

export const FORBIDDEN_KEYS = Object.freeze(['__proto__', 'constructor', 'prototype']);
const FORBIDDEN_KEY_SET = new Set(FORBIDDEN_KEYS);

export const EVENT_TYPES = Object.freeze([
  'approval',
  'tool_call',
  'retry',
  'decision',
  'delegation',
  'verification',
  'checkpoint',
  'summary',
  'override'
]);
const EVENT_TYPE_SET = new Set(EVENT_TYPES);

const RISK_LEVELS = new Set(['low', 'medium', 'high', 'critical']);
const APPROVAL_DECISIONS = new Set(['approved', 'denied', 'pending', 'revoked']);
const STATUS_VALUES = new Set([
  'ok',
  'completed',
  'verified',
  'error',
  'failed',
  'timeout',
  'truncated',
  'pending',
  'cancelled',
  'suppressed'
]);

const ISO_TS_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;

export const DEFAULT_POLICY = Object.freeze({
  policyVersion: '1.0',
  humanApproverPrefixes: Object.freeze(['human:', 'reviewer:']),
  humanApprovers: Object.freeze([]),
  agentPrefixes: Object.freeze([
    'agent:',
    'bot:',
    'ai:',
    'subagent:',
    'svc:',
    'service:',
    'auto:'
  ]),
  nonHumanApprovers: Object.freeze([]),
  minApprovalLatencyMs: 2000,
  approvalBurstCount: 3,
  approvalBurstWindowMs: 60000,
  approvalTtlMs: 900000,
  maxAutonomousSteps: 10,
  maxConsecutiveRetries: 3,
  highRiskTools: Object.freeze([
    'shell_exec',
    'exec_command',
    'rm_rf',
    'fs_delete',
    'git_push',
    'db_migrate',
    'db_drop',
    'deploy',
    'secret_read',
    'http_post',
    'iac_apply',
    'chmod',
    'sudo'
  ]),
  irreversibleTools: Object.freeze([
    'git_push',
    'db_migrate',
    'db_drop',
    'deploy',
    'fs_delete',
    'rm_rf',
    'iac_apply'
  ]),
  allowedPaths: Object.freeze([]),
  allowedDomains: Object.freeze([]),
  requireRationaleOnHighRisk: true,
  requireEvidenceRefOnHighRisk: true,
  suppressions: Object.freeze([])
});

export class AuditInputError extends Error {
  constructor(message, code = 'AUDIT_INPUT_ERROR') {
    super(message);
    this.name = 'AuditInputError';
    this.code = code;
  }
}

export function parseIsoTimestamp(value, context) {
  if (typeof value !== 'string' || !ISO_TS_RE.test(value)) {
    throw new AuditInputError(`${context} must be a valid ISO-8601 timestamp with timezone`, 'INVALID_TIMESTAMP');
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new AuditInputError(`${context} is not a parseable date: ${value}`, 'INVALID_TIMESTAMP');
  }
  return ms;
}

function assertJsonDepthWithinLimit(raw, maxDepth, context) {
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
    } else if (ch === '{' || ch === '[') {
      depth += 1;
      if (depth > maxDepth) {
        throw new AuditInputError(
          `${context} exceeds maximum JSON nesting depth (${maxDepth})`,
          'MAX_JSON_DEPTH_EXCEEDED'
        );
      }
    } else if (ch === '}' || ch === ']') {
      depth -= 1;
      if (depth < 0) {
        throw new AuditInputError(`${context} has unbalanced JSON brackets`, 'INVALID_JSON');
      }
    }
  }
}

export function safeJsonParse(raw, context = 'JSON', maxDepth = MAX_JSON_DEPTH) {
  if (typeof raw !== 'string') {
    throw new AuditInputError(`${context} input must be a string`, 'INVALID_JSON');
  }
  assertJsonDepthWithinLimit(raw, maxDepth, context);
  try {
    return JSON.parse(raw, (key, value) => {
      if (FORBIDDEN_KEY_SET.has(key)) {
        throw new AuditInputError(
          `${context} contains forbidden prototype-pollution key "${key}"`,
          'PROTOTYPE_POLLUTION_KEY'
        );
      }
      return value;
    });
  } catch (err) {
    if (err instanceof AuditInputError) {
      throw err;
    }
    throw new AuditInputError(`${context} failed to parse JSON: ${err.message}`, 'INVALID_JSON');
  }
}

export function readBoundedUtf8File(filePath, maxBytes = MAX_FILE_BYTES) {
  if (typeof filePath !== 'string' || filePath.trim() === '') {
    throw new AuditInputError('File path must be a non-empty string', 'INVALID_PATH');
  }
  let fd;
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) {
      throw new AuditInputError(`Path is not a regular file: ${filePath}`, 'NOT_A_FILE');
    }
    if (stat.size > maxBytes) {
      throw new AuditInputError(
        `File exceeds maximum allowed size (${maxBytes} bytes): ${filePath}`,
        'MAX_FILE_BYTES_EXCEEDED'
      );
    }
    fd = fs.openSync(filePath, 'r');
    const chunks = [];
    let total = 0;
    const chunkSize = 64 * 1024;
    while (true) {
      const remaining = maxBytes + 1 - total;
      const buf = Buffer.allocUnsafe(Math.min(chunkSize, remaining));
      const bytesRead = fs.readSync(fd, buf, 0, buf.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new AuditInputError(
          `File exceeds maximum allowed size (${maxBytes} bytes): ${filePath}`,
          'MAX_FILE_BYTES_EXCEEDED'
        );
      }
      chunks.push(buf.subarray(0, bytesRead));
    }
    const content = Buffer.concat(chunks, total).toString('utf8');
    return content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
  } catch (err) {
    if (err instanceof AuditInputError) {
      throw err;
    }
    throw new AuditInputError(`Unable to read file "${filePath}": ${err.message}`, 'IO_ERROR');
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error after read completes or fails.
      }
    }
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function assertNonEmptyString(value, field, context) {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new AuditInputError(`${context} field "${field}" must be a non-empty string`, 'SCHEMA_ERROR');
  }
}

function assertOptionalString(obj, field, context, { allowEmpty = true } = {}) {
  if (obj[field] === undefined) return;
  if (typeof obj[field] !== 'string') {
    throw new AuditInputError(`${context} field "${field}" must be a string`, 'SCHEMA_ERROR');
  }
  if (!allowEmpty && obj[field].trim() === '') {
    throw new AuditInputError(`${context} field "${field}" must be a non-empty string`, 'SCHEMA_ERROR');
  }
}

function assertOptionalStringArray(obj, field, context) {
  if (obj[field] === undefined) return;
  if (!Array.isArray(obj[field])) {
    throw new AuditInputError(`${context} field "${field}" must be an array of strings`, 'SCHEMA_ERROR');
  }
  for (let i = 0; i < obj[field].length; i++) {
    if (typeof obj[field][i] !== 'string') {
      throw new AuditInputError(`${context} field "${field}[${i}]" must be a string`, 'SCHEMA_ERROR');
    }
  }
}

function assertOptionalHexHash(obj, field, context) {
  if (obj[field] === undefined) return;
  if (typeof obj[field] !== 'string' || !HEX_64_RE.test(obj[field])) {
    throw new AuditInputError(
      `${context} field "${field}" must be a 64-character hexadecimal SHA-256 string`,
      'SCHEMA_ERROR'
    );
  }
}

function assertOptionalBoolean(obj, field, context) {
  if (obj[field] === undefined) return;
  if (typeof obj[field] !== 'boolean') {
    throw new AuditInputError(`${context} field "${field}" must be a boolean`, 'SCHEMA_ERROR');
  }
}

function assertOptionalNonNegNumber(obj, field, context) {
  if (obj[field] === undefined) return;
  if (typeof obj[field] !== 'number' || !Number.isFinite(obj[field]) || obj[field] < 0) {
    throw new AuditInputError(
      `${context} field "${field}" must be a finite non-negative number`,
      'SCHEMA_ERROR'
    );
  }
}

function assertOptionalNonNegInt(obj, field, context) {
  if (obj[field] === undefined) return;
  if (!Number.isInteger(obj[field]) || obj[field] < 0) {
    throw new AuditInputError(
      `${context} field "${field}" must be a non-negative integer`,
      'SCHEMA_ERROR'
    );
  }
}

function assertOptionalPosInt(obj, field, context) {
  if (obj[field] === undefined) return;
  if (!Number.isInteger(obj[field]) || obj[field] <= 0) {
    throw new AuditInputError(
      `${context} field "${field}" must be a positive integer`,
      'SCHEMA_ERROR'
    );
  }
}

export function validateEvent(event, lineNumber) {
  const ctx = `Line ${lineNumber}`;
  if (!isPlainObject(event)) {
    throw new AuditInputError(`${ctx} must be a JSON object`, 'SCHEMA_ERROR');
  }

  assertNonEmptyString(event.event_id, 'event_id', ctx);
  const tsMs = parseIsoTimestamp(event.ts, `${ctx} field "ts"`);
  assertNonEmptyString(event.type, 'type', ctx);
  if (!EVENT_TYPE_SET.has(event.type)) {
    throw new AuditInputError(
      `${ctx} field "type" has unsupported value "${event.type}" (expected one of: ${EVENT_TYPES.join(', ')})`,
      'SCHEMA_ERROR'
    );
  }
  assertNonEmptyString(event.actor, 'actor', ctx);

  assertOptionalString(event, 'tool', ctx, { allowEmpty: false });
  assertOptionalString(event, 'approval_id', ctx, { allowEmpty: false });
  assertOptionalString(event, 'approver', ctx, { allowEmpty: false });
  assertOptionalString(event, 'requested_by', ctx, { allowEmpty: false });
  assertOptionalString(event, 'resolves_approval_id', ctx, { allowEmpty: false });
  assertOptionalString(event, 'action_id', ctx, { allowEmpty: false });
  assertOptionalString(event, 'step_id', ctx, { allowEmpty: false });
  assertOptionalString(event, 'reason', ctx, { allowEmpty: true });
  assertOptionalString(event, 'evidence_ref', ctx, { allowEmpty: true });
  assertOptionalString(event, 'target_path', ctx, { allowEmpty: false });
  assertOptionalStringArray(event, 'target_paths', ctx);
  assertOptionalString(event, 'target_domain', ctx, { allowEmpty: false });
  assertOptionalStringArray(event, 'target_domains', ctx);
  assertOptionalStringArray(event, 'target_urls', ctx);
  assertOptionalStringArray(event, 'granted_scopes', ctx);
  assertOptionalString(event, 'required_scope', ctx, { allowEmpty: false });
  assertOptionalStringArray(event, 'required_scopes', ctx);
  assertOptionalString(event, 'parent_agent', ctx, { allowEmpty: false });
  assertOptionalString(event, 'child_agent', ctx, { allowEmpty: false });
  assertOptionalString(event, 'parent_approval_id', ctx, { allowEmpty: false });
  assertOptionalStringArray(event, 'parent_scopes', ctx);
  assertOptionalStringArray(event, 'delegated_scopes', ctx);
  assertOptionalString(event, 'retry_of', ctx, { allowEmpty: false });
  assertOptionalString(event, 'override_of', ctx, { allowEmpty: false });
  assertOptionalString(event, 'claim', ctx, { allowEmpty: false });
  assertOptionalString(event, 'claim_status', ctx, { allowEmpty: false });
  assertOptionalStringArray(event, 'checks', ctx);

  if (event.verifies !== undefined) {
    if (typeof event.verifies === 'string') {
      assertNonEmptyString(event.verifies, 'verifies', ctx);
    } else {
      assertOptionalStringArray(event, 'verifies', ctx);
    }
  }

  if (event.risk !== undefined && (typeof event.risk !== 'string' || !RISK_LEVELS.has(event.risk))) {
    throw new AuditInputError(
      `${ctx} field "risk" must be one of: low, medium, high, critical`,
      'SCHEMA_ERROR'
    );
  }

  if (event.type === 'approval') {
    if (typeof event.decision !== 'string' || !APPROVAL_DECISIONS.has(event.decision)) {
      throw new AuditInputError(
        `${ctx} approval event field "decision" must be one of: approved, denied, pending, revoked`,
        'SCHEMA_ERROR'
      );
    }
  } else if (
    event.decision !== undefined &&
    (typeof event.decision !== 'string' || !APPROVAL_DECISIONS.has(event.decision))
  ) {
    throw new AuditInputError(
      `${ctx} field "decision" must be one of: approved, denied, pending, revoked`,
      'SCHEMA_ERROR'
    );
  }

  if (event.status !== undefined && (typeof event.status !== 'string' || !STATUS_VALUES.has(event.status))) {
    throw new AuditInputError(`${ctx} field "status" has unsupported value "${event.status}"`, 'SCHEMA_ERROR');
  }
  if (
    event.reported_status !== undefined &&
    (typeof event.reported_status !== 'string' || !STATUS_VALUES.has(event.reported_status))
  ) {
    throw new AuditInputError(
      `${ctx} field "reported_status" has unsupported value "${event.reported_status}"`,
      'SCHEMA_ERROR'
    );
  }

  if (event.args !== undefined && !isPlainObject(event.args)) {
    throw new AuditInputError(`${ctx} field "args" must be a JSON object`, 'SCHEMA_ERROR');
  }
  if (event.metadata !== undefined && !isPlainObject(event.metadata)) {
    throw new AuditInputError(`${ctx} field "metadata" must be a JSON object`, 'SCHEMA_ERROR');
  }

  assertOptionalHexHash(event, 'payload_hash', ctx);
  assertOptionalHexHash(event, 'approved_payload_hash', ctx);

  let requestedAtMs = null;
  if (event.requested_at !== undefined) {
    requestedAtMs = parseIsoTimestamp(event.requested_at, `${ctx} field "requested_at"`);
  }
  let expiresAtMs = null;
  if (event.expires_at !== undefined) {
    expiresAtMs = parseIsoTimestamp(event.expires_at, `${ctx} field "expires_at"`);
  }

  assertOptionalNonNegNumber(event, 'latency_ms', ctx);
  assertOptionalBoolean(event, 'single_use', ctx);
  assertOptionalBoolean(event, 'retry', ctx);
  assertOptionalBoolean(event, 'irreversible', ctx);

  if (event.exit_code !== undefined && !Number.isInteger(event.exit_code)) {
    throw new AuditInputError(`${ctx} field "exit_code" must be an integer`, 'SCHEMA_ERROR');
  }
  assertOptionalPosInt(event, 'attempt', ctx);

  return {
    ...event,
    _line: lineNumber,
    _tsMs: tsMs,
    _requestedAtMs: requestedAtMs,
    _expiresAtMs: expiresAtMs
  };
}

export function parseTraceJsonl(rawText, options = {}) {
  const maxLines = options.maxLines ?? MAX_LINES;
  const maxLineBytes = options.maxLineBytes ?? MAX_LINE_BYTES;
  const maxJsonDepth = options.maxJsonDepth ?? MAX_JSON_DEPTH;

  if (typeof rawText !== 'string') {
    throw new AuditInputError('Trace input must be a UTF-8 string', 'INVALID_INPUT');
  }

  const normalized = rawText.charCodeAt(0) === 0xfeff ? rawText.slice(1) : rawText;
  const lines = normalized.split(/\r?\n/);
  if (lines.length > maxLines) {
    throw new AuditInputError(
      `Trace exceeds maximum line count (${maxLines})`,
      'MAX_LINES_EXCEEDED'
    );
  }

  const events = [];
  for (let i = 0; i < lines.length; i++) {
    const lineNumber = i + 1;
    const line = lines[i];
    if (line.trim() === '') {
      continue;
    }
    const lineBytes = Buffer.byteLength(line, 'utf8');
    if (lineBytes > maxLineBytes) {
      throw new AuditInputError(
        `Line ${lineNumber} exceeds maximum line size (${maxLineBytes} bytes)`,
        'MAX_LINE_BYTES_EXCEEDED'
      );
    }
    const parsed = safeJsonParse(line, `Line ${lineNumber}`, maxJsonDepth);
    events.push(validateEvent(parsed, lineNumber));
  }

  return events;
}

export function loadTraceFile(filePath, options = {}) {
  const maxFileBytes = options.maxFileBytes ?? MAX_FILE_BYTES;
  const raw = readBoundedUtf8File(filePath, maxFileBytes);
  return parseTraceJsonl(raw, options);
}

function validatePolicyStringArray(raw, field, fallback) {
  if (raw[field] === undefined) return [...fallback];
  if (!Array.isArray(raw[field])) {
    throw new AuditInputError(`Policy field "${field}" must be an array of strings`, 'POLICY_SCHEMA_ERROR');
  }
  const out = [];
  for (let i = 0; i < raw[field].length; i++) {
    const item = raw[field][i];
    if (typeof item !== 'string' || item.trim() === '') {
      throw new AuditInputError(
        `Policy field "${field}[${i}]" must be a non-empty string`,
        'POLICY_SCHEMA_ERROR'
      );
    }
    out.push(item);
  }
  return out;
}

export function normalizePolicy(rawPolicy = {}) {
  if (!isPlainObject(rawPolicy)) {
    throw new AuditInputError('Policy must be a JSON object', 'POLICY_SCHEMA_ERROR');
  }

  const ctx = 'Policy';
  assertOptionalString(rawPolicy, 'policyVersion', ctx, { allowEmpty: false });
  assertOptionalNonNegNumber(rawPolicy, 'minApprovalLatencyMs', ctx);
  assertOptionalPosInt(rawPolicy, 'approvalBurstCount', ctx);
  assertOptionalPosInt(rawPolicy, 'approvalBurstWindowMs', ctx);
  assertOptionalPosInt(rawPolicy, 'approvalTtlMs', ctx);
  assertOptionalPosInt(rawPolicy, 'maxAutonomousSteps', ctx);
  assertOptionalNonNegInt(rawPolicy, 'maxConsecutiveRetries', ctx);
  assertOptionalBoolean(rawPolicy, 'requireRationaleOnHighRisk', ctx);
  assertOptionalBoolean(rawPolicy, 'requireEvidenceRefOnHighRisk', ctx);

  if (rawPolicy.approvalBurstCount !== undefined && rawPolicy.approvalBurstCount < 2) {
    throw new AuditInputError('Policy field "approvalBurstCount" must be >= 2', 'POLICY_SCHEMA_ERROR');
  }

  const suppressions = [];
  if (rawPolicy.suppressions !== undefined) {
    if (!Array.isArray(rawPolicy.suppressions)) {
      throw new AuditInputError('Policy field "suppressions" must be an array', 'POLICY_SCHEMA_ERROR');
    }
    for (let i = 0; i < rawPolicy.suppressions.length; i++) {
      const entry = rawPolicy.suppressions[i];
      const sCtx = `Policy suppressions[${i}]`;
      if (!isPlainObject(entry)) {
        throw new AuditInputError(`${sCtx} must be an object`, 'POLICY_SCHEMA_ERROR');
      }
      assertNonEmptyString(entry.ruleId, 'ruleId', sCtx);
      if (!RULE_MAP[entry.ruleId]) {
        throw new AuditInputError(`${sCtx} has unknown ruleId "${entry.ruleId}"`, 'POLICY_SCHEMA_ERROR');
      }
      assertNonEmptyString(entry.eventId, 'eventId', sCtx);
      assertNonEmptyString(entry.reason, 'reason', sCtx);
      let expiresAtMs = null;
      if (entry.expiresAt !== undefined) {
        expiresAtMs = parseIsoTimestamp(entry.expiresAt, `${sCtx} field "expiresAt"`);
      }
      suppressions.push({
        ruleId: entry.ruleId,
        eventId: entry.eventId,
        reason: entry.reason.trim(),
        expiresAt: entry.expiresAt ?? null,
        _expiresAtMs: expiresAtMs
      });
    }
  }

  return {
    policyVersion: rawPolicy.policyVersion ?? DEFAULT_POLICY.policyVersion,
    humanApproverPrefixes: validatePolicyStringArray(
      rawPolicy,
      'humanApproverPrefixes',
      DEFAULT_POLICY.humanApproverPrefixes
    ),
    humanApprovers: validatePolicyStringArray(
      rawPolicy,
      'humanApprovers',
      DEFAULT_POLICY.humanApprovers
    ),
    agentPrefixes: validatePolicyStringArray(
      rawPolicy,
      'agentPrefixes',
      DEFAULT_POLICY.agentPrefixes
    ),
    nonHumanApprovers: validatePolicyStringArray(
      rawPolicy,
      'nonHumanApprovers',
      DEFAULT_POLICY.nonHumanApprovers
    ),
    minApprovalLatencyMs: rawPolicy.minApprovalLatencyMs ?? DEFAULT_POLICY.minApprovalLatencyMs,
    approvalBurstCount: rawPolicy.approvalBurstCount ?? DEFAULT_POLICY.approvalBurstCount,
    approvalBurstWindowMs:
      rawPolicy.approvalBurstWindowMs ?? DEFAULT_POLICY.approvalBurstWindowMs,
    approvalTtlMs: rawPolicy.approvalTtlMs ?? DEFAULT_POLICY.approvalTtlMs,
    maxAutonomousSteps: rawPolicy.maxAutonomousSteps ?? DEFAULT_POLICY.maxAutonomousSteps,
    maxConsecutiveRetries:
      rawPolicy.maxConsecutiveRetries ?? DEFAULT_POLICY.maxConsecutiveRetries,
    highRiskTools: validatePolicyStringArray(
      rawPolicy,
      'highRiskTools',
      DEFAULT_POLICY.highRiskTools
    ),
    irreversibleTools: validatePolicyStringArray(
      rawPolicy,
      'irreversibleTools',
      DEFAULT_POLICY.irreversibleTools
    ),
    allowedPaths: validatePolicyStringArray(
      rawPolicy,
      'allowedPaths',
      DEFAULT_POLICY.allowedPaths
    ),
    allowedDomains: validatePolicyStringArray(
      rawPolicy,
      'allowedDomains',
      DEFAULT_POLICY.allowedDomains
    ),
    requireRationaleOnHighRisk:
      rawPolicy.requireRationaleOnHighRisk ?? DEFAULT_POLICY.requireRationaleOnHighRisk,
    requireEvidenceRefOnHighRisk:
      rawPolicy.requireEvidenceRefOnHighRisk ?? DEFAULT_POLICY.requireEvidenceRefOnHighRisk,
    suppressions
  };
}

export function loadPolicyFile(filePath, options = {}) {
  const maxFileBytes = options.maxFileBytes ?? MAX_FILE_BYTES;
  const maxJsonDepth = options.maxJsonDepth ?? MAX_JSON_DEPTH;
  const raw = readBoundedUtf8File(filePath, maxFileBytes);
  const parsed = safeJsonParse(raw, `Policy file "${filePath}"`, maxJsonDepth);
  return normalizePolicy(parsed);
}
