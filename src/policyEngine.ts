import { hashCanonical } from './canonical';
import type {
  JiraIssueFields,
  JiraIssueSnapshot,
  JiraModifiedFieldEntry,
  JiraRemoteLink,
  JiraTransitionContext,
  JiraUserRef,
  PolicyCheckResult,
  PolicyEvaluationResult,
  ReleasePolicyConfig,
} from './types';

export const DEFAULT_POLICY_CONFIG: ReleasePolicyConfig = {
  policyId: 'releasegate-default-soc2',
  version: '1.0.0',
  enforcedTargetStatuses: [
    'Ready for Production',
    'In Production',
    'Production',
    'Released',
    'Release',
    'Deploy',
    'Deployed',
    'Done',
  ],
  productionTargetStatuses: [
    'In Production',
    'Production',
    'Released',
    'Release',
    'Deploy',
    'Deployed',
  ],
  requireRollbackPlan: true,
  rollbackMinLength: 30,
  rollbackFieldKeys: ['customfield_rollback_plan'],
  requireEvidenceForPriorities: ['High', 'Highest', 'Critical', 'Blocker', 'P0', 'P1'],
  requireEvidenceOnProductionTransition: true,
  evidenceFieldKeys: ['customfield_evidence_url'],
  allowedEvidenceHosts: [],
  approverFieldKey: 'customfield_approvers',
  changeFreeze: {
    enabled: true,
    timezone: 'UTC',
    weeklyWindows: [
      {
        label: 'Weekend Change Freeze (Fri 16:00 - Mon 08:00)',
        startDay: 5, // Friday
        startHour: 16,
        startMinute: 0,
        endDay: 1, // Monday
        endHour: 8,
        endMinute: 0,
      },
    ],
    blackoutRanges: [],
    emergencyOverrideLabel: 'emergency_override',
    requireTwoPersonApprovalForOverride: true,
  },
  separationOfDuties: {
    enabled: true,
    disallowAssigneeAsApprover: true,
    disallowReporterAsApprover: true,
  },
};

export interface EvaluateReleaseGateInput {
  issue: JiraIssueSnapshot;
  transition?: JiraTransitionContext;
  policyConfig: ReleasePolicyConfig;
  nowIso: string;
  actorAccountId?: string;
  approverAccountId?: string;
  approverAccountIds?: string[];
  modifiedFields?: Record<string, unknown> | JiraModifiedFieldEntry[];
}

export function normalizeModifiedFields(modifiedFields: unknown): Record<string, unknown> {
  if (!modifiedFields || typeof modifiedFields !== 'object') {
    return {};
  }
  if (Array.isArray(modifiedFields)) {
    const mapped: Record<string, unknown> = {};
    for (const item of modifiedFields) {
      if (!item || typeof item !== 'object') {
        continue;
      }
      const entry = item as JiraModifiedFieldEntry;
      const key =
        typeof entry.fieldId === 'string' && entry.fieldId.trim()
          ? entry.fieldId.trim()
          : typeof entry.id === 'string' && entry.id.trim()
            ? entry.id.trim()
            : typeof entry.key === 'string' && entry.key.trim()
              ? entry.key.trim()
              : '';
      if (!key) {
        continue;
      }
      mapped[key] = 'newValue' in entry ? entry.newValue : entry.value;
    }
    return mapped;
  }
  return { ...(modifiedFields as Record<string, unknown>) };
}

const WEEKDAY_MAP: Record<string, number> = {
  Sun: 0,
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6,
};

const EXACT_PLACEHOLDER_RE =
  /^(?:tbd|todo|to\s+be\s+(?:determined|decided|defined|added|written|filled)|n\/?a|none|nil|null|pending|later|soon|wip|fixme|placeholder|coming\s+soon|will\s+(?:add|update|fill|write)(?:\s+later)?|no\s+rollback(?:\s+needed)?|asdf+|test(?:ing)?|xxx+|\.{2,}|-+)$/i;

const LEADING_UNFINISHED_RE =
  /^(?:tbd|todo|fixme|wip|placeholder|to\s+be\s+(?:determined|decided|defined)|coming\s+soon)\b[\s:,-]*/i;

const KNOWN_SCM_CI_HOSTS = new Set([
  'github.com',
  'gitlab.com',
  'bitbucket.org',
  'dev.azure.com',
  'circleci.com',
  'app.circleci.com',
  'buildkite.com',
  'travis-ci.com',
  'app.travis-ci.com',
  'app.harness.io',
]);

const KNOWN_PR_CI_PATH_RE =
  /\/(?:pull|pulls|merge_requests|pull-requests|actions\/runs|pipelines?|builds?|jobs?|runs|checks|commit|commits|compare|releases)\b/i;

const URL_EXTRACT_RE = /https?:\/\/[^\s<>"'`)\]]+/gi;

const BLOCKED_LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::1', '[::1]']);

function isPrivateOrLocalHostname(hostname: string): boolean {
  const lower = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (BLOCKED_LOCAL_HOSTS.has(lower)) {
    return true;
  }
  if (lower.endsWith('.local') || lower.endsWith('.internal') || lower.endsWith('.localhost')) {
    return true;
  }
  if (lower.startsWith('::ffff:')) {
    return isPrivateOrLocalHostname(lower.slice('::ffff:'.length));
  }
  if (/^127\./.test(lower) || /^10\./.test(lower) || /^192\.168\./.test(lower) || /^169\.254\./.test(lower) || /^0\./.test(lower)) {
    return true;
  }
  const m172 = /^172\.(\d+)\./.exec(lower);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) {
      return true;
    }
  }
  if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:')) {
    return true;
  }
  return false;
}

export function extractPlainText(value: unknown): string {
  if (value === null || value === undefined) {
    return '';
  }
  if (typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => extractPlainText(item)).filter(Boolean).join('\n');
  }
  if (typeof value === 'object') {
    const node = value as Record<string, unknown>;
    const type = typeof node.type === 'string' ? node.type : '';
    const attrs = (node.attrs && typeof node.attrs === 'object' ? node.attrs : {}) as Record<string, unknown>;

    if (type === 'text' && typeof node.text === 'string') {
      const marks = Array.isArray(node.marks) ? node.marks : [];
      const linkMark = marks.find(
        (m) => m && typeof m === 'object' && (m as Record<string, unknown>).type === 'link',
      ) as Record<string, unknown> | undefined;
      const href =
        linkMark?.attrs && typeof linkMark.attrs === 'object'
          ? (linkMark.attrs as Record<string, unknown>).href
          : undefined;
      if (typeof href === 'string' && href && !node.text.includes(href)) {
        return `${node.text} (${href})`;
      }
      return node.text;
    }

    if ((type === 'inlineCard' || type === 'blockCard' || type === 'embedCard') && typeof attrs.url === 'string') {
      return attrs.url;
    }

    if (type === 'hardBreak') {
      return '\n';
    }

    if (Array.isArray(node.content)) {
      const inner = node.content.map((child) => extractPlainText(child)).join(type === 'paragraph' || type === 'heading' ? '' : '\n');
      if (type === 'heading') {
        const level = typeof attrs.level === 'number' && attrs.level >= 1 && attrs.level <= 6 ? attrs.level : 2;
        return `${'#'.repeat(level)} ${inner}\n`;
      }
      if (type === 'paragraph' || type === 'listItem' || type === 'codeBlock' || type === 'blockquote') {
        return `${inner}\n`;
      }
      return inner;
    }

    if (typeof node.url === 'string') {
      return node.url;
    }
    if (typeof node.value === 'string') {
      return node.value;
    }
  }
  return '';
}

function collectUrlsFromValue(value: unknown, out: string[]): void {
  if (value === null || value === undefined) {
    return;
  }
  if (typeof value === 'string') {
    const matches = value.match(URL_EXTRACT_RE);
    if (matches) {
      for (const m of matches) {
        out.push(m.replace(/[.,;]+$/, ''));
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectUrlsFromValue(item, out);
    }
    return;
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    if (typeof obj.url === 'string') {
      collectUrlsFromValue(obj.url, out);
    }
    if (typeof obj.href === 'string') {
      collectUrlsFromValue(obj.href, out);
    }
    if (obj.attrs && typeof obj.attrs === 'object') {
      collectUrlsFromValue(obj.attrs, out);
    }
    if (Array.isArray(obj.marks)) {
      collectUrlsFromValue(obj.marks, out);
    }
    if (Array.isArray(obj.content)) {
      collectUrlsFromValue(obj.content, out);
    }
    if (obj.object && typeof obj.object === 'object') {
      collectUrlsFromValue(obj.object, out);
    }
    if (typeof obj.text === 'string') {
      collectUrlsFromValue(obj.text, out);
    }
  }
}

function extractRollbackSectionFromDescription(descriptionText: string): string {
  const lines = descriptionText.split(/\r?\n/);
  const headingHeaderRe =
    /^\s*(?:#{1,6}|h[1-6]\.)\s*(?:rollback(?:\s+plan)?|backout(?:\s+plan)?|revert(?:\s+plan)?|recovery(?:\s+plan)?)\b\s*:?\s*(.*)$/i;
  const inlineLabelRe =
    /^\s*(?:\*\*|__)?(?:rollback(?:\s+plan)?|backout(?:\s+plan)?|revert(?:\s+plan)?|recovery(?:\s+plan)?)(?:\*\*|__)?\s*:\s*(.*)$/i;
  const nextSectionRe = /^\s*(?:#{1,6}\s+\S|h[1-6]\.\s+\S|[A-Z][A-Za-z0-9\s/_-]{1,35}:\s*$)/;

  let capturing = false;
  const captured: string[] = [];

  for (const line of lines) {
    if (!capturing) {
      const headingMatch = headingHeaderRe.exec(line);
      if (headingMatch) {
        capturing = true;
        if (headingMatch[1]?.trim()) {
          captured.push(headingMatch[1].trim());
        }
        continue;
      }
      const inlineMatch = inlineLabelRe.exec(line);
      if (inlineMatch) {
        capturing = true;
        if (inlineMatch[1]?.trim()) {
          captured.push(inlineMatch[1].trim());
        }
        continue;
      }
    } else {
      if (nextSectionRe.test(line)) {
        break;
      }
      captured.push(line);
    }
  }

  return captured.join('\n').trim();
}

function validateRollbackContent(
  rawText: string,
  minLength: number,
): { passed: boolean; reasonCode: string; message: string; sanitizedLength: number } {
  const normalized = rawText.replace(/\s+/g, ' ').trim();
  const unwrapped = normalized.replace(/^[`*_~<>\[\]()\-:\s]+|[`*_~<>\[\]()\-:\s]+$/g, '').trim();

  if (!unwrapped) {
    return {
      passed: false,
      reasonCode: 'ROLLBACK_MISSING',
      message: 'Missing required Rollback Plan section or custom field.',
      sanitizedLength: 0,
    };
  }

  if (EXACT_PLACEHOLDER_RE.test(unwrapped) || LEADING_UNFINISHED_RE.test(unwrapped)) {
    return {
      passed: false,
      reasonCode: 'ROLLBACK_PLACEHOLDER',
      message: `Rollback plan rejected as unfinished placeholder ("${unwrapped.slice(0, 48)}").`,
      sanitizedLength: unwrapped.length,
    };
  }

  const meaningful = unwrapped.replace(/[^\p{L}\p{N}\s./_-]/gu, '').replace(/\s+/g, ' ').trim();
  const tokens = meaningful
    .toLowerCase()
    .split(/\s+/)
    .filter((t) => t.length >= 2);
  const distinctTokens = new Set(tokens);

  if (meaningful.length < minLength || distinctTokens.size < 4) {
    return {
      passed: false,
      reasonCode: 'ROLLBACK_TOO_SHORT',
      message: `Rollback plan must contain at least ${minLength} meaningful characters and 4 distinct terms (got ${meaningful.length} chars, ${distinctTokens.size} distinct terms).`,
      sanitizedLength: meaningful.length,
    };
  }

  return {
    passed: true,
    reasonCode: 'ROLLBACK_OK',
    message: `Rollback plan verified (${meaningful.length} chars).`,
    sanitizedLength: meaningful.length,
  };
}

function evaluateRollbackCheck(
  fields: JiraIssueFields,
  policyConfig: ReleasePolicyConfig,
): PolicyCheckResult {
  if (!policyConfig.requireRollbackPlan) {
    return {
      code: 'ROLLBACK_PLAN',
      passed: true,
      reasonCode: 'ROLLBACK_NOT_REQUIRED',
      message: 'Rollback plan requirement is disabled in policy.',
    };
  }

  let candidate = '';
  for (const key of policyConfig.rollbackFieldKeys) {
    const text = extractPlainText(fields[key]).trim();
    if (text) {
      candidate = text;
      break;
    }
  }

  if (!candidate) {
    const descriptionText = extractPlainText(fields.description);
    candidate = extractRollbackSectionFromDescription(descriptionText);
  }

  const validation = validateRollbackContent(candidate, policyConfig.rollbackMinLength);
  return {
    code: 'ROLLBACK_PLAN',
    passed: validation.passed,
    reasonCode: validation.reasonCode,
    message: validation.message,
    details: { length: validation.sanitizedLength, minRequired: policyConfig.rollbackMinLength },
  };
}

function isValidEvidenceUrl(
  rawUrl: string,
  source: 'field' | 'remoteLink' | 'description',
  title: string | undefined,
  allowedHosts: string[],
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'https:') {
    return false;
  }

  const host = parsed.hostname.toLowerCase();
  if (!host || !host.includes('.') || isPrivateOrLocalHostname(host)) {
    return false;
  }

  const fullLower = `${parsed.pathname}${parsed.search}${parsed.hash}`.toLowerCase();
  if (/\/(?:tbd|todo|placeholder)(?:\/|$)/i.test(fullLower) || /^#(?:tbd|todo)$/i.test(parsed.hash)) {
    return false;
  }

  if (allowedHosts.length > 0) {
    const hostAllowed = allowedHosts.some((allowed) => {
      const norm = allowed.trim().toLowerCase();
      return norm && (host === norm || host.endsWith(`.${norm}`));
    });
    if (!hostAllowed) {
      return false;
    }
    return parsed.pathname.length > 1 || parsed.search.length > 1;
  }

  if (source === 'field') {
    return parsed.pathname.length > 1 || parsed.search.length > 1;
  }

  const titleLooksEvidence =
    typeof title === 'string' && /\b(?:pr|pull\s*request|mr|merge\s*request|ci|build|test|pipeline|release|github|gitlab)\b/i.test(title);
  if (source === 'remoteLink' && titleLooksEvidence) {
    return true;
  }

  const hostIsKnownCiScm =
    KNOWN_SCM_CI_HOSTS.has(host) ||
    Array.from(KNOWN_SCM_CI_HOSTS).some((known) => host.endsWith(`.${known}`)) ||
    /^(?:ci|build|jenkins|git|gitlab|github)\./i.test(host);

  return hostIsKnownCiScm || KNOWN_PR_CI_PATH_RE.test(parsed.pathname);
}

function extractPriorityName(priority: JiraIssueFields['priority']): string {
  if (!priority) {
    return '';
  }
  if (typeof priority === 'string') {
    return priority.trim();
  }
  return typeof priority.name === 'string' ? priority.name.trim() : '';
}

function evaluateEvidenceCheck(
  issue: JiraIssueSnapshot,
  fields: JiraIssueFields,
  targetStatus: string,
  transitionName: string,
  policyConfig: ReleasePolicyConfig,
): PolicyCheckResult {
  const priorityName = extractPriorityName(fields.priority).toLowerCase();
  const priorityRequiresEvidence = policyConfig.requireEvidenceForPriorities.some(
    (p) => p.trim().toLowerCase() === priorityName && priorityName !== '',
  );

  const isProductionTarget = policyConfig.productionTargetStatuses.some((status) => {
    const norm = status.trim().toLowerCase();
    return norm !== '' && (targetStatus.toLowerCase() === norm || transitionName.toLowerCase().includes(norm));
  });

  const required =
    priorityRequiresEvidence || (policyConfig.requireEvidenceOnProductionTransition && isProductionTarget);

  if (!required) {
    return {
      code: 'PR_CI_EVIDENCE',
      passed: true,
      reasonCode: 'EVIDENCE_NOT_REQUIRED',
      message: 'PR/CI test evidence not required for this priority and transition.',
    };
  }

  const verifiedUrls: string[] = [];

  for (const key of policyConfig.evidenceFieldKeys) {
    const extracted: string[] = [];
    collectUrlsFromValue(fields[key], extracted);
    for (const u of extracted) {
      if (isValidEvidenceUrl(u, 'field', undefined, policyConfig.allowedEvidenceHosts)) {
        verifiedUrls.push(u);
      }
    }
  }

  const remoteLinks: JiraRemoteLink[] = Array.isArray(issue.remoteLinks) ? issue.remoteLinks : [];
  for (const link of remoteLinks) {
    const linkUrl = link.url ?? link.object?.url;
    const linkTitle = link.title ?? link.object?.title;
    if (typeof linkUrl === 'string' && isValidEvidenceUrl(linkUrl, 'remoteLink', linkTitle, policyConfig.allowedEvidenceHosts)) {
      verifiedUrls.push(linkUrl);
    }
  }

  const descUrls: string[] = [];
  collectUrlsFromValue(fields.description, descUrls);
  for (const u of descUrls) {
    if (isValidEvidenceUrl(u, 'description', undefined, policyConfig.allowedEvidenceHosts)) {
      verifiedUrls.push(u);
    }
  }

  const uniqueVerified = Array.from(new Set(verifiedUrls));
  if (uniqueVerified.length === 0) {
    return {
      code: 'PR_CI_EVIDENCE',
      passed: false,
      reasonCode: 'EVIDENCE_URL_MISSING',
      message: `Linked HTTPS PR or CI test evidence URL is required (priority="${priorityName || 'unset'}", target="${targetStatus || transitionName}").`,
      details: { priority: priorityName || null, isProductionTarget },
    };
  }

  return {
    code: 'PR_CI_EVIDENCE',
    passed: true,
    reasonCode: 'EVIDENCE_OK',
    message: `Verified ${uniqueVerified.length} PR/CI evidence URL(s).`,
    details: { urls: uniqueVerified },
  };
}

function getZonedWeekMinutes(date: Date, timeZone: string): { weekMinute: number; formattedLocal: string } {
  const formatter = new Intl.DateTimeFormat('en-US', {
    timeZone,
    weekday: 'short',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  });
  const parts = formatter.formatToParts(date);
  const byType: Record<string, string> = {};
  for (const part of parts) {
    byType[part.type] = part.value;
  }
  const day = WEEKDAY_MAP[byType.weekday ?? ''] ?? 0;
  const hour = Number(byType.hour ?? '0') % 24;
  const minute = Number(byType.minute ?? '0');
  const weekMinute = day * 1440 + hour * 60 + minute;
  const formattedLocal = `${byType.year}-${byType.month}-${byType.day} ${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')} ${timeZone} (${byType.weekday})`;
  return { weekMinute, formattedLocal };
}

function extractUserAccountIds(raw: unknown): string[] {
  if (!raw) {
    return [];
  }
  const list = Array.isArray(raw) ? raw : [raw];
  const ids: string[] = [];
  for (const item of list) {
    if (typeof item === 'string' && item.trim()) {
      ids.push(item.trim());
    } else if (item && typeof item === 'object') {
      const user = item as Partial<JiraUserRef>;
      if (typeof user.accountId === 'string' && user.accountId.trim()) {
        ids.push(user.accountId.trim());
      }
    }
  }
  return ids;
}

function collectCandidateApprovers(
  input: EvaluateReleaseGateInput,
  fields: JiraIssueFields,
  policyConfig: ReleasePolicyConfig,
): string[] {
  const explicit: string[] = [];
  if (typeof input.approverAccountId === 'string' && input.approverAccountId.trim()) {
    explicit.push(input.approverAccountId.trim());
  }
  if (Array.isArray(input.approverAccountIds)) {
    for (const id of input.approverAccountIds) {
      if (typeof id === 'string' && id.trim()) {
        explicit.push(id.trim());
      }
    }
  }
  explicit.push(...extractUserAccountIds(fields[policyConfig.approverFieldKey]));

  // Security rule (#6): NEVER auto-promote transition actorAccountId when no explicit approver exists.
  return Array.from(new Set(explicit));
}

function isApproverEligibleUnderSod(
  accountId: string,
  fields: JiraIssueFields,
  policyConfig: ReleasePolicyConfig,
): { ok: boolean; conflict?: 'assignee' | 'reporter' } {
  const assigneeId = fields.assignee?.accountId?.trim();
  const reporterId = fields.reporter?.accountId?.trim();

  if (!policyConfig.separationOfDuties.enabled) {
    return { ok: true };
  }
  if (policyConfig.separationOfDuties.disallowAssigneeAsApprover && assigneeId && accountId === assigneeId) {
    return { ok: false, conflict: 'assignee' };
  }
  if (policyConfig.separationOfDuties.disallowReporterAsApprover && reporterId && accountId === reporterId) {
    return { ok: false, conflict: 'reporter' };
  }
  return { ok: true };
}

function evaluateSeparationOfDuties(
  candidateApprovers: string[],
  fields: JiraIssueFields,
  policyConfig: ReleasePolicyConfig,
): PolicyCheckResult {
  if (!policyConfig.separationOfDuties.enabled) {
    return {
      code: 'SEPARATION_OF_DUTIES',
      passed: true,
      reasonCode: 'SOD_DISABLED',
      message: 'Separation of duties enforcement is disabled in policy.',
    };
  }

  if (candidateApprovers.length === 0) {
    return {
      code: 'SEPARATION_OF_DUTIES',
      passed: false,
      reasonCode: 'SOD_APPROVER_MISSING',
      message: 'Separation of duties requires an identified approver accountId.',
    };
  }

  for (const approverId of candidateApprovers) {
    const verdict = isApproverEligibleUnderSod(approverId, fields, policyConfig);
    if (!verdict.ok) {
      return {
        code: 'SEPARATION_OF_DUTIES',
        passed: false,
        reasonCode: verdict.conflict === 'assignee' ? 'SOD_ASSIGNEE_SELF_APPROVAL' : 'SOD_REPORTER_SELF_APPROVAL',
        message: `Separation of duties violation: approver "${approverId}" cannot be the issue ${verdict.conflict}.`,
        details: { approverId, conflict: verdict.conflict },
      };
    }
  }

  return {
    code: 'SEPARATION_OF_DUTIES',
    passed: true,
    reasonCode: 'SOD_OK',
    message: `Independent approval verified (${candidateApprovers.join(', ')}).`,
    details: { approvers: candidateApprovers },
  };
}

function evaluateChangeFreezeCheck(
  fields: JiraIssueFields,
  candidateApprovers: string[],
  nowIso: string,
  policyConfig: ReleasePolicyConfig,
): { check: PolicyCheckResult; overrideUsed: boolean } {
  const cfg = policyConfig.changeFreeze;
  if (!cfg.enabled) {
    return {
      overrideUsed: false,
      check: {
        code: 'CHANGE_FREEZE',
        passed: true,
        reasonCode: 'FREEZE_DISABLED',
        message: 'Change-freeze calendar enforcement is disabled in policy.',
      },
    };
  }

  const nowMs = Date.parse(nowIso);
  if (!Number.isFinite(nowMs)) {
    return {
      overrideUsed: false,
      check: {
        code: 'CHANGE_FREEZE',
        passed: false,
        reasonCode: 'FREEZE_INVALID_TIMESTAMP',
        message: `Invalid evaluation timestamp "${nowIso}" (fail-closed).`,
      },
    };
  }

  let activeFreezeReason: string | null = null;
  let localFormatted = nowIso;

  try {
    const zoned = getZonedWeekMinutes(new Date(nowMs), cfg.timezone || 'UTC');
    localFormatted = zoned.formattedLocal;
    for (const win of cfg.weeklyWindows) {
      const startMin = win.startDay * 1440 + win.startHour * 60 + win.startMinute;
      const endMin = win.endDay * 1440 + win.endHour * 60 + win.endMinute;
      const inWindow =
        startMin <= endMin
          ? zoned.weekMinute >= startMin && zoned.weekMinute < endMin
          : zoned.weekMinute >= startMin || zoned.weekMinute < endMin;
      if (inWindow) {
        activeFreezeReason = `${win.label} [${localFormatted}]`;
        break;
      }
    }
  } catch (err) {
    return {
      overrideUsed: false,
      check: {
        code: 'CHANGE_FREEZE',
        passed: false,
        reasonCode: 'FREEZE_INVALID_TIMEZONE',
        message: `Invalid change-freeze timezone "${cfg.timezone}": ${err instanceof Error ? err.message : String(err)}`,
      },
    };
  }

  if (!activeFreezeReason) {
    for (const holiday of cfg.blackoutRanges) {
      const startMs = Date.parse(holiday.startIso);
      const endMs = Date.parse(holiday.endIso);
      if (Number.isFinite(startMs) && Number.isFinite(endMs) && nowMs >= startMs && nowMs < endMs) {
        activeFreezeReason = `Blackout range "${holiday.name}" (${holiday.startIso} to ${holiday.endIso})`;
        break;
      }
    }
  }

  if (!activeFreezeReason) {
    return {
      overrideUsed: false,
      check: {
        code: 'CHANGE_FREEZE',
        passed: true,
        reasonCode: 'OUTSIDE_FREEZE_WINDOW',
        message: `Transition permitted outside change-freeze windows (${localFormatted}).`,
      },
    };
  }

  const labels = Array.isArray(fields.labels) ? fields.labels : [];
  const targetLabel = cfg.emergencyOverrideLabel.trim().toLowerCase();
  const hasOverrideLabel = labels.some((label) => typeof label === 'string' && label.trim().toLowerCase() === targetLabel);

  const eligibleApprovers = candidateApprovers.filter(
    (id) => isApproverEligibleUnderSod(id, fields, policyConfig).ok,
  );
  const requiredApprovals = cfg.requireTwoPersonApprovalForOverride ? 2 : 1;

  if (!hasOverrideLabel) {
    return {
      overrideUsed: false,
      check: {
        code: 'CHANGE_FREEZE',
        passed: false,
        reasonCode: 'CHANGE_FREEZE_ACTIVE',
        message: `Blocked by active Change Freeze: ${activeFreezeReason}. Add "${cfg.emergencyOverrideLabel}" label with ${requiredApprovals} independent approvals for emergency release.`,
        details: { activeFreezeReason, hasOverrideLabel: false, eligibleApproversCount: eligibleApprovers.length },
      },
    };
  }

  if (eligibleApprovers.length < requiredApprovals) {
    return {
      overrideUsed: false,
      check: {
        code: 'CHANGE_FREEZE',
        passed: false,
        reasonCode: 'EMERGENCY_OVERRIDE_NEEDS_TWO_APPROVERS',
        message: `Change Freeze emergency override requires ${requiredApprovals} independent approvers (found ${eligibleApprovers.length} eligible).`,
        details: { activeFreezeReason, hasOverrideLabel: true, eligibleApprovers, requiredApprovals },
      },
    };
  }

  return {
    overrideUsed: true,
    check: {
      code: 'CHANGE_FREEZE',
      passed: true,
      reasonCode: 'EMERGENCY_OVERRIDE_APPROVED',
      message: `Change Freeze bypassed via "${cfg.emergencyOverrideLabel}" and ${eligibleApprovers.length} independent approvals (${activeFreezeReason}).`,
      details: { activeFreezeReason, eligibleApprovers },
    },
  };
}

export function computePolicyHash(policyConfig: ReleasePolicyConfig): string {
  return hashCanonical(policyConfig);
}

export function validatePolicyConfig(config: ReleasePolicyConfig): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!config.policyId?.trim()) {
    errors.push('policyId must be non-empty.');
  }
  if (!Number.isFinite(config.rollbackMinLength) || config.rollbackMinLength < 10) {
    errors.push('rollbackMinLength must be >= 10.');
  }
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: config.changeFreeze.timezone }).format(new Date());
  } catch {
    errors.push(`Invalid IANA timezone: "${config.changeFreeze.timezone}".`);
  }
  for (const win of config.changeFreeze.weeklyWindows) {
    const validDay = (d: number) => Number.isInteger(d) && d >= 0 && d <= 6;
    const validHour = (h: number) => Number.isInteger(h) && h >= 0 && h <= 23;
    const validMin = (m: number) => Number.isInteger(m) && m >= 0 && m <= 59;
    if (!validDay(win.startDay) || !validDay(win.endDay) || !validHour(win.startHour) || !validHour(win.endHour) || !validMin(win.startMinute) || !validMin(win.endMinute)) {
      errors.push(`Invalid weekly freeze window schedule for "${win.label}".`);
    }
  }
  for (const blackout of config.changeFreeze.blackoutRanges) {
    const s = Date.parse(blackout.startIso);
    const e = Date.parse(blackout.endIso);
    if (!Number.isFinite(s) || !Number.isFinite(e) || e <= s) {
      errors.push(`Invalid blackout range "${blackout.name}": endIso must be after startIso.`);
    }
  }
  return { valid: errors.length === 0, errors };
}

export function evaluateReleaseGate(input: EvaluateReleaseGateInput): PolicyEvaluationResult {
  const { issue, transition, policyConfig, nowIso } = input;
  const issueKey = issue.key || issue.id || 'UNKNOWN';
  const targetStatus = transition?.to?.name?.trim() || '';
  const transitionName = transition?.name?.trim() || targetStatus || 'Transition';
  const policyHash = computePolicyHash(policyConfig);

  const normalizedModified = normalizeModifiedFields(input.modifiedFields);
  const mergedFields: JiraIssueFields = {
    ...(issue.fields ?? {}),
    ...normalizedModified,
  };

  const enforcesAll = policyConfig.enforcedTargetStatuses.includes('*');
  const shouldGate =
    !targetStatus ||
    enforcesAll ||
    policyConfig.enforcedTargetStatuses.some((s) => s.trim().toLowerCase() === targetStatus.toLowerCase());

  if (!shouldGate) {
    return {
      allowed: true,
      gated: false,
      issueKey,
      transitionName,
      targetStatus,
      evaluatedAtIso: nowIso,
      policyId: policyConfig.policyId,
      policyVersion: policyConfig.version,
      policyHash,
      overrideUsed: false,
      approverUsed: null,
      checks: [],
      failedReasons: [],
    };
  }

  const candidateApprovers = collectCandidateApprovers(input, mergedFields, policyConfig);
  const rollbackCheck = evaluateRollbackCheck(mergedFields, policyConfig);
  const evidenceCheck = evaluateEvidenceCheck(issue, mergedFields, targetStatus, transitionName, policyConfig);
  const sodCheck = evaluateSeparationOfDuties(candidateApprovers, mergedFields, policyConfig);
  const freezeEval = evaluateChangeFreezeCheck(mergedFields, candidateApprovers, nowIso, policyConfig);

  const checks: PolicyCheckResult[] = [rollbackCheck, evidenceCheck, freezeEval.check, sodCheck];
  const failedChecks = checks.filter((c) => !c.passed);
  const failedReasons = failedChecks.map((c) => `${c.code}:${c.reasonCode}`);
  const allowed = failedChecks.length === 0;

  const errorMessage = allowed
    ? undefined
    : `ReleaseGate blocked transition "${transitionName}" for ${issueKey}: ${failedChecks
        .map((c, idx) => `[${idx + 1}] ${c.message}`)
        .join(' ')}`;

  return {
    allowed,
    gated: true,
    issueKey,
    transitionName,
    targetStatus,
    evaluatedAtIso: nowIso,
    policyId: policyConfig.policyId,
    policyVersion: policyConfig.version,
    policyHash,
    overrideUsed: freezeEval.overrideUsed,
    approverUsed: candidateApprovers[0] ?? null,
    checks,
    failedReasons,
    errorMessage,
  };
}

/**
 * Deterministic SOC2 change-control policy evaluator used by workflow transitions
 * and read-only Rovo release-readiness actions.
 */
export function evaluateChangeControlPolicy(
  input: EvaluateReleaseGateInput,
): PolicyEvaluationResult {
  return evaluateReleaseGate(input);
}
