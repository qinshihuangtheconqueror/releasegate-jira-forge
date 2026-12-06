import {
  appendAuditEntry,
  exportSoc2Csv,
  exportSoc2Json,
  issueAuditMetaKey,
  readAllIssueAuditChains,
  readIssueAuditChain,
  verifyAuditChain,
  type IssueAuditMeta,
} from './auditChain';
import {
  computePolicyHash,
  DEFAULT_POLICY_CONFIG,
  evaluateChangeControlPolicy,
  evaluateReleaseGate,
  validatePolicyConfig,
} from './policyEngine';
import type {
  AuditChainEntry,
  AuditVerificationResult,
  ForgeStorageAdapter,
  ForgeValidatorResponse,
  JiraContextAdapter,
  JiraIssueSnapshot,
  JiraModifiedFieldEntry,
  JiraTransitionContext,
  PolicyCheckCode,
  PolicyCheckResult,
  PolicyEvaluationResult,
  ReleasePolicyConfig,
  UiCallerContext,
} from './types';

export const POLICY_STORAGE_KEY = 'rg:policy:active';
export const ISSUE_PANEL_MODULE_KEY = 'release-gate-audit-panel';
export const ADMIN_PAGE_MODULE_KEY = 'release-gate-admin-page';

export class InMemoryForgeStorage implements ForgeStorageAdapter {
  private readonly store = new Map<string, unknown>();

  async get<T = unknown>(key: string): Promise<T | undefined> {
    return this.store.get(key) as T | undefined;
  }

  async set<T = unknown>(key: string, value: T): Promise<void> {
    this.store.set(key, structuredClone(value));
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }
}

export interface HandlerDeps {
  storage?: ForgeStorageAdapter;
  jira?: JiraContextAdapter | null;
  nowIso?: string;
}

export interface WorkflowValidatorEvent {
  issue?: JiraIssueSnapshot;
  issueKey?: string;
  transition?: JiraTransitionContext;
  modifiedFields?: Record<string, unknown> | JiraModifiedFieldEntry[];
  configuration?: string | Partial<ReleasePolicyConfig> | null;
  context?: {
    cloudId?: string;
    accountId?: string;
  };
  user?: string | { accountId?: string };
  actor?: {
    accountId?: string;
  };
  approverAccountId?: string;
  approverAccountIds?: string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function parseValidatorConfiguration(
  rawConfig: unknown,
): Partial<ReleasePolicyConfig> | undefined {
  if (rawConfig === undefined || rawConfig === null || rawConfig === '') {
    return undefined;
  }
  if (typeof rawConfig === 'string') {
    const trimmed = rawConfig.trim();
    if (!trimmed) {
      return undefined;
    }
    const parsed: unknown = JSON.parse(trimmed);
    if (!isPlainObject(parsed)) {
      throw new Error('Validator configuration JSON must parse to an object.');
    }
    return parsed as Partial<ReleasePolicyConfig>;
  }
  if (isPlainObject(rawConfig)) {
    return rawConfig as Partial<ReleasePolicyConfig>;
  }
  throw new Error('Validator configuration must be an object or JSON string.');
}

function extractActorAccountId(event: WorkflowValidatorEvent): string | undefined {
  if (typeof event.user === 'string' && event.user.trim()) {
    return event.user.trim();
  }
  if (event.user && typeof event.user === 'object' && typeof event.user.accountId === 'string' && event.user.accountId.trim()) {
    return event.user.accountId.trim();
  }
  if (typeof event.actor?.accountId === 'string' && event.actor.accountId.trim()) {
    return event.actor.accountId.trim();
  }
  if (typeof event.context?.accountId === 'string' && event.context.accountId.trim()) {
    return event.context.accountId.trim();
  }
  return undefined;
}

function mergePolicyConfig(
  base: ReleasePolicyConfig,
  override?: Partial<ReleasePolicyConfig>,
): ReleasePolicyConfig {
  if (!override) {
    return base;
  }
  return {
    ...base,
    ...override,
    changeFreeze: {
      ...base.changeFreeze,
      ...(override.changeFreeze ?? {}),
    },
    separationOfDuties: {
      ...base.separationOfDuties,
      ...(override.separationOfDuties ?? {}),
    },
  };
}

function resolveStorage(deps?: HandlerDeps): ForgeStorageAdapter {
  if (deps?.storage) {
    return deps.storage;
  }
  throw new Error(
    'ForgeStorageAdapter is required (invoke via src/forgeEntry.ts in Forge runtime or pass deps.storage in tests).',
  );
}

export async function handleGetPolicyConfig(
  deps?: HandlerDeps,
): Promise<{ policy: ReleasePolicyConfig; policyHash: string }> {
  const storage = resolveStorage(deps);
  const stored = await storage.get<ReleasePolicyConfig>(POLICY_STORAGE_KEY);
  const policy = stored ? mergePolicyConfig(DEFAULT_POLICY_CONFIG, stored) : DEFAULT_POLICY_CONFIG;
  return { policy, policyHash: computePolicyHash(policy) };
}

export async function handleSavePolicyConfig(
  nextConfig: Partial<ReleasePolicyConfig>,
  deps?: HandlerDeps,
): Promise<{ saved: boolean; policy?: ReleasePolicyConfig; policyHash?: string; errors?: string[] }> {
  const storage = resolveStorage(deps);
  const merged = mergePolicyConfig(DEFAULT_POLICY_CONFIG, nextConfig);
  const validation = validatePolicyConfig(merged);
  if (!validation.valid) {
    return { saved: false, errors: validation.errors };
  }
  await storage.set(POLICY_STORAGE_KEY, merged);
  return {
    saved: true,
    policy: merged,
    policyHash: computePolicyHash(merged),
  };
}

export async function handleResetPolicyConfig(
  deps?: HandlerDeps,
): Promise<{ reset: boolean; policy: ReleasePolicyConfig; policyHash: string }> {
  const storage = resolveStorage(deps);
  await storage.set(POLICY_STORAGE_KEY, DEFAULT_POLICY_CONFIG);
  return {
    reset: true,
    policy: DEFAULT_POLICY_CONFIG,
    policyHash: computePolicyHash(DEFAULT_POLICY_CONFIG),
  };
}

export async function validateWorkflowTransition(
  event: WorkflowValidatorEvent,
  deps?: HandlerDeps,
): Promise<ForgeValidatorResponse> {
  try {
    const storage = resolveStorage(deps);
    const jira = deps?.jira ?? null;
    const nowIso = deps?.nowIso ?? new Date().toISOString();

    const lookupKey = event.issue?.key || event.issue?.id || event.issueKey;
    if (!lookupKey) {
      return {
        result: false,
        errorMessage: 'ReleaseGate validation failed: missing Jira issue context.',
      };
    }

    let issue: JiraIssueSnapshot | undefined = event.issue;
    if (!issue || !issue.fields) {
      if (!jira) {
        return {
          result: false,
          errorMessage: `ReleaseGate validation failed: issue fields missing for ${lookupKey} and Jira API adapter is unavailable.`,
        };
      }
      const fetched = await jira.getIssue(lookupKey);
      issue = {
        ...fetched,
        id: fetched.id || issue?.id || lookupKey,
        key: fetched.key || issue?.key || lookupKey,
        remoteLinks: issue?.remoteLinks ?? fetched.remoteLinks,
      };
    }

    if (!issue.fields) {
      return {
        result: false,
        errorMessage: `ReleaseGate validation failed: unable to load Jira issue fields for ${lookupKey}.`,
      };
    }

    if (!issue.remoteLinks && jira?.getRemoteLinks) {
      try {
        const links = await jira.getRemoteLinks(issue.key || issue.id);
        issue = { ...issue, remoteLinks: links };
      } catch {
        // Keep existing issue payload if remote links API is unavailable
      }
    }

    const parsedConfig = parseValidatorConfiguration(event.configuration);
    const { policy: activePolicy } = await handleGetPolicyConfig({ storage });
    const effectivePolicy = mergePolicyConfig(activePolicy, parsedConfig);

    let actorAccountId = extractActorAccountId(event);
    if (!actorAccountId && jira?.getCurrentUserAccountId) {
      try {
        actorAccountId = await jira.getCurrentUserAccountId();
      } catch {
        // Proceed without current user fallback
      }
    }

    const evaluation = evaluateReleaseGate({
      issue,
      transition: event.transition,
      policyConfig: effectivePolicy,
      nowIso,
      actorAccountId,
      approverAccountId: event.approverAccountId,
      approverAccountIds: event.approverAccountIds,
      modifiedFields: event.modifiedFields,
    });

    await appendAuditEntry(storage, {
      issueKey: evaluation.issueKey,
      transition: evaluation.transitionName,
      targetStatus: evaluation.targetStatus,
      decision: evaluation.gated ? (evaluation.allowed ? 'ALLOW' : 'BLOCK') : 'SKIP_UNGATED',
      policyHash: evaluation.policyHash,
      timestamp: evaluation.evaluatedAtIso,
      approver: evaluation.approverUsed,
      actor: actorAccountId ?? null,
      failedReasons: evaluation.failedReasons,
      overrideUsed: evaluation.overrideUsed,
    });

    if (!evaluation.allowed) {
      return {
        result: false,
        errorMessage: evaluation.errorMessage ?? 'ReleaseGate validation failed.',
      };
    }

    return { result: true };
  } catch (err) {
    // Fail-closed: never bypass release controls on unexpected runtime failure
    return {
      result: false,
      errorMessage: `ReleaseGate validator failed closed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export interface IssueAuditPanelResponse {
  issueKey: string;
  entries: AuditChainEntry[];
  verification: AuditVerificationResult;
  summary: {
    totalEvaluations: number;
    allowCount: number;
    blockCount: number;
    latestDecision: AuditChainEntry['decision'] | 'NONE';
    latestTimestamp: string | null;
    chainValid: boolean;
  };
}

export async function handleGetIssueAuditPanel(
  payload: { issueKey: string },
  deps?: HandlerDeps,
): Promise<IssueAuditPanelResponse> {
  const storage = resolveStorage(deps);
  const issueKey = payload.issueKey?.trim();
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const entries = await readIssueAuditChain(storage, issueKey);
  const verification = verifyAuditChain(entries);
  const allowCount = entries.filter((e) => e.decision === 'ALLOW').length;
  const blockCount = entries.filter((e) => e.decision === 'BLOCK').length;
  const latest = entries[entries.length - 1];

  return {
    issueKey,
    entries,
    verification,
    summary: {
      totalEvaluations: entries.length,
      allowCount,
      blockCount,
      latestDecision: latest?.decision ?? 'NONE',
      latestTimestamp: latest?.timestamp ?? null,
      chainValid: verification.valid,
    },
  };
}

export async function handleExportIssueAudit(
  payload: { issueKey: string; format: 'csv' | 'json' },
  deps?: HandlerDeps,
): Promise<{ issueKey: string; format: 'csv' | 'json'; validChain: boolean; content: string }> {
  const panel = await handleGetIssueAuditPanel({ issueKey: payload.issueKey }, deps);
  const content =
    payload.format === 'csv' ? exportSoc2Csv(panel.entries) : exportSoc2Json(panel.entries);
  return {
    issueKey: panel.issueKey,
    format: payload.format,
    validChain: panel.verification.valid,
    content,
  };
}

export async function handleExportAllAudit(
  payload: { format: 'csv' | 'json' },
  deps?: HandlerDeps,
): Promise<{
  format: 'csv' | 'json';
  entryCount: number;
  allChainsValid: boolean;
  content: string;
}> {
  const storage = resolveStorage(deps);
  const all = await readAllIssueAuditChains(storage);
  const content =
    payload.format === 'csv'
      ? exportSoc2Csv(all.entries)
      : JSON.stringify(
          {
            schema: 'releasegate.soc2.global.v1',
            exportedAt: new Date().toISOString(),
            entryCount: all.entries.length,
            allChainsValid: all.allChainsValid,
            perIssueVerification: Object.fromEntries(
              Object.entries(all.perIssue).map(([k, v]) => [k, v.verification]),
            ),
            entries: all.entries,
          },
          null,
          2,
        );
  return {
    format: payload.format,
    entryCount: all.entries.length,
    allChainsValid: all.allChainsValid,
    content,
  };
}

export type IssuePanelActionName = 'getIssueAuditPanel' | 'exportIssueAudit';
export type AdminActionName =
  | 'getPolicyConfig'
  | 'savePolicyConfig'
  | 'resetPolicyConfig'
  | 'exportAllAudit'
  | IssuePanelActionName;
export type UiActionName = AdminActionName;

const ISSUE_PANEL_ALLOWED_ACTIONS = new Set<string>([
  'getIssueAuditPanel',
  'exportIssueAudit',
]);

const ADMIN_ALLOWED_ACTIONS = new Set<string>([
  'getPolicyConfig',
  'savePolicyConfig',
  'resetPolicyConfig',
  'exportAllAudit',
  'getIssueAuditPanel',
  'exportIssueAudit',
]);

function resolveExtensionIssueKey(callerContext?: UiCallerContext): string | undefined {
  const flatKey =
    typeof callerContext?.extensionIssueKey === 'string' && callerContext.extensionIssueKey.trim()
      ? callerContext.extensionIssueKey.trim()
      : undefined;
  const nestedKey =
    typeof callerContext?.extension?.issue?.key === 'string' &&
    callerContext.extension.issue.key.trim()
      ? callerContext.extension.issue.key.trim()
      : undefined;

  if (flatKey && nestedKey && flatKey !== nestedKey) {
    throw new Error(
      `Unauthorized: mismatched Issue Panel extension context ("${flatKey}" vs "${nestedKey}").`,
    );
  }
  return nestedKey ?? flatKey;
}

/**
 * Read-only Issue Panel dispatcher (`jira:issuePanel`).
 * Strictly rejects policy writes and cross-issue or global audit access.
 */
export async function dispatchIssuePanelAction(
  action: IssuePanelActionName | string,
  payload: Record<string, unknown> = {},
  deps?: HandlerDeps,
  callerContext?: UiCallerContext,
): Promise<unknown> {
  if (!ISSUE_PANEL_ALLOWED_ACTIONS.has(action)) {
    throw new Error(
      `Unauthorized: action "${String(action)}" is forbidden from Issue Panel resolver.`,
    );
  }
  if (callerContext?.moduleKey && callerContext.moduleKey !== ISSUE_PANEL_MODULE_KEY) {
    throw new Error(
      `Unauthorized: moduleKey "${callerContext.moduleKey}" cannot invoke Issue Panel resolver.`,
    );
  }

  const contextIssueKey = resolveExtensionIssueKey(callerContext);
  if (
    callerContext &&
    (callerContext.extension !== undefined || callerContext.principal !== undefined) &&
    !contextIssueKey
  ) {
    throw new Error(
      'Unauthorized: Issue Panel runtime context is missing extension.issue.key.',
    );
  }

  let requestedIssueKey = contextIssueKey ?? '';
  if (payload.issueKey !== undefined && payload.issueKey !== null) {
    if (typeof payload.issueKey !== 'string') {
      throw new Error('Unauthorized: invalid issueKey in Issue Panel request.');
    }
    const payloadIssueKey = payload.issueKey.trim();
    if (contextIssueKey && payloadIssueKey && payloadIssueKey !== contextIssueKey) {
      throw new Error(
        `Unauthorized: Issue Panel for "${contextIssueKey}" cannot query "${payloadIssueKey}".`,
      );
    }
    if (!contextIssueKey) {
      requestedIssueKey = payloadIssueKey;
    }
  }

  if (action === 'getIssueAuditPanel') {
    return handleGetIssueAuditPanel({ issueKey: requestedIssueKey }, deps);
  }
  return handleExportIssueAudit(
    {
      issueKey: requestedIssueKey,
      format: payload.format === 'json' ? 'json' : 'csv',
    },
    deps,
  );
}

/**
 * Admin Policy & Global SOC2 Export dispatcher (`jira:adminPage`).
 * Enforces `req.context.moduleKey === 'release-gate-admin-page'` so non-admin Issue Panel
 * users can never invoke policy mutations or export all issues.
 */
export async function dispatchAdminAction(
  action: AdminActionName | string,
  payload: Record<string, unknown> = {},
  deps?: HandlerDeps,
  callerContext?: UiCallerContext,
): Promise<unknown> {
  if (!ADMIN_ALLOWED_ACTIONS.has(action)) {
    throw new Error(`Unsupported Admin resolver action: ${String(action)}`);
  }
  if (!callerContext || callerContext.moduleKey !== ADMIN_PAGE_MODULE_KEY) {
    throw new Error(
      `Unauthorized: Admin action "${String(action)}" requires moduleKey "${ADMIN_PAGE_MODULE_KEY}" (got "${callerContext?.moduleKey ?? 'none'}").`,
    );
  }

  switch (action) {
    case 'getPolicyConfig':
      return handleGetPolicyConfig(deps);
    case 'savePolicyConfig':
      return handleSavePolicyConfig(
        (payload.policy ?? payload) as Partial<ReleasePolicyConfig>,
        deps,
      );
    case 'resetPolicyConfig':
      return handleResetPolicyConfig(deps);
    case 'exportAllAudit':
      return handleExportAllAudit(
        { format: payload.format === 'json' ? 'json' : 'csv' },
        deps,
      );
    case 'getIssueAuditPanel':
      return handleGetIssueAuditPanel({ issueKey: String(payload.issueKey ?? '') }, deps);
    case 'exportIssueAudit':
      return handleExportIssueAudit(
        {
          issueKey: String(payload.issueKey ?? ''),
          format: payload.format === 'json' ? 'json' : 'csv',
        },
        deps,
      );
    default:
      throw new Error(`Unsupported Admin resolver action: ${String(action)}`);
  }
}

/**
 * Unified caller-checked UI dispatcher preserving explicit moduleKey authorization boundaries.
 */
export async function dispatchUiAction(
  action: UiActionName | string,
  payload: Record<string, unknown> = {},
  deps?: HandlerDeps,
  callerContext?: UiCallerContext,
): Promise<unknown> {
  if (
    action === 'getPolicyConfig' ||
    action === 'savePolicyConfig' ||
    action === 'resetPolicyConfig' ||
    action === 'exportAllAudit'
  ) {
    return dispatchAdminAction(action, payload, deps, callerContext);
  }
  if (callerContext?.moduleKey === ADMIN_PAGE_MODULE_KEY) {
    return dispatchAdminAction(action, payload, deps, callerContext);
  }
  return dispatchIssuePanelAction(action, payload, deps, callerContext);
}

export interface RemediationStep {
  checkCode: PolicyCheckCode;
  reasonCode: string;
  severity: 'REQUIRED' | 'INFO';
  action: string;
  hint?: string;
}

export interface ReleaseReadinessChecksByCategory {
  rollbackPlan: PolicyCheckResult | null;
  prCiEvidence: PolicyCheckResult | null;
  changeFreeze: PolicyCheckResult | null;
  separationOfDuties: PolicyCheckResult | null;
}

export interface ReleaseReadinessActionResult {
  readOnly: true;
  issueKey: string;
  targetStatus: string;
  targetStatusDefaulted: boolean;
  verdict: 'READY' | 'BLOCKED' | 'UNGATED';
  ready: boolean;
  allowed: boolean;
  gated: boolean;
  evaluatedAtIso: string;
  policyId: string;
  policyVersion: string;
  policyHash: string;
  overrideUsed: boolean;
  approverUsed: string | null;
  failedReasons: string[];
  checks: PolicyCheckResult[];
  checksByCategory: ReleaseReadinessChecksByCategory;
  remediationChecklist: RemediationStep[];
  summaryMessage: string;
}

export interface IssueAuditVerificationSummary {
  issueKey: string;
  valid: boolean;
  totalEntries: number;
  allowCount: number;
  blockCount: number;
  skipCount: number;
  headHash: string | null;
  brokenAtSeq: number | null;
  errors: string[];
}

export interface VerifyAuditChainActionResult {
  readOnly: true;
  mode: 'SCOPED' | 'GLOBAL_SUMMARY';
  scopedIssueKey: string | null;
  valid: boolean;
  totalEntries: number;
  headHash: string | null;
  issueMatches: IssueAuditVerificationSummary[];
  brokenAtSeq: number | null;
  checkedIssuesCount: number;
  validIssuesCount: number;
  tamperedIssuesCount: number;
  errors: string[];
  summaryMessage: string;
}

function readNonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}

function resolveActionInput(
  rawPayload: Record<string, unknown>,
  field: 'issueKey' | 'targetStatus',
): string | undefined {
  const direct = readNonEmptyString(rawPayload[field]);
  if (direct) {
    return direct;
  }
  if (isPlainObject(rawPayload.inputs)) {
    const fromInputs = readNonEmptyString(rawPayload.inputs[field]);
    if (fromInputs) {
      return fromInputs;
    }
  }
  if (isPlainObject(rawPayload.payload)) {
    const fromNested = readNonEmptyString(rawPayload.payload[field]);
    if (fromNested) {
      return fromNested;
    }
  }
  return undefined;
}

function resolveActionContextIssueKey(
  rawPayload: Record<string, unknown>,
  callerContext?: UiCallerContext,
): string | undefined {
  const fromCaller = resolveExtensionIssueKey(callerContext);
  if (fromCaller) {
    return fromCaller;
  }
  if (isPlainObject(rawPayload.context)) {
    const jiraCtx = rawPayload.context.jira;
    if (isPlainObject(jiraCtx)) {
      const jiraKey = readNonEmptyString(jiraCtx.issueKey);
      if (jiraKey) {
        return jiraKey;
      }
    }
    const extCtx = rawPayload.context.extension;
    if (isPlainObject(extCtx) && isPlainObject(extCtx.issue)) {
      const extKey = readNonEmptyString(extCtx.issue.key);
      if (extKey) {
        return extKey;
      }
    }
  }
  return undefined;
}

function buildRemediationChecklist(
  evaluation: PolicyEvaluationResult,
  policy: ReleasePolicyConfig,
): RemediationStep[] {
  const steps: RemediationStep[] = [];
  const requiredApprovals = policy.changeFreeze.requireTwoPersonApprovalForOverride ? 2 : 1;

  for (const check of evaluation.checks) {
    if (check.passed) {
      continue;
    }
    switch (check.reasonCode) {
      case 'ROLLBACK_MISSING':
        steps.push({
          checkCode: check.code,
          reasonCode: check.reasonCode,
          severity: 'REQUIRED',
          action: `Add a "## Rollback Plan" section to the Jira issue description (or populate ${policy.rollbackFieldKeys.join(', ')}) with concrete revert steps and post-rollback verification (>= ${policy.rollbackMinLength} meaningful characters and >= 4 distinct terms).`,
          hint: check.message,
        });
        break;
      case 'ROLLBACK_PLACEHOLDER':
        steps.push({
          checkCode: check.code,
          reasonCode: check.reasonCode,
          severity: 'REQUIRED',
          action: `Replace the unfinished placeholder rollback text with executable revert commands (e.g., helm/kubectl/git revert, feature-flag disable, and verification check) of at least ${policy.rollbackMinLength} meaningful characters.`,
          hint: check.message,
        });
        break;
      case 'ROLLBACK_TOO_SHORT':
        steps.push({
          checkCode: check.code,
          reasonCode: check.reasonCode,
          severity: 'REQUIRED',
          action: `Expand the Rollback Plan to at least ${policy.rollbackMinLength} meaningful characters and 4 distinct technical terms (current length: ${String(check.details?.length ?? 0)} chars).`,
          hint: check.message,
        });
        break;
      case 'EVIDENCE_URL_MISSING':
        steps.push({
          checkCode: check.code,
          reasonCode: check.reasonCode,
          severity: 'REQUIRED',
          action: `Attach a valid HTTPS PR, commit, or CI pipeline run URL (no http://, localhost, private IP, or /tbd links) in Jira Remote Links, ${policy.evidenceFieldKeys.join(', ')}, or the issue description.${policy.allowedEvidenceHosts.length > 0 ? ` Allowed hosts: ${policy.allowedEvidenceHosts.join(', ')}.` : ''}`,
          hint: check.message,
        });
        break;
      case 'CHANGE_FREEZE_ACTIVE':
        steps.push({
          checkCode: check.code,
          reasonCode: check.reasonCode,
          severity: 'REQUIRED',
          action: `Wait until the active change-freeze window ends, or for urgent fixes add the "${policy.changeFreeze.emergencyOverrideLabel}" label AND obtain ${requiredApprovals} independent eligible approver(s) in ${policy.approverFieldKey} (excluding assignee and reporter).`,
          hint: check.message,
        });
        break;
      case 'EMERGENCY_OVERRIDE_NEEDS_TWO_APPROVERS':
        steps.push({
          checkCode: check.code,
          reasonCode: check.reasonCode,
          severity: 'REQUIRED',
          action: `Keep the "${policy.changeFreeze.emergencyOverrideLabel}" label and add ${requiredApprovals} independent eligible approver accountId(s) in ${policy.approverFieldKey} (cannot be the issue assignee or reporter).`,
          hint: check.message,
        });
        break;
      case 'FREEZE_INVALID_TIMEZONE':
      case 'FREEZE_INVALID_TIMESTAMP':
        steps.push({
          checkCode: check.code,
          reasonCode: check.reasonCode,
          severity: 'REQUIRED',
          action:
            'Ask a Jira administrator to fix the Change-Freeze IANA timezone configuration in ReleaseGate Policy & SOC2 Export.',
          hint: check.message,
        });
        break;
      case 'SOD_APPROVER_MISSING':
        steps.push({
          checkCode: check.code,
          reasonCode: check.reasonCode,
          severity: 'REQUIRED',
          action: `Assign at least one independent approver accountId in ${policy.approverFieldKey} who is neither the issue assignee nor the reporter.`,
          hint: check.message,
        });
        break;
      case 'SOD_ASSIGNEE_SELF_APPROVAL':
        steps.push({
          checkCode: check.code,
          reasonCode: check.reasonCode,
          severity: 'REQUIRED',
          action: `Remove the issue assignee from ${policy.approverFieldKey} and obtain approval from an independent reviewer (assignee self-approval is blocked by Separation of Duties).`,
          hint: check.message,
        });
        break;
      case 'SOD_REPORTER_SELF_APPROVAL':
        steps.push({
          checkCode: check.code,
          reasonCode: check.reasonCode,
          severity: 'REQUIRED',
          action: `Remove the issue reporter from ${policy.approverFieldKey} and obtain approval from an independent reviewer (reporter self-approval is blocked by Separation of Duties).`,
          hint: check.message,
        });
        break;
      default:
        steps.push({
          checkCode: check.code,
          reasonCode: check.reasonCode,
          severity: 'REQUIRED',
          action: check.message,
        });
        break;
    }
  }

  return steps;
}

/**
 * Read-only Rovo action (`evaluate-release-readiness`).
 * Loads the Jira issue and active ReleaseGate policy, executes deterministic
 * `evaluateChangeControlPolicy(...)`, and returns readiness + developer remediation
 * without mutating Forge Storage or Jira.
 */
export async function evaluateReleaseReadinessAction(
  payload: Record<string, unknown> = {},
  deps?: HandlerDeps,
  callerContext?: UiCallerContext,
): Promise<ReleaseReadinessActionResult> {
  const storage = resolveStorage(deps);
  const jira = deps?.jira ?? null;
  const nowIso = deps?.nowIso ?? new Date().toISOString();
  const payloadObj = isPlainObject(payload) ? payload : {};

  const issueKey =
    resolveActionInput(payloadObj, 'issueKey') ??
    resolveActionContextIssueKey(payloadObj, callerContext);
  if (!issueKey) {
    throw new Error('issueKey is required to evaluate release readiness.');
  }
  if (!jira) {
    throw new Error(`Jira API adapter is unavailable to load issue "${issueKey}".`);
  }

  let issue = await (jira.getIssueAsUser ? jira.getIssueAsUser(issueKey) : jira.getIssue(issueKey));
  if (!issue || !issue.fields) {
    throw new Error(`Unable to load Jira issue fields for "${issueKey}".`);
  }
  issue = {
    ...issue,
    id: issue.id || issueKey,
    key: issue.key || issueKey,
  };

  const fetchRemoteLinks = jira.getRemoteLinksAsUser
    ? (id: string) => jira.getRemoteLinksAsUser!(id)
    : jira.getRemoteLinks
      ? (id: string) => jira.getRemoteLinks!(id)
      : undefined;

  if (!issue.remoteLinks && fetchRemoteLinks) {
    try {
      const links = await fetchRemoteLinks(issue.key || issue.id);
      issue = { ...issue, remoteLinks: links };
    } catch {
      // Proceed with existing issue payload if remoteLinks endpoint is unavailable
    }
  }

  const { policy } = await handleGetPolicyConfig({ storage });
  const explicitTargetStatus = resolveActionInput(payloadObj, 'targetStatus');
  const effectiveTargetStatus =
    explicitTargetStatus ?? policy.productionTargetStatuses[0] ?? 'In Production';

  let actorAccountId =
    readNonEmptyString(callerContext?.accountId) ??
    readNonEmptyString(callerContext?.principal?.accountId);
  if (!actorAccountId && jira.getCurrentUserAccountId) {
    try {
      actorAccountId = await jira.getCurrentUserAccountId();
    } catch {
      // Proceed without actor hint; SoD never auto-promotes actorAccountId
    }
  }

  const evaluation = evaluateChangeControlPolicy({
    issue,
    transition: {
      name: effectiveTargetStatus,
      to: { name: effectiveTargetStatus },
    },
    policyConfig: policy,
    nowIso,
    actorAccountId,
  });

  const findCheck = (code: PolicyCheckCode): PolicyCheckResult | null =>
    evaluation.checks.find((c) => c.code === code) ?? null;

  const verdict: ReleaseReadinessActionResult['verdict'] = !evaluation.gated
    ? 'UNGATED'
    : evaluation.allowed
      ? 'READY'
      : 'BLOCKED';
  const remediationChecklist = buildRemediationChecklist(evaluation, policy);

  const summaryMessage =
    verdict === 'READY'
      ? `${evaluation.issueKey} is READY for "${effectiveTargetStatus}": all ReleaseGate SOC2 controls passed (Policy ${evaluation.policyHash.slice(0, 12)}).`
      : verdict === 'UNGATED'
        ? `${evaluation.issueKey} transition to "${effectiveTargetStatus}" is UNGATED under active ReleaseGate policy.`
        : `${evaluation.issueKey} is BLOCKED for "${effectiveTargetStatus}": ${remediationChecklist.length} control(s) require remediation (${evaluation.failedReasons.join(', ')}).`;

  return {
    readOnly: true,
    issueKey: evaluation.issueKey,
    targetStatus: effectiveTargetStatus,
    targetStatusDefaulted: !explicitTargetStatus,
    verdict,
    ready: evaluation.allowed,
    allowed: evaluation.allowed,
    gated: evaluation.gated,
    evaluatedAtIso: evaluation.evaluatedAtIso,
    policyId: evaluation.policyId,
    policyVersion: evaluation.policyVersion,
    policyHash: evaluation.policyHash,
    overrideUsed: evaluation.overrideUsed,
    approverUsed: evaluation.approverUsed,
    failedReasons: evaluation.failedReasons,
    checks: evaluation.checks,
    checksByCategory: {
      rollbackPlan: findCheck('ROLLBACK_PLAN'),
      prCiEvidence: findCheck('PR_CI_EVIDENCE'),
      changeFreeze: findCheck('CHANGE_FREEZE'),
      separationOfDuties: findCheck('SEPARATION_OF_DUTIES'),
    },
    remediationChecklist,
    summaryMessage,
  };
}

async function buildIssueAuditVerificationSummary(
  storage: ForgeStorageAdapter,
  issueKey: string,
  preloadedChain?: AuditChainEntry[],
  preloadedVerification?: AuditVerificationResult,
): Promise<IssueAuditVerificationSummary> {
  const chain = preloadedChain ?? (await readIssueAuditChain(storage, issueKey));
  const verification = preloadedVerification ?? verifyAuditChain(chain);
  const meta = await storage.get<IssueAuditMeta>(issueAuditMetaKey(issueKey));

  const errors = [...verification.errors];
  let brokenAtSeq: number | null = verification.brokenAtSeq ?? null;

  for (const entry of chain) {
    if (entry.issueKey !== issueKey) {
      errors.push(
        `Entry seq=${entry.seq} belongs to "${entry.issueKey}", expected "${issueKey}".`,
      );
      brokenAtSeq ??= entry.seq;
    }
  }

  if (meta && typeof meta.segmentCount === 'number' && meta.segmentCount > 0) {
    if (chain.length !== meta.totalEntries) {
      errors.push(
        `Issue ${issueKey}: meta totalEntries=${meta.totalEntries} does not match loaded chunked segment entries=${chain.length}.`,
      );
      brokenAtSeq ??= chain.length + 1;
    }
    const lastEntry = chain[chain.length - 1];
    if (lastEntry && meta.lastEntryHash && lastEntry.entryHash !== meta.lastEntryHash) {
      errors.push(
        `Issue ${issueKey}: head entryHash ${lastEntry.entryHash} does not match meta lastEntryHash ${meta.lastEntryHash}.`,
      );
      brokenAtSeq ??= lastEntry.seq;
    }
  }

  const headHash = chain.length > 0 ? chain[chain.length - 1].entryHash : null;
  return {
    issueKey,
    valid: errors.length === 0,
    totalEntries: chain.length,
    allowCount: chain.filter((e) => e.decision === 'ALLOW').length,
    blockCount: chain.filter((e) => e.decision === 'BLOCK').length,
    skipCount: chain.filter((e) => e.decision === 'SKIP_UNGATED').length,
    headHash,
    brokenAtSeq,
    errors,
  };
}

/**
 * Read-only Rovo action (`verify-audit-chain`).
 * Runs `verifyAuditChain(...)` over chunked Forge KVS segments for a single `issueKey`
 * (when provided) or returns summary statistics across all tracked Jira issues.
 */
export async function verifyAuditChainAction(
  payload: Record<string, unknown> = {},
  deps?: HandlerDeps,
  _callerContext?: UiCallerContext,
): Promise<VerifyAuditChainActionResult> {
  const storage = resolveStorage(deps);
  const jira = deps?.jira;
  const payloadObj = isPlainObject(payload) ? payload : {};
  const issueKey = resolveActionInput(payloadObj, 'issueKey');

  if (issueKey) {
    if (jira?.getIssueAsUser) {
      await jira.getIssueAsUser(issueKey);
    }
    const summary = await buildIssueAuditVerificationSummary(storage, issueKey);
    const hasRecord = summary.totalEntries > 0 || !summary.valid;
    const issueMatches = hasRecord ? [summary] : [];
    const summaryMessage = !summary.valid
      ? `TAMPER DETECTED in ${issueKey} audit chain at seq=${summary.brokenAtSeq ?? 'unknown'} (${summary.totalEntries} entries checked).`
      : summary.totalEntries === 0
        ? `No ReleaseGate audit entries recorded yet for ${issueKey}.`
        : `Audit chain VERIFIED for ${issueKey}: ${summary.totalEntries} entries intact (headHash ${summary.headHash?.slice(0, 12) ?? 'none'}).`;

    return {
      readOnly: true,
      mode: 'SCOPED',
      scopedIssueKey: issueKey,
      valid: summary.valid,
      totalEntries: summary.totalEntries,
      headHash: summary.headHash,
      issueMatches,
      brokenAtSeq: summary.brokenAtSeq,
      checkedIssuesCount: issueMatches.length,
      validIssuesCount: summary.valid && hasRecord ? 1 : 0,
      tamperedIssuesCount: summary.valid ? 0 : 1,
      errors: summary.errors,
      summaryMessage,
    };
  }

  if (jira?.isCurrentUserJiraAdmin) {
    const isAdmin = await jira.isCurrentUserJiraAdmin();
    if (!isAdmin) {
      throw new Error('Unauthorized: global audit verification requires a Jira administrator.');
    }
  }

  const all = await readAllIssueAuditChains(storage);
  const sortedKeys = Object.keys(all.perIssue).sort((a, b) => a.localeCompare(b));
  const issueMatches: IssueAuditVerificationSummary[] = [];
  const allErrors: string[] = [];
  let brokenAtSeq: number | null = null;
  let validIssuesCount = 0;
  let tamperedIssuesCount = 0;

  for (const key of sortedKeys) {
    const issueData = all.perIssue[key];
    const summary = await buildIssueAuditVerificationSummary(
      storage,
      key,
      issueData.entries,
      issueData.verification,
    );
    issueMatches.push(summary);
    if (summary.valid) {
      validIssuesCount += 1;
    } else {
      tamperedIssuesCount += 1;
      allErrors.push(...summary.errors);
      if (brokenAtSeq === null && summary.brokenAtSeq !== null) {
        brokenAtSeq = summary.brokenAtSeq;
      }
    }
  }

  const headHash =
    all.entries.length > 0 ? all.entries[all.entries.length - 1].entryHash : null;
  const valid = tamperedIssuesCount === 0 && all.allChainsValid;
  const summaryMessage = valid
    ? `All ${issueMatches.length} tracked issue audit chain(s) VERIFIED (${all.entries.length} total entries).`
    : `TAMPER DETECTED across ${tamperedIssuesCount} of ${issueMatches.length} issue audit chain(s) (first brokenAtSeq=${brokenAtSeq ?? 'unknown'}).`;

  return {
    readOnly: true,
    mode: 'GLOBAL_SUMMARY',
    scopedIssueKey: null,
    valid,
    totalEntries: all.entries.length,
    headHash,
    issueMatches,
    brokenAtSeq,
    checkedIssuesCount: issueMatches.length,
    validIssuesCount,
    tamperedIssuesCount,
    errors: allErrors,
    summaryMessage,
  };
}
