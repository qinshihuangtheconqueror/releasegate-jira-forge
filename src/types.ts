export interface ForgeStorageAdapter {
  get<T = unknown>(key: string): Promise<T | undefined>;
  set<T = unknown>(key: string, value: T): Promise<void>;
  delete?(key: string): Promise<void>;
}

export interface JiraUserRef {
  accountId: string;
  displayName?: string;
  emailAddress?: string;
}

export interface JiraRemoteLink {
  id?: string | number;
  url?: string;
  title?: string;
  object?: {
    url?: string;
    title?: string;
  };
}

export interface JiraIssueSnapshot {
  id: string;
  key: string;
  fields?: {
    summary?: string;
    description?: unknown;
    priority?: { name?: string } | string | null;
    labels?: string[];
    assignee?: JiraUserRef | null;
    reporter?: JiraUserRef | null;
    issuetype?: { name?: string } | null;
    customfield_rollback_plan?: unknown;
    customfield_evidence_url?: unknown;
    customfield_approvers?: Array<JiraUserRef | string> | null;
    [key: string]: unknown;
  };
  remoteLinks?: JiraRemoteLink[];
}

export type JiraIssueFields = NonNullable<JiraIssueSnapshot['fields']>;

export interface JiraTransitionContext {
  id?: string;
  name?: string;
  from?: { id?: string; name?: string };
  to?: { id?: string; name?: string };
}

export interface JiraModifiedFieldEntry {
  fieldId?: string;
  id?: string;
  key?: string;
  newValue?: unknown;
  value?: unknown;
}

export interface UiCallerContext {
  moduleKey?: string;
  accountId?: string;
  extensionIssueKey?: string;
  extension?: {
    issue?: {
      id?: string;
      key?: string;
    };
  };
  principal?: {
    accountId?: string;
  };
}

export interface JiraContextAdapter {
  getIssue(issueKeyOrId: string): Promise<JiraIssueSnapshot>;
  getRemoteLinks?(issueKeyOrId: string): Promise<JiraRemoteLink[]>;
  getCurrentUserAccountId?(): Promise<string | undefined>;
  getIssueAsUser?(issueKeyOrId: string): Promise<JiraIssueSnapshot>;
  getRemoteLinksAsUser?(issueKeyOrId: string): Promise<JiraRemoteLink[]>;
  isCurrentUserJiraAdmin?(): Promise<boolean>;
}

export interface WeeklyFreezeWindow {
  label: string;
  /** 0 = Sunday, 1 = Monday, ..., 5 = Friday, 6 = Saturday */
  startDay: number;
  startHour: number;
  startMinute: number;
  /** 0 = Sunday, 1 = Monday, ..., 6 = Saturday */
  endDay: number;
  endHour: number;
  endMinute: number;
}

export interface HolidayBlackoutRange {
  name: string;
  startIso: string;
  endIso: string;
}

export interface ChangeFreezeConfig {
  enabled: boolean;
  /** IANA timezone identifier (e.g. 'UTC', 'America/New_York', 'Asia/Ho_Chi_Minh') */
  timezone: string;
  weeklyWindows: WeeklyFreezeWindow[];
  blackoutRanges: HolidayBlackoutRange[];
  emergencyOverrideLabel: string;
  requireTwoPersonApprovalForOverride: boolean;
}

export interface SeparationOfDutiesConfig {
  enabled: boolean;
  disallowAssigneeAsApprover: boolean;
  disallowReporterAsApprover: boolean;
}

export interface ReleasePolicyConfig {
  policyId: string;
  version: string;
  /** Target status names that trigger ReleaseGate (use ['*'] to gate all transitions) */
  enforcedTargetStatuses: string[];
  /** Target status names treated as production deployments */
  productionTargetStatuses: string[];
  requireRollbackPlan: boolean;
  rollbackMinLength: number;
  rollbackFieldKeys: string[];
  requireEvidenceForPriorities: string[];
  requireEvidenceOnProductionTransition: boolean;
  evidenceFieldKeys: string[];
  /** Optional host allowlist; empty array allows any valid HTTPS PR/CI/evidence URL */
  allowedEvidenceHosts: string[];
  approverFieldKey: string;
  changeFreeze: ChangeFreezeConfig;
  separationOfDuties: SeparationOfDutiesConfig;
}

export type PolicyCheckCode =
  | 'ROLLBACK_PLAN'
  | 'PR_CI_EVIDENCE'
  | 'CHANGE_FREEZE'
  | 'SEPARATION_OF_DUTIES';

export interface PolicyCheckResult {
  code: PolicyCheckCode;
  passed: boolean;
  reasonCode: string;
  message: string;
  details?: Record<string, unknown>;
}

export interface PolicyEvaluationResult {
  allowed: boolean;
  gated: boolean;
  issueKey: string;
  transitionName: string;
  targetStatus: string;
  evaluatedAtIso: string;
  policyId: string;
  policyVersion: string;
  policyHash: string;
  overrideUsed: boolean;
  approverUsed: string | null;
  checks: PolicyCheckResult[];
  failedReasons: string[];
  errorMessage?: string;
}

export interface AuditEntryPayload {
  seq: number;
  issueKey: string;
  transition: string;
  targetStatus: string;
  decision: 'ALLOW' | 'BLOCK' | 'SKIP_UNGATED';
  policyHash: string;
  timestamp: string;
  approver: string | null;
  actor: string | null;
  failedReasons: string[];
  overrideUsed: boolean;
}

export interface AuditChainEntry extends AuditEntryPayload {
  prevHash: string;
  entryHash: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  checkedCount: number;
  brokenAtSeq?: number;
  errors: string[];
}

export interface ForgeValidatorResponse {
  result: boolean;
  errorMessage?: string;
}
