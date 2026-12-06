/**
 * Atlassian Forge Runtime Entrypoint (`manifest.yml` handler target).
 *
 * Uses static `@forge/*` imports so `forge deploy` / esbuild resolves every dependency
 * deterministically at bundle time. Pure core logic and unit tests use `forgeHandlers.ts`
 * via dependency injection so `money-cat` `tsc --noEmit` compiles without `@forge/*` installed.
 */
import api, { route } from '@forge/api';
import { kvs } from '@forge/kvs';
import Resolver from '@forge/resolver';
import {
  dispatchAdminAction,
  dispatchIssuePanelAction,
  evaluateReleaseReadinessAction as evaluateReleaseReadinessWithDeps,
  validateWorkflowTransition as validateWorkflowWithDeps,
  verifyAuditChainAction as verifyAuditChainWithDeps,
  type HandlerDeps,
  type ReleaseReadinessActionResult,
  type VerifyAuditChainActionResult,
  type WorkflowValidatorEvent,
} from './forgeHandlers';
import type {
  ForgeStorageAdapter,
  ForgeValidatorResponse,
  JiraContextAdapter,
  JiraIssueSnapshot,
  JiraRemoteLink,
  UiCallerContext,
} from './types';

const forgeStorage: ForgeStorageAdapter = {
  get: <T = unknown>(key: string) => kvs.get<T>(key),
  set: <T = unknown>(key: string, value: T) => kvs.set<T>(key, value),
  delete: (key: string) => kvs.delete(key),
};

const forgeJiraAdapter: JiraContextAdapter = {
  async getIssue(issueKeyOrId: string): Promise<JiraIssueSnapshot> {
    const res = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKeyOrId}`);
    if (!res.ok) {
      throw new Error(`Jira API getIssue(${issueKeyOrId}) failed with HTTP ${res.status}`);
    }
    return (await res.json()) as JiraIssueSnapshot;
  },
  async getRemoteLinks(issueKeyOrId: string): Promise<JiraRemoteLink[]> {
    const res = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKeyOrId}/remotelink`);
    if (!res.ok) {
      return [];
    }
    const data: unknown = await res.json();
    return Array.isArray(data) ? (data as JiraRemoteLink[]) : [];
  },
  async getCurrentUserAccountId(): Promise<string | undefined> {
    const res = await api.asUser().requestJira(route`/rest/api/3/myself`);
    if (!res.ok) {
      return undefined;
    }
    const user = (await res.json()) as { accountId?: string };
    return user.accountId;
  },
  async getIssueAsUser(issueKeyOrId: string): Promise<JiraIssueSnapshot> {
    const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKeyOrId}`);
    if (!res.ok) {
      throw new Error(`Jira API getIssueAsUser(${issueKeyOrId}) failed with HTTP ${res.status}`);
    }
    return (await res.json()) as JiraIssueSnapshot;
  },
  async getRemoteLinksAsUser(issueKeyOrId: string): Promise<JiraRemoteLink[]> {
    const res = await api
      .asUser()
      .requestJira(route`/rest/api/3/issue/${issueKeyOrId}/remotelink`);
    if (!res.ok) {
      return [];
    }
    const data: unknown = await res.json();
    return Array.isArray(data) ? (data as JiraRemoteLink[]) : [];
  },
  async isCurrentUserJiraAdmin(): Promise<boolean> {
    try {
      const res = await api
        .asUser()
        .requestJira(route`/rest/api/3/mypermissions?permissions=ADMINISTER`);
      if (!res.ok) {
        return false;
      }
      const data = (await res.json()) as {
        permissions?: {
          ADMINISTER?: {
            havePermission?: boolean;
          };
        };
      };
      return data.permissions?.ADMINISTER?.havePermission === true;
    } catch {
      return false;
    }
  },
};

function runtimeDeps(): HandlerDeps {
  return {
    storage: forgeStorage,
    jira: forgeJiraAdapter,
  };
}

function toCallerContext(rawContext: unknown): UiCallerContext {
  if (!rawContext || typeof rawContext !== 'object') {
    return {};
  }
  const ctx = rawContext as UiCallerContext;
  return {
    moduleKey: ctx.moduleKey,
    accountId: ctx.principal?.accountId ?? ctx.accountId,
    extensionIssueKey: ctx.extension?.issue?.key ?? ctx.extensionIssueKey,
    extension: ctx.extension,
    principal: ctx.principal,
  };
}

export async function validateWorkflowTransition(
  event: WorkflowValidatorEvent,
): Promise<ForgeValidatorResponse> {
  return validateWorkflowWithDeps(event, runtimeDeps());
}

// Read-only Forge Rovo `action` handlers (zero mutation, zero external egress)
export async function evaluateReleaseReadinessAction(
  payload: Record<string, unknown> = {},
  context?: unknown,
): Promise<ReleaseReadinessActionResult> {
  return evaluateReleaseReadinessWithDeps(payload, runtimeDeps(), toCallerContext(context));
}

export async function verifyAuditChainAction(
  payload: Record<string, unknown> = {},
  context?: unknown,
): Promise<VerifyAuditChainActionResult> {
  return verifyAuditChainWithDeps(payload, runtimeDeps(), toCallerContext(context));
}

// Read-only Issue Panel resolver (`jira:issuePanel`)
const panelResolver = new Resolver();
panelResolver.define('getIssueAuditPanel', (req) =>
  dispatchIssuePanelAction(
    'getIssueAuditPanel',
    (req.payload ?? {}) as Record<string, unknown>,
    runtimeDeps(),
    toCallerContext(req.context),
  ),
);
panelResolver.define('exportIssueAudit', (req) =>
  dispatchIssuePanelAction(
    'exportIssueAudit',
    (req.payload ?? {}) as Record<string, unknown>,
    runtimeDeps(),
    toCallerContext(req.context),
  ),
);
export const issuePanelResolver = panelResolver.getDefinitions();

// Privileged Admin Page resolver (`jira:adminPage`)
const adminResolver = new Resolver();
for (const action of [
  'getPolicyConfig',
  'savePolicyConfig',
  'resetPolicyConfig',
  'exportAllAudit',
  'getIssueAuditPanel',
  'exportIssueAudit',
] as const) {
  adminResolver.define(action, (req) =>
    dispatchAdminAction(
      action,
      (req.payload ?? {}) as Record<string, unknown>,
      runtimeDeps(),
      toCallerContext(req.context),
    ),
  );
}
export const adminPolicyResolver = adminResolver.getDefinitions();
