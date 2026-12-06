import { hashCanonical } from './canonical';
import type {
  AuditChainEntry,
  AuditEntryPayload,
  AuditVerificationResult,
  ForgeStorageAdapter,
} from './types';

export const GENESIS_HASH = '0'.repeat(64);
export const AUDIT_ISSUE_KEYS_STORAGE_KEY = 'rg:audit:issue-keys';
export const DEFAULT_MAX_SEGMENT_BYTES = 40 * 1024; // Well under Forge KVS 240 KiB item limit
export const DEFAULT_MAX_SEGMENT_ENTRIES = 50;
const SHARD_COUNT = 16;

export interface IssueAuditMeta {
  totalEntries: number;
  segmentCount: number;
  lastEntryHash: string;
  updatedAt: string;
}

export interface AppendAuditOptions {
  maxSegmentBytes?: number;
  maxSegmentEntries?: number;
}

export function issueAuditStorageKey(issueKey: string): string {
  return `rg:audit:issue:${issueKey}`;
}

export function issueAuditMetaKey(issueKey: string): string {
  return `rg:audit:meta:${issueKey}`;
}

export function issueAuditSegmentKey(issueKey: string, segmentIndex: number): string {
  return `rg:audit:seg:${issueKey}:${segmentIndex}`;
}

function issueSeenKey(issueKey: string): string {
  return `rg:audit:seen:${issueKey}`;
}

function shardKeysStorageKey(shardHex: string, page = 0): string {
  return page === 0 ? `rg:audit:keys:${shardHex}` : `rg:audit:keys:${shardHex}:${page}`;
}

function shardForIssueKey(issueKey: string): string {
  const hash = hashCanonical(issueKey);
  return hash[0] ?? '0';
}

// Per-key in-process async mutexes to prevent concurrent RMW overwrites within a worker instance
const storageLocks = new Map<string, Promise<void>>();

async function withStorageLock<T>(lockKey: string, fn: () => Promise<T>): Promise<T> {
  const previous = storageLocks.get(lockKey) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  const chained = previous.then(() => current);
  storageLocks.set(lockKey, chained);

  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (storageLocks.get(lockKey) === chained) {
      storageLocks.delete(lockKey);
    }
  }
}

export interface AppendAuditInput {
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

export function computeAuditEntryHash(payload: AuditEntryPayload, prevHash: string): string {
  return hashCanonical({
    seq: payload.seq,
    issueKey: payload.issueKey,
    transition: payload.transition,
    targetStatus: payload.targetStatus,
    decision: payload.decision,
    policyHash: payload.policyHash,
    timestamp: payload.timestamp,
    approver: payload.approver,
    actor: payload.actor,
    failedReasons: payload.failedReasons,
    overrideUsed: payload.overrideUsed,
    prevHash,
  });
}

export function verifyAuditChain(entries: AuditChainEntry[]): AuditVerificationResult {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { valid: true, checkedCount: 0, errors: [] };
  }

  const errors: string[] = [];
  let brokenAtSeq: number | undefined;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const expectedSeq = i + 1;
    const expectedPrevHash = i === 0 ? GENESIS_HASH : entries[i - 1].entryHash;

    if (entry.seq !== expectedSeq) {
      errors.push(`Entry index ${i} has seq=${entry.seq}, expected seq=${expectedSeq}.`);
      brokenAtSeq ??= expectedSeq;
    }

    if (entry.prevHash !== expectedPrevHash) {
      errors.push(
        `Entry seq=${entry.seq} prevHash mismatch (got ${entry.prevHash}, expected ${expectedPrevHash}).`,
      );
      brokenAtSeq ??= entry.seq;
    }

    const expectedEntryHash = computeAuditEntryHash(
      {
        seq: entry.seq,
        issueKey: entry.issueKey,
        transition: entry.transition,
        targetStatus: entry.targetStatus,
        decision: entry.decision,
        policyHash: entry.policyHash,
        timestamp: entry.timestamp,
        approver: entry.approver,
        actor: entry.actor,
        failedReasons: Array.isArray(entry.failedReasons) ? entry.failedReasons : [],
        overrideUsed: Boolean(entry.overrideUsed),
      },
      entry.prevHash,
    );

    if (entry.entryHash !== expectedEntryHash) {
      errors.push(
        `Entry seq=${entry.seq} entryHash mismatch (tampering detected in payload or hash).`,
      );
      brokenAtSeq ??= entry.seq;
    }
  }

  return {
    valid: errors.length === 0,
    checkedCount: entries.length,
    brokenAtSeq,
    errors,
  };
}

export async function readIssueAuditChain(
  storage: ForgeStorageAdapter,
  issueKey: string,
): Promise<AuditChainEntry[]> {
  const meta = await storage.get<IssueAuditMeta>(issueAuditMetaKey(issueKey));
  if (meta && typeof meta.segmentCount === 'number' && meta.segmentCount > 0) {
    const segmentIndices = Array.from({ length: meta.segmentCount }, (_, idx) => idx);
    const segments = await Promise.all(
      segmentIndices.map((idx) =>
        storage.get<AuditChainEntry[]>(issueAuditSegmentKey(issueKey, idx)),
      ),
    );
    const merged: AuditChainEntry[] = [];
    for (const seg of segments) {
      if (Array.isArray(seg)) {
        merged.push(...seg);
      }
    }
    return merged;
  }

  // Backward-compatible fallback for legacy single-key chains
  const legacy = await storage.get<AuditChainEntry[]>(issueAuditStorageKey(issueKey));
  return Array.isArray(legacy) ? legacy : [];
}

async function registerIssueKeyInShard(
  storage: ForgeStorageAdapter,
  issueKey: string,
  maxPageBytes: number,
): Promise<void> {
  const alreadySeen = await storage.get<boolean>(issueSeenKey(issueKey));
  if (alreadySeen) {
    return;
  }

  const shardHex = shardForIssueKey(issueKey);
  await withStorageLock(`shard:${shardHex}`, async () => {
    const rechecked = await storage.get<boolean>(issueSeenKey(issueKey));
    if (rechecked) {
      return;
    }

    let page = 0;
    while (page < 100) {
      const pageKey = shardKeysStorageKey(shardHex, page);
      const list = (await storage.get<string[]>(pageKey)) ?? [];
      if (list.includes(issueKey)) {
        await storage.set(issueSeenKey(issueKey), true);
        return;
      }
      const nextList = [...list, issueKey];
      const encodedBytes = Buffer.byteLength(JSON.stringify(nextList), 'utf8');
      if (list.length === 0 || encodedBytes <= maxPageBytes) {
        await storage.set(pageKey, nextList);
        await storage.set(issueSeenKey(issueKey), true);
        return;
      }
      page += 1;
    }
  });
}

function verifySegmentContinuity(
  entries: AuditChainEntry[],
  expectedStartSeq: number,
  expectedStartPrevHash: string,
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const expectedSeq = expectedStartSeq + i;
    const expectedPrev = i === 0 ? expectedStartPrevHash : entries[i - 1].entryHash;
    if (entry.seq !== expectedSeq) {
      errors.push(`Segment seq mismatch at ${entry.seq}, expected ${expectedSeq}.`);
    }
    if (entry.prevHash !== expectedPrev) {
      errors.push(`Segment prevHash mismatch at seq=${entry.seq}.`);
    }
    const expectedHash = computeAuditEntryHash(
      {
        seq: entry.seq,
        issueKey: entry.issueKey,
        transition: entry.transition,
        targetStatus: entry.targetStatus,
        decision: entry.decision,
        policyHash: entry.policyHash,
        timestamp: entry.timestamp,
        approver: entry.approver,
        actor: entry.actor,
        failedReasons: Array.isArray(entry.failedReasons) ? entry.failedReasons : [],
        overrideUsed: Boolean(entry.overrideUsed),
      },
      entry.prevHash,
    );
    if (entry.entryHash !== expectedHash) {
      errors.push(`Segment entryHash mismatch at seq=${entry.seq}.`);
    }
  }
  return { valid: errors.length === 0, errors };
}

export async function appendAuditEntry(
  storage: ForgeStorageAdapter,
  input: AppendAuditInput,
  options: AppendAuditOptions = {},
): Promise<{ entry: AuditChainEntry; chain: AuditChainEntry[]; segmentCount: number }> {
  const maxBytes = options.maxSegmentBytes ?? DEFAULT_MAX_SEGMENT_BYTES;
  const maxEntries = options.maxSegmentEntries ?? DEFAULT_MAX_SEGMENT_ENTRIES;

  return withStorageLock(`issue:${input.issueKey}`, async () => {
    const meta = await storage.get<IssueAuditMeta>(issueAuditMetaKey(input.issueKey));

    let totalEntries = 0;
    let segmentCount = 0;
    let lastEntryHash = GENESIS_HASH;
    let tailSegment: AuditChainEntry[] = [];
    let tailSegIndex = 0;

    if (meta && typeof meta.segmentCount === 'number' && meta.segmentCount > 0) {
      if (meta.segmentCount <= 20) {
        const fullChain = await readIssueAuditChain(storage, input.issueKey);
        const fullCheck = verifyAuditChain(fullChain);
        if (!fullCheck.valid) {
          throw new Error(
            `Cannot append to tampered audit chain for ${input.issueKey}: ${fullCheck.errors.join(' ')}`,
          );
        }
        if (fullChain.length !== meta.totalEntries) {
          throw new Error(
            `Cannot append to tampered audit chain for ${input.issueKey}: meta totalEntries=${meta.totalEntries} does not match segment length=${fullChain.length}.`,
          );
        }
        totalEntries = fullChain.length;
        segmentCount = meta.segmentCount;
        tailSegIndex = meta.segmentCount - 1;
        tailSegment = (await storage.get<AuditChainEntry[]>(
          issueAuditSegmentKey(input.issueKey, tailSegIndex),
        )) ?? [];
        lastEntryHash = fullChain[fullChain.length - 1]?.entryHash ?? GENESIS_HASH;
      } else {
        tailSegIndex = meta.segmentCount - 1;
        tailSegment = (await storage.get<AuditChainEntry[]>(
          issueAuditSegmentKey(input.issueKey, tailSegIndex),
        )) ?? [];
        if (tailSegment.length === 0) {
          throw new Error(
            `Cannot append to tampered audit chain for ${input.issueKey}: missing tail segment ${tailSegIndex}.`,
          );
        }
        const tailStartSeq = tailSegment[0].seq;
        const tailCheck = verifySegmentContinuity(
          tailSegment,
          tailStartSeq,
          tailSegment[0].prevHash,
        );
        if (!tailCheck.valid) {
          throw new Error(
            `Cannot append to tampered audit chain for ${input.issueKey}: ${tailCheck.errors.join(' ')}`,
          );
        }
        const tailLastHash = tailSegment[tailSegment.length - 1].entryHash;
        if (tailLastHash !== meta.lastEntryHash) {
          throw new Error(
            `Cannot append to tampered audit chain for ${input.issueKey}: head hash mismatch.`,
          );
        }
        totalEntries = meta.totalEntries;
        segmentCount = meta.segmentCount;
        lastEntryHash = meta.lastEntryHash;
      }
    } else {
      // Check legacy storage if present
      const legacy = await storage.get<AuditChainEntry[]>(issueAuditStorageKey(input.issueKey));
      if (Array.isArray(legacy) && legacy.length > 0) {
        const legacyCheck = verifyAuditChain(legacy);
        if (!legacyCheck.valid) {
          throw new Error(
            `Cannot append to tampered audit chain for ${input.issueKey}: ${legacyCheck.errors.join(' ')}`,
          );
        }
        totalEntries = legacy.length;
        lastEntryHash = legacy[legacy.length - 1].entryHash;
        // Migrate legacy entries into bounded segments
        let segIdx = 0;
        let currentSeg: AuditChainEntry[] = [];
        for (const item of legacy) {
          const candidate = [...currentSeg, item];
          const bytes = Buffer.byteLength(JSON.stringify(candidate), 'utf8');
          if (currentSeg.length > 0 && (candidate.length > maxEntries || bytes > maxBytes)) {
            await storage.set(issueAuditSegmentKey(input.issueKey, segIdx), currentSeg);
            segIdx += 1;
            currentSeg = [item];
          } else {
            currentSeg = candidate;
          }
        }
        if (currentSeg.length > 0) {
          await storage.set(issueAuditSegmentKey(input.issueKey, segIdx), currentSeg);
          tailSegIndex = segIdx;
          tailSegment = currentSeg;
          segmentCount = segIdx + 1;
        }
      }
    }

    const seq = totalEntries + 1;
    const prevHash = totalEntries > 0 ? lastEntryHash : GENESIS_HASH;
    const payload: AuditEntryPayload = {
      seq,
      issueKey: input.issueKey,
      transition: input.transition.slice(0, 256),
      targetStatus: input.targetStatus.slice(0, 128),
      decision: input.decision,
      policyHash: input.policyHash,
      timestamp: input.timestamp,
      approver: input.approver,
      actor: input.actor,
      failedReasons: input.failedReasons.slice(0, 20).map((r) => r.slice(0, 256)),
      overrideUsed: input.overrideUsed,
    };
    const entryHash = computeAuditEntryHash(payload, prevHash);
    const entry: AuditChainEntry = {
      ...payload,
      prevHash,
      entryHash,
    };

    const nextCandidateTail = [...tailSegment, entry];
    const candidateBytes = Buffer.byteLength(JSON.stringify(nextCandidateTail), 'utf8');
    const fitsExistingTail =
      segmentCount > 0 &&
      nextCandidateTail.length <= maxEntries &&
      candidateBytes <= maxBytes;

    let nextSegIndex: number;
    let nextSegmentCount: number;
    let nextSegPayload: AuditChainEntry[];

    if (fitsExistingTail) {
      nextSegIndex = tailSegIndex;
      nextSegmentCount = segmentCount;
      nextSegPayload = nextCandidateTail;
    } else {
      nextSegIndex = segmentCount === 0 ? 0 : tailSegIndex + 1;
      nextSegmentCount = nextSegIndex + 1;
      nextSegPayload = [entry];
    }

    await storage.set(issueAuditSegmentKey(input.issueKey, nextSegIndex), nextSegPayload);
    await storage.set<IssueAuditMeta>(issueAuditMetaKey(input.issueKey), {
      totalEntries: seq,
      segmentCount: nextSegmentCount,
      lastEntryHash: entry.entryHash,
      updatedAt: input.timestamp,
    });

    await registerIssueKeyInShard(storage, input.issueKey, maxBytes);

    const fullChain = await readIssueAuditChain(storage, input.issueKey);
    return { entry, chain: fullChain, segmentCount: nextSegmentCount };
  });
}

async function listTrackedIssueKeys(storage: ForgeStorageAdapter): Promise<string[]> {
  const keys = new Set<string>();

  for (let s = 0; s < SHARD_COUNT; s++) {
    const shardHex = s.toString(16);
    let page = 0;
    while (page < 100) {
      const pageList = await storage.get<string[]>(shardKeysStorageKey(shardHex, page));
      if (!Array.isArray(pageList) || pageList.length === 0) {
        break;
      }
      for (const k of pageList) {
        keys.add(k);
      }
      page += 1;
    }
  }

  // Also check legacy global key list if present
  const legacyKeys = await storage.get<string[]>(AUDIT_ISSUE_KEYS_STORAGE_KEY);
  if (Array.isArray(legacyKeys)) {
    for (const k of legacyKeys) {
      keys.add(k);
    }
  }

  return Array.from(keys);
}

export async function readAllIssueAuditChains(
  storage: ForgeStorageAdapter,
): Promise<{
  entries: AuditChainEntry[];
  perIssue: Record<string, { entries: AuditChainEntry[]; verification: AuditVerificationResult }>;
  allChainsValid: boolean;
}> {
  const keyList = await listTrackedIssueKeys(storage);

  const perIssue: Record<string, { entries: AuditChainEntry[]; verification: AuditVerificationResult }> = {};
  const entries: AuditChainEntry[] = [];
  let allChainsValid = true;

  for (const issueKey of keyList) {
    const chain = await readIssueAuditChain(storage, issueKey);
    const verification = verifyAuditChain(chain);
    if (!verification.valid) {
      allChainsValid = false;
    }
    perIssue[issueKey] = { entries: chain, verification };
    entries.push(...chain);
  }

  entries.sort((a, b) => a.timestamp.localeCompare(b.timestamp) || a.seq - b.seq);
  return { entries, perIssue, allChainsValid };
}

const FORMULA_INJECTION_RE = /^(?:[\t\r\n]| *[=+\-@])/;

/**
 * Sanitizes a single CSV cell against OWASP CSV/Formula Injection (=, +, -, @, tab, CR, leading space + trigger)
 * and formats according to RFC 4180.
 */
export function sanitizeCsvCell(value: unknown): string {
  let str: string;
  if (value === null || value === undefined) {
    str = '';
  } else if (Array.isArray(value)) {
    str = value.map((v) => String(v)).join('; ');
  } else {
    str = String(value);
  }

  if (FORMULA_INJECTION_RE.test(str)) {
    str = `'${str}`;
  }

  if (/[",\r\n]/.test(str) || str.startsWith("'")) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportSoc2Csv(entries: AuditChainEntry[]): string {
  const headers = [
    'seq',
    'issueKey',
    'transition',
    'targetStatus',
    'decision',
    'policyHash',
    'timestamp',
    'approver',
    'actor',
    'overrideUsed',
    'failedReasons',
    'prevHash',
    'entryHash',
  ];

  const rows = [headers.join(',')];
  for (const entry of entries) {
    rows.push(
      [
        entry.seq,
        entry.issueKey,
        entry.transition,
        entry.targetStatus,
        entry.decision,
        entry.policyHash,
        entry.timestamp,
        entry.approver ?? '',
        entry.actor ?? '',
        entry.overrideUsed,
        entry.failedReasons.join('; '),
        entry.prevHash,
        entry.entryHash,
      ]
        .map(sanitizeCsvCell)
        .join(','),
    );
  }
  return rows.join('\n');
}

export function exportSoc2Json(entries: AuditChainEntry[]): string {
  const verification = verifyAuditChain(entries);
  return JSON.stringify(
    {
      schema: 'releasegate.soc2.audit.v1',
      exportedAt: new Date().toISOString(),
      entryCount: entries.length,
      chainIntegrity: verification,
      entries,
    },
    null,
    2,
  );
}
