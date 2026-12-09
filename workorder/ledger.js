// Ticket ledger: the mutable per-work-order index of evidence versions,
// sign-off references and independent-check references. The authoritative
// evidence itself stays in the write-once case envelopes (<case-id>.json).

import path from 'node:path';
import { readCase, validateCaseId } from '../archive/vault.js';
import { assess } from '../review/assessment.js';
import {
  workOrderRoot, ticketLedgerFile, readEnvelopeRecord, writeLedgerAtomic,
  withTicketLock, validateTicketId,
} from './records.js';

export const SLOTS = Object.freeze(['original', 'candidate', 'other']);
export const KINDS = Object.freeze(['release', 'attempt']);

const ISO = () => new Date().toISOString();

export function freshLedger(ticket, { operator = null, title = null } = {}) {
  return {
    kind: 'pulse-ticket-ledger',
    schema: 1,
    version: 1,
    ticket,
    title: typeof title === 'string' && title.trim() ? title.trim() : null,
    createdAt: ISO(),
    createdBy: operator,
    updatedAt: ISO(),
    versions: [],
    signoffs: [],
    checks: [],
  };
}

export async function loadTicketLedger(workRootOrDirectory, ticket) {
  const ticketId = validateTicketId(ticket);
  // Accept either the workorders root or the archive root.
  const workRoot = path.basename(workRootOrDirectory) === 'workorders'
    ? workRootOrDirectory
    : await workOrderRoot(workRootOrDirectory);
  const filename = ticketLedgerFile(workRoot, ticketId);
  let envelope;
  try {
    envelope = await readEnvelopeRecord(filename);
  } catch (error) {
    if (error.code === 'ENOENT' || /no such file/i.test(error.message)) {
      throw new Error(`work order ${ticketId} is not registered in the cabinet; run "ticket init" first`);
    }
    throw error;
  }
  const body = envelope.body;
  if (!body || body.kind !== 'pulse-ticket-ledger' || body.schema !== 1 ||
      body.version !== 1 || body.ticket !== ticketId ||
      !Array.isArray(body.versions) || !Array.isArray(body.signoffs) || !Array.isArray(body.checks)) {
    throw new Error(`work order ledger identity or shape failed for ${ticketId}`);
  }
  return body;
}

export async function initTicket(archiveDirectory, ticket, { operator = null, title = null } = {}) {
  const ticketId = validateTicketId(ticket);
  const workRoot = await workOrderRoot(archiveDirectory);
  return withTicketLock(workRoot, ticketId, async () => {
    let ledger = null;
    try {
      ledger = await loadTicketLedger(workRoot, ticketId);
    } catch (error) {
      if (!/not registered/.test(error.message)) throw error;
    }
    if (ledger) {
      if (title && !ledger.title) ledger.title = title.trim();
      await writeLedgerAtomic(workRoot, ledger);
      return { ledger, created: false };
    }
    ledger = freshLedger(ticketId, { operator, title });
    await writeLedgerAtomic(workRoot, ledger);
    return { ledger, created: true };
  });
}

// Recompute the structured conclusion and gap list for one sealed case. This is
// the same assessment pipeline used by `review`, so sign-off and inspection
// always reason over the actual archived bytes and protocol trace.
export function analyzeEntry(entry) {
  const report = assess(entry.capture);
  const gaps = [];
  if (report.session.state === 'invalid') {
    gaps.push({
      code: 'session-invalid', severity: 'blocker',
      message: '案卷记录无效: ' + report.session.reason,
    });
  } else if (report.session.state === 'partial') {
    gaps.push({
      code: 'capture-incomplete', severity: 'blocker',
      message: `采证未闭合: ${report.session.reason}（仅闭合 ${report.observedSteps}/${report.scheduledSteps} 个步骤）`,
      observedSteps: report.observedSteps, scheduledSteps: report.scheduledSteps,
    });
  }
  for (const step of report.steps) {
    for (const issue of step.issues) {
      gaps.push({
        code: 'step-attribution',
        severity: step.proof === 'unresolved' ? 'major' : 'minor',
        step: step.name,
        issue,
        message: `${step.name}: ${issue}`,
      });
    }
  }
  const admissible = report.session.state === 'sealed' && report.counts.unresolved === 0;
  if (!admissible && !gaps.some(gap => gap.severity === 'blocker')) {
    gaps.push({
      code: 'attribution-gap', severity: 'major',
      message: '存在未能归属到已归档工件的观测，不能作为签核放行依据',
    });
  }
  return { report, gaps, admissible, disposition: report.disposition, sessionState: report.session.state };
}

export async function attachVersion(archiveDirectory, ticket, caseId, {
  slot = 'other', kind = 'release', label = null, operator = null,
} = {}) {
  const ticketId = validateTicketId(ticket);
  validateCaseId(caseId);
  if (!SLOTS.includes(slot)) throw new Error('slot must be one of: ' + SLOTS.join(', '));
  if (!KINDS.includes(kind)) throw new Error('kind must be one of: ' + KINDS.join(', '));
  const entry = await readCase(archiveDirectory, caseId);
  const analysis = analyzeEntry(entry);
  const workRoot = await workOrderRoot(archiveDirectory);
  return withTicketLock(workRoot, ticketId, async () => {
    const ledger = await loadTicketLedger(workRoot, ticketId);
    const existing = ledger.versions.find(version => version.caseId === caseId);
    if (existing) {
      if (existing.digest !== entry.digest) {
        throw new Error(`case ${caseId} is already attached to ${ticketId} under a different evidence digest`);
      }
      return { ledger, version: existing, attached: false, analysis };
    }
    const version = {
      seq: ledger.versions.length + 1,
      slot,
      kind,
      label: typeof label === 'string' && label.trim() ? label.trim() : null,
      caseId,
      digest: entry.digest,
      attachedAt: ISO(),
      attachedBy: operator ?? null,
    };
    ledger.versions.push(version);
    await writeLedgerAtomic(workRoot, ledger);
    return { ledger, version, attached: true, analysis };
  });
}

// Locked read-modify-write helper used by sign/verify to append references.
export async function mutateTicketLedger(archiveDirectory, ticket, mutate) {
  const ticketId = validateTicketId(ticket);
  const workRoot = await workOrderRoot(archiveDirectory);
  let result;
  await withTicketLock(workRoot, ticketId, async () => {
    const ledger = await loadTicketLedger(workRoot, ticketId);
    result = await mutate(ledger, workRoot);
    await writeLedgerAtomic(workRoot, ledger);
  });
  const ledger = await loadTicketLedger(workRoot, ticketId);
  return { ledger, result, workRoot };
}
