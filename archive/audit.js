import { opendir, realpath } from 'node:fs/promises';
import path from 'node:path';
import { readCase, validateCaseId } from './vault.js';
import { assess } from '../review/assessment.js';
import { readEnvelopeRecord, WORKORDER_DIR } from '../workorder/records.js';

const MAX_SCAN = 512;

function keyOf(name) {
  if (!name.endsWith('.json')) return null;
  const id = name.slice(0, -5);
  try {
    validateCaseId(id);
    return id;
  } catch {
    return null;
  }
}

async function scan(root) {
  const found = [];
  const other = [];
  const workorderDirs = [];
  let scanned = 0;
  for await (const item of await opendir(root)) {
    scanned++;
    if (scanned > MAX_SCAN) throw new Error('archive directory exceeds the audit scan limit');
    const id = keyOf(item.name);
    if (item.name.startsWith('.stage-')) continue;
    if (item.name === WORKORDER_DIR && item.isDirectory()) {
      workorderDirs.push(item.name);
      continue;
    }
    if (id === null || !item.isFile()) {
      other.push({ name: item.name, state: item.isSymbolicLink() ? 'link' : 'unexpected-entry' });
    } else {
      found.push(id);
    }
  }
  found.sort();
  other.sort((left, right) => left.name < right.name ? -1 : Number(left.name > right.name));
  return { found, other, workorderDirs };
}

function errorState(error) {
  if (error.code === 'ENOENT') return 'removed-during-audit';
  if (error.code === 'EACCES' || error.code === 'EPERM') return 'inaccessible';
  return 'unreadable-evidence';
}

async function auditCase(root, id) {
  try {
    const entry = await readCase(root, id);
    const assessment = assess(entry.capture);
    return {
      id,
      state: 'verified-envelope',
      digest: entry.digest,
      profile: entry.capture.profile,
      session: assessment.session.state,
      disposition: assessment.disposition,
      observedSteps: assessment.observedSteps,
    };
  } catch (error) {
    return {
      id,
      state: errorState(error),
      detail: error.message,
    };
  }
}

function rollup(rows, other) {
  const totals = { verified: 0, flagged: other.length, service: 0, repeat: 0, clear: 0 };
  for (const row of rows) {
    if (row.state !== 'verified-envelope') {
      totals.flagged++;
      continue;
    }
    totals.verified++;
    if (row.disposition === 'service-required') totals.service++;
    else if (row.disposition === 'repeat-capture') totals.repeat++;
    else if (row.disposition === 'reference-confirmed') totals.clear++;
    else totals.flagged++;
  }
  return totals;
}

async function auditWorkOrders(root) {
  const directory = path.join(root, WORKORDER_DIR, 'tickets');
  let entries;
  try {
    entries = await opendir(directory);
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw error;
  }
  const rows = [];
  for await (const item of entries) {
    if (!item.isFile() || !item.name.endsWith('.json') || item.name.startsWith('.stage-')) continue;
    const ticket = item.name.slice(0, -5);
    try {
      const envelope = await readEnvelopeRecord(path.join(directory, item.name));
      const body = envelope.body;
      if (body?.kind !== 'pulse-ticket-ledger' || body.ticket !== ticket) {
        throw new Error('ledger identity mismatch');
      }
      rows.push({
        ticket,
        state: 'verified-ledger',
        digest: envelope.digest,
        versions: body.versions.length,
        signoffs: body.signoffs.length,
        checks: body.checks.length,
      });
    } catch (error) {
      rows.push({ ticket, state: 'unreadable-ledger', detail: error.message });
    }
  }
  rows.sort((left, right) => left.ticket < right.ticket ? -1 : Number(left.ticket > right.ticket));
  return rows;
}

export async function auditArchive(directory) {
  const root = await realpath(directory);
  const { found, other, workorderDirs } = await scan(root);
  const cases = [];
  for (const id of found) cases.push(await auditCase(root, id));
  const workorders = workorderDirs.length ? await auditWorkOrders(root) : [];
  return {
    version: 1,
    cases,
    other,
    workorders,
    totals: rollup(cases, other),
  };
}

