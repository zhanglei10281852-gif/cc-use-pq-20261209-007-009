import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { TextDecoder } from 'node:util';
import { readCase, validateCaseId } from '../archive/vault.js';
import { assess } from './assessment.js';
import { compareCases, independentlyRecorded } from './comparison.js';

const BYTES_LIMIT = 24 * 1024;
const ITEM_LIMIT = 20;
const TICKET = /^[A-Z][A-Z0-9-]{1,29}$/;

function validTicket(value) {
  return typeof value === 'string' && TICKET.test(value);
}

function parseItem(item) {
  if (!item || typeof item !== 'object' || !validTicket(item.ticket)) {
    throw new Error('work order requires a unique ticket name');
  }
  const { ticket, reference, candidate } = item;
  validateCaseId(reference);
  validateCaseId(candidate);
  if (reference === candidate) throw new Error('work order pairs must name independently recorded cases');
  return { ticket, reference, candidate };
}

export function parseWorklist(bytes) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > BYTES_LIMIT) {
    throw new Error('worklist size outside the maintenance profile');
  }
  let value;
  try {
    const decoder = new TextDecoder('utf8', { fatal: true });
    value = JSON.parse(decoder.decode(bytes));
  } catch {
    throw new Error('worklist must contain a UTF-8 JSON document');
  }
  if (value?.version !== 1 || !Array.isArray(value.orders) ||
      !value.orders.length || value.orders.length > ITEM_LIMIT) {
    throw new Error('worklist version or work order count outside the maintenance profile');
  }
  const orders = value.orders.map(parseItem);
  const tickets = new Set();
  for (const item of orders) {
    if (tickets.has(item.ticket)) throw new Error('worklist ticket repeated: ' + item.ticket);
    tickets.add(item.ticket);
  }
  return orders;
}

export async function loadWorklist(filename) {
  const file = await open(filename, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stats = await file.stat();
    if (!stats.isFile() || stats.size < 1 || stats.size > BYTES_LIMIT) {
      throw new Error('worklist size outside the maintenance profile');
    }
    const bytes = Buffer.alloc(stats.size + 1);
    let used = 0;
    while (used < bytes.length) {
      const read = await file.read(bytes, used, bytes.length - used, used);
      if (!read.bytesRead) break;
      used += read.bytesRead;
    }
    if (used !== stats.size) throw new Error('worklist changed while reading');
    return parseWorklist(bytes.subarray(0, used));
  } finally {
    await file.close();
  }
}

function unavailable(error) {
  if (error.code === 'ENOENT') return { state: 'missing' };
  if (error.code === 'EACCES' || error.code === 'EPERM') return { state: 'inaccessible' };
  return { state: 'invalid', detail: error.message };
}

async function loadEntry(root, id) {
  try {
    const entry = await readCase(root, id);
    const report = assess(entry.capture);
    return {
      entry,
      status: {
        state: report.session.state,
        disposition: report.disposition,
        digest: entry.digest,
      },
    };
  } catch (error) {
    return { entry: null, status: unavailable(error) };
  }
}

function decide(reference, candidate) {
  if (!reference.entry || !candidate.entry) return { state: 'gather-records' };
  if (!independentlyRecorded(reference.entry, candidate.entry)) return { state: 'repeat-capture' };
  const pair = compareCases(reference.entry, candidate.entry);
  if (pair.result.state === 'invalid-case') return { state: 'quarantine', comparison: pair.result };
  if (pair.result.state === 'inconclusive') return { state: 'repeat-capture', comparison: pair.result };
  if (pair.reference.disposition !== 'reference-confirmed') {
    return { state: 'verify-reference', comparison: pair.result };
  }
  if (pair.result.state === 'change-observed' || pair.candidate.disposition !== 'reference-confirmed') {
    return { state: 'review-change', comparison: pair.result };
  }
  return { state: 'clear', comparison: pair.result };
}

export async function reviewWorklist(root, orders) {
  const results = [];
  const firstSeen = new Map();
  async function pinned(id) {
    if (!firstSeen.has(id)) {
      const record = await loadEntry(root, id);
      firstSeen.set(id, record.status.digest ?? record.status.state);
      return record;
    }
    const record = await loadEntry(root, id);
    if ((record.status.digest ?? record.status.state) !== firstSeen.get(id)) {
      return { entry: null, status: { state: 'changed-during-worklist' } };
    }
    return record;
  }

  for (const order of orders) {
    const reference = await pinned(order.reference);
    const candidate = await pinned(order.candidate);
    results.push({
      ticket: order.ticket,
      reference: { caseId: order.reference, ...reference.status },
      candidate: { caseId: order.candidate, ...candidate.status },
      decision: decide(reference, candidate),
    });
  }
  const totals = {};
  for (const item of results) {
    totals[item.decision.state] = (totals[item.decision.state] ?? 0) + 1;
  }
  return { version: 1, tickets: results, totals };
}

