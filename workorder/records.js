// Persistence primitives for the work-order sign-off cabinet.
//
// Layout inside an existing evidence archive root:
//   <root>/<case-id>.json                 existing write-once case envelopes
//   <root>/workorders/tickets/<TICKET>.json   mutable ticket ledger (locked RMW)
//   <root>/workorders/signoffs/<SIGN-ID>.json  immutable sign-off certificates
//   <root>/workorders/checks/<CHK-ID>.json     immutable independent checks
//   <root>/workorders/locks/<TICKET>.lock     cross-process mutex files
//
// Every record is a `{ body, digest }` envelope whose digest is sha256 over
// the canonical JSON of the body. Immutable certificates are committed with a
// staging file + hard link (O_EXCL semantics on the final name), the same
// write-once discipline as the case vault. The ticket ledger is rewritten
// atomically under a per-ticket lock.

import { constants } from 'node:fs';
import { open, mkdir, link, rm, rename, stat, realpath } from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { sha256 } from '../images/catalog.js';

export const WORKORDER_DIR = 'workorders';
export const TICKET_ID = /^[A-Z][A-Z0-9-]{1,29}$/;
export const SIGN_ID = /^SIGN-[A-F0-9]{16}$/;
export const CHECK_ID = /^CHK-[A-F0-9]{16}$/;
const HEX64 = /^[a-f0-9]{64}$/;
const RECORD_FILE_LIMIT = 8 * 1024 * 1024;
const LOCK_TIMEOUT_MS = 20_000;
const LOCK_STALE_MS = 30_000;

export function validateTicketId(ticket) {
  if (typeof ticket !== 'string' || !TICKET_ID.test(ticket)) {
    throw new Error('invalid work order ticket ID (use an uppercase ticket such as WO-009)');
  }
  return ticket;
}

export function validateSignId(id) {
  if (typeof id !== 'string' || !SIGN_ID.test(id)) throw new Error('invalid sign-off identifier');
  return id;
}

export function validateCheckId(id) {
  if (typeof id !== 'string' || !CHECK_ID.test(id)) throw new Error('invalid verification identifier');
  return id;
}

// Deterministic JSON with sorted object keys, used for content binding
// digests so equivalent conclusions hash identically regardless of key order.
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map(key => JSON.stringify(key) + ':' + canonicalJson(value[key])).join(',') + '}';
}

export function contentDigest(value) {
  return sha256(canonicalJson(value));
}

export function deriveSignId(ticket, caseDigest) {
  if (!HEX64.test(caseDigest)) throw new Error('cannot derive sign identifier without a case digest');
  return 'SIGN-' + sha256('pulse-signoff-v1\n' + ticket + '\n' + caseDigest + '\n').slice(0, 16).toUpperCase();
}

export function deriveCheckId(ticket, caseDigest, reviewer) {
  if (!HEX64.test(caseDigest)) throw new Error('cannot derive check identifier without a case digest');
  const actor = String(reviewer).trim();
  return 'CHK-' + sha256('pulse-check-v1\n' + ticket + '\n' + caseDigest + '\n' + actor + '\n').slice(0, 16).toUpperCase();
}

export async function workOrderRoot(archiveDirectory) {
  const root = await realpath(archiveDirectory);
  return path.join(root, WORKORDER_DIR);
}

export function ticketLedgerFile(workRoot, ticket) {
  return path.join(workRoot, 'tickets', ticket + '.json');
}
export function signoffFile(workRoot, signId) {
  return path.join(workRoot, 'signoffs', signId + '.json');
}
export function checkFile(workRoot, checkId) {
  return path.join(workRoot, 'checks', checkId + '.json');
}
function lockFile(workRoot, ticket) {
  return path.join(workRoot, 'locks', ticket + '.lock');
}

export function sealEnvelope(body) {
  const digest = sha256(JSON.stringify(body));
  return { body, digest, bytes: Buffer.from(JSON.stringify({ body, digest }) + '\n') };
}

async function readBoundedFile(filename, limit) {
  const file = await open(filename, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stats = await file.stat();
    if (!stats.isFile() || stats.size === 0 || stats.size > limit) {
      throw new Error('record file exceeds the work-order evidence profile');
    }
    const data = Buffer.alloc(stats.size + 1);
    let used = 0;
    while (used < data.length) {
      const { bytesRead } = await file.read(data, used, data.length - used, used);
      if (!bytesRead) break;
      used += bytesRead;
    }
    if (used !== stats.size) throw new Error('record length changed during retrieval');
    return data.toString('utf8', 0, used);
  } finally {
    await file.close();
  }
}

export async function readEnvelopeRecord(filename, { limit = RECORD_FILE_LIMIT } = {}) {
  const text = await readBoundedFile(filename, limit);
  let envelope;
  try {
    envelope = JSON.parse(text);
  } catch {
    throw new Error('work-order record is not a valid evidence envelope');
  }
  const { body, digest } = envelope ?? {};
  if (!body || typeof digest !== 'string' || !HEX64.test(digest) ||
      sha256(JSON.stringify(body)) !== digest) {
    throw new Error('work-order record integrity check failed');
  }
  return envelope;
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

// Atomic per-ticket mutex. The lock is an O_EXCL-created file; a stale lock
// older than LOCK_STALE_MS is reclaimed so a killed process cannot wedge the
// cabinet forever.
export async function withTicketLock(workRoot, ticket, operation) {
  validateTicketId(ticket);
  const locks = path.join(workRoot, 'locks');
  await mkdir(locks, { recursive: true, mode: 0o700 });
  const lockPath = lockFile(workRoot, ticket);
  const token = randomUUID();
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  let handle = null;
  for (;;) {
    try {
      handle = await open(lockPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
      break;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      try {
        const stats = await stat(lockPath);
        if (Date.now() - stats.mtimeMs > LOCK_STALE_MS) {
          await rm(lockPath, { force: true });
          continue;
        }
      } catch {
        // lock vanished concurrently; retry creation
      }
      if (Date.now() > deadline) {
        throw new Error(`work order ${ticket} is busy with another concurrent operation; retry the request`);
      }
      await sleep(20 + Math.random() * 30);
    }
  }
  try {
    await handle.writeFile(JSON.stringify({ token, pid: process.pid, at: new Date().toISOString() }));
    await handle.sync();
    await handle.close();
    handle = null;
    return await operation();
  } finally {
    if (handle) await handle.close().catch(() => {});
    await rm(lockPath, { force: true });
  }
}

async function syncDirectory(directory) {
  const handle = await open(directory, constants.O_RDONLY | constants.O_DIRECTORY);
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

// Write an immutable certificate/check record. Returns { created, envelope }.
// A concurrent writer that committed the same content-addressed id first wins;
// the caller reads the existing record and treats the operation as idempotent.
export async function putImmutableRecord(directory, id, body) {
  if (!/^(SIGN|CHK)-[A-F0-9]{16}$/.test(id)) throw new Error('invalid immutable record identifier');
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const destination = path.join(directory, id + '.json');
  const envelope = sealEnvelope(body);
  const staging = path.join(directory, '.stage-' + randomUUID());
  const file = await open(staging, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
  try {
    await file.writeFile(envelope.bytes);
    await file.sync();
  } finally {
    await file.close();
  }
  let created = true;
  try {
    await link(staging, destination);
  } catch (error) {
    await rm(staging, { force: true });
    if (error.code !== 'EEXIST') throw error;
    created = false;
    return { created, envelope: null, destination };
  }
  await syncDirectory(directory);
  await rm(staging, { force: true });
  return { created, envelope, destination };
}

// Atomic replace for the mutable ticket ledger (caller already holds the lock).
export async function writeLedgerAtomic(workRoot, ledger) {
  const directory = path.join(workRoot, 'tickets');
  await mkdir(directory, { recursive: true, mode: 0o700 });
  ledger.updatedAt = new Date().toISOString();
  const envelope = sealEnvelope(ledger);
  const destination = ticketLedgerFile(workRoot, ledger.ticket);
  const staging = path.join(directory, '.stage-' + randomUUID());
  const file = await open(staging, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
  try {
    await file.writeFile(envelope.bytes);
    await file.sync();
  } finally {
    await file.close();
  }
  await rename(staging, destination);
  await syncDirectory(directory);
}
