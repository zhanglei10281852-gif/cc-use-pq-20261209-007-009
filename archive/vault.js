import { constants } from 'node:fs';
import { link, mkdir, open, realpath, rm } from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { createCatalog, MAX_IMAGES, sha256 } from '../images/catalog.js';
import { MAX_IMAGE_BYTES } from '../images/elf.js';
import { MAX_STDOUT, MAX_STDERR } from '../acquisition/protocol.js';
import { profiles } from '../acquisition/capture.js';

const CASE_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const SIGNAL = /^SIG[A-Z0-9]{1,12}$/;
const FILE_LIMIT = 24 * 1024 * 1024;
const HEX = /^[a-f0-9]{64}$/;

export function validateCaseId(id) {
  if (typeof id !== 'string' || !CASE_ID.test(id)) throw new Error('invalid maintenance case ID');
}
 
function encodeBytes(bytes, limit, label) {
  if (!Buffer.isBuffer(bytes) || bytes.length > limit) throw new Error('invalid ' + label + ' bytes');
  return bytes.toString('base64');
}

function decodeBytes(value, limit, label) {
  if (typeof value !== 'string' || value.length > Math.ceil(limit / 3) * 4) {
    throw new Error('invalid ' + label + ' encoding');
  }
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length > limit || bytes.toString('base64') !== value) {
    throw new Error('invalid ' + label + ' byte range or padding');
  }
  return bytes;
}

function verifyCapture(capture) {
  if (!capture || capture.schema !== 1 || !profiles.includes(capture.profile) ||
      typeof capture.startedAt !== 'string' || !Number.isFinite(Date.parse(capture.startedAt)) ||
      new Date(capture.startedAt).toISOString() !== capture.startedAt ||
      !Number.isSafeInteger(capture.durationMs) || capture.durationMs < 0) {
    throw new Error('invalid capture header');
  }
  const exit = capture.exit;
  if (!exit || !Number.isInteger(exit.pid) || exit.pid < 1 || exit.pid > 2147483647) {
    throw new Error('invalid process identity');
  }
  if (exit.code === null) {
    if (typeof exit.signal !== 'string' || !SIGNAL.test(exit.signal)) {
      throw new Error('signal-terminated capture is missing a signal');
    }
  } else if (!Number.isInteger(exit.code) || exit.code < 0 || exit.code > 255 || exit.signal !== null) {
    throw new Error('invalid normal process exit');
  }
  if (exit.issue !== null && !['timeout', 'stdout-limit', 'stderr-limit',
    'stderr-read-error', 'stdout-read-error'].includes(exit.issue)) {
    throw new Error('invalid supervised capture status');
  }
  createCatalog(capture.images);
}

function capturePayload(capture) {
  verifyCapture(capture);
  return {
    schema: capture.schema,
    profile: capture.profile,
    startedAt: capture.startedAt,
    durationMs: capture.durationMs,
    exit: { code: capture.exit.code, pid: capture.exit.pid, signal: capture.exit.signal, issue: capture.exit.issue },
    stdout: encodeBytes(capture.stdout, MAX_STDOUT, 'stdout'),
    stderr: encodeBytes(capture.stderr, MAX_STDERR, 'stderr'),
    images: capture.images.map(image => ({
      name: image.name,
      filename: image.filename,
      device: image.device,
      inode: image.inode,
      sha256: image.sha256,
      buildId: image.buildId,
      bytes: encodeBytes(image.bytes, MAX_IMAGE_BYTES, 'image'),
    })),
  };
}

function restoreCapture(payload) {
  if (!payload || !Array.isArray(payload.images) || payload.images.length > MAX_IMAGES ||
      payload.images.some(image => !image || typeof image !== 'object')) {
    throw new Error('invalid capture inventory');
  }
  const capture = {
    ...payload,
    stdout: decodeBytes(payload.stdout, MAX_STDOUT, 'stdout'),
    stderr: decodeBytes(payload.stderr, MAX_STDERR, 'stderr'),
    images: payload.images.map(image => ({
      ...image,
      bytes: decodeBytes(image.bytes, MAX_IMAGE_BYTES, 'image'),
    })),
  };
  verifyCapture(capture);
  return capture;
}

function envelopeFor(id, capture) {
  const body = { version: 1, caseId: id, capture: capturePayload(capture) };
  const digest = sha256(JSON.stringify(body));
  return { body, digest, bytes: Buffer.from(JSON.stringify({ body, digest }) + '\n') };
}

async function syncDirectory(directory) {
  const handle = await open(directory, constants.O_RDONLY | constants.O_DIRECTORY);
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function readEnvelope(filename) {
  const file = await open(filename, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stats = await file.stat();
    if (!stats.isFile() || stats.size === 0 || stats.size > FILE_LIMIT) {
      throw new Error('archive file exceeds the evidence profile');
    }
    const data = Buffer.alloc(stats.size + 1);
    let used = 0;
    while (used < data.length) {
      const { bytesRead } = await file.read(data, used, data.length - used, used);
      if (!bytesRead) break;
      used += bytesRead;
    }
    if (used !== stats.size) throw new Error('archive length changed during retrieval');
    try {
      return JSON.parse(data.toString('utf8', 0, used));
    } catch {
      throw new Error('archive is not a valid evidence envelope');
    }
  } finally {
    await file.close();
  }
}

export async function readCase(directory, id) {
  validateCaseId(id);
  const root = await realpath(directory);
  const filename = path.join(root, id + '.json');
  const envelope = await readEnvelope(filename);
  const body = envelope?.body;
  const digest = envelope?.digest;
  if (!body || body.version !== 1 || body.caseId !== id || typeof digest !== 'string' ||
      !HEX.test(digest) || sha256(JSON.stringify(body)) !== digest) {
    throw new Error('archive identity or integrity check failed');
  }
  return { caseId: id, digest, capture: restoreCapture(body.capture) };
}

async function checkExisting(root, id, expected) {
  let existing;
  try {
    existing = await readCase(root, id);
  } catch (error) {
    throw new Error('existing case cannot be verified; original was kept', { cause: error });
  }
  if (existing.digest !== expected) throw new Error('case ID already contains different evidence');
}

export async function sealCase(directory, id, capture) {
  validateCaseId(id);
  const { bytes, digest } = envelopeFor(id, capture);
  if (bytes.length > FILE_LIMIT) throw new Error('archive file exceeds the evidence profile');
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const root = await realpath(directory);
  const destination = path.join(root, id + '.json');
  const staging = path.join(root, '.stage-' + randomUUID());
  const file = await open(staging, 'wx', 0o600);
  try {
    try {
      await file.writeFile(bytes);
      await file.sync();
    } finally {
      await file.close();
    }
    try {
      await link(staging, destination);
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      await checkExisting(root, id, digest);
    }
    await syncDirectory(root);
    return { caseId: id, digest };
  } finally {
    await rm(staging, { force: true });
  }
}

