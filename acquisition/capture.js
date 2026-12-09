import { spawn } from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import { constants } from 'node:fs';
import { chmod, copyFile, mkdtemp, rm } from 'node:fs/promises';
import { buildPath } from '../instrument/build.js';
import { snapshotImage } from '../images/catalog.js';
import { MAX_STDERR, MAX_STDOUT } from './protocol.js';

export const profiles = Object.freeze(['reference', 'mixed', 'interrupted']);
export const fixtureNames = Object.freeze(['pulse-bench', 'reference.so', 'offset.so']);

function boundedBuffer(limit, onOverflow) {
  const chunks = [];
  let bytes = 0;
  let overflow = false;
  return {
    append(chunk) {
      if (overflow) return;
      const allowed = Math.min(chunk.length, limit - bytes);
      if (allowed) {
        chunks.push(chunk.subarray(0, allowed));
        bytes += allowed;
      }
      if (allowed < chunk.length) {
        overflow = true;
        onOverflow();
      }
    },
    bytes() {
      return Buffer.concat(chunks, bytes);
    },
  };
}

function sameImage(left, right) {
  return left.name === right.name && left.filename === right.filename &&
    left.device === right.device && left.inode === right.inode && left.sha256 === right.sha256;
}

async function stageFixtures(directory) {
  for (const [index, name] of fixtureNames.entries()) {
    const source = path.join(buildPath, name);
    const artifact = await snapshotImage(source, name);
    if (path.basename(artifact.filename) !== name ||
        path.basename(path.dirname(artifact.filename)) !== 'build') {
      throw new Error('fixture alias outside the build location');
    }
    const target = path.join(directory, name);
    await copyFile(artifact.filename, target, constants.COPYFILE_EXCL);
    await chmod(target, index === 0 ? 0o500 : 0o400);
    const staged = await snapshotImage(target, name);
    if (staged.sha256 !== artifact.sha256) throw new Error('fixture changed during staging');
  }
}

function inventory(directory) {
  return Promise.all(fixtureNames.map(name => snapshotImage(path.join(directory, name), name)));
}

function observe(profile, images, timeoutMs) {
  const [program, reference, offset] = images;
  return new Promise((resolve, reject) => {
    const start = performance.now();
    const child = spawn(program.filename, [profile, reference.filename, offset.filename], {
      cwd: path.dirname(program.filename),
      env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C' },
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: false,
    });
    let issue = null;
    function requestStop(reason) {
      issue ??= reason;
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    }
    const out = boundedBuffer(MAX_STDOUT, () => requestStop('stdout-limit'));
    const err = boundedBuffer(MAX_STDERR, () => requestStop('stderr-limit'));
    child.stdout.on('data', chunk => out.append(chunk));
    child.stderr.on('data', chunk => err.append(chunk));
    child.stdout.on('error', () => requestStop('stdout-read-error'));
    child.stderr.on('error', () => requestStop('stderr-read-error'));
    const timeout = setTimeout(() => requestStop('timeout'), timeoutMs);
    child.once('error', error => {
      clearTimeout(timeout);
      reject(error);
    });
    child.once('close', (code, signal) => {
      clearTimeout(timeout);
      resolve({
        stdout: out.bytes(),
        stderr: err.bytes(),
        exit: { code, signal, issue, pid: child.pid },
        durationMs: Math.ceil(performance.now() - start),
      });
    });
  });
}

export async function captureBench(profile, { timeoutMs = 5000 } = {}) {
  if (!profiles.includes(profile)) throw new Error('unknown bench profile: ' + profile);
  if (process.platform !== 'linux' || process.arch !== 'x64') throw new Error('Linux x86-64 is required');
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30_000) {
    throw new Error('capture timeout must be between 1 and 30000 ms');
  }
  const directory = await mkdtemp(path.join(os.tmpdir(), 'pulse-runtime-'));
  try {
    await stageFixtures(directory);
    const before = await inventory(directory);
    const startedAt = new Date().toISOString();
    const result = await observe(profile, before, timeoutMs);
    const after = await inventory(directory);
    if (!before.every((image, index) => sameImage(image, after[index]))) {
      throw new Error('fixture inventory changed during the run; repeat the measurement with a stable build');
    }
    return {
      schema: 1,
      profile,
      startedAt,
      images: before,
      ...result,
    };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

