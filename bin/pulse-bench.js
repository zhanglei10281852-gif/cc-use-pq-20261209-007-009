import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { captureBench, profiles } from '../acquisition/capture.js';
import { assess } from '../review/assessment.js';
import { readCase, sealCase, validateCaseId } from '../archive/vault.js';
import { observationWindows } from '../images/bytes.js';
import { compareCases } from '../review/comparison.js';
import { auditArchive } from '../archive/audit.js';
import { loadWorklist, reviewWorklist } from '../review/worklist.js';

const HELP = [
  'Pulse bench evidence',
  '  pulse-bench capture <reference|mixed|interrupted> <archive-directory> <case-id>',
  '  pulse-bench review <archive-directory> <case-id>',
  '  pulse-bench evidence <archive-directory> <case-id>',
  '  pulse-bench windows <archive-directory> <case-id> <probe|reference>',
  '  pulse-bench compare <archive-directory> <reference-case> <candidate-case>',
  '  pulse-bench worklist <archive-directory> <worklist.json>',
  '  pulse-bench audit <archive-directory>',
].join('\n');

function writeJson(write, value) {
  write(JSON.stringify(value, null, 2) + '\n');
}

function requireCount(args, count) {
  if (args.length !== count) throw new Error(HELP);
}

function overview(entry) {
  const capture = entry.capture;
  return {
    caseId: entry.caseId,
    digest: entry.digest,
    profile: capture.profile,
    startedAt: capture.startedAt,
    durationMs: capture.durationMs,
    process: capture.exit,
    stderr: capture.stderr.toString('utf8'),
    traceBytes: capture.stdout.length,
    inventory: capture.images.map(({ name, buildId, sha256 }) => ({ name, buildId, sha256 })),
  };
}

export async function main(args, write = chunk => process.stdout.write(chunk)) {
  const [command, ...values] = args;
  if (!command || command === 'help' || command === '--help') {
    requireCount(values, 0);
    write(HELP + '\n');
    return;
  }

  if (command === 'capture') {
    requireCount(values, 3);
    const [profile, directory, id] = values;
    if (!profiles.includes(profile)) throw new Error('unknown profile: ' + profile);
    validateCaseId(id);
    const capture = await captureBench(profile);
    const entry = await sealCase(directory, id, capture);
    writeJson(write, { ...entry, assessment: assess(capture) });
    return;
  }

  if (command === 'compare') {
    requireCount(values, 3);
    const [directory, reference, candidate] = values;
    const entries = await Promise.all([readCase(directory, reference), readCase(directory, candidate)]);
    writeJson(write, compareCases(...entries));
    return;
  }
  if (command === 'windows') {
    requireCount(values, 3);
    const [directory, id, role] = values;
    const entry = await readCase(directory, id);
    const report = assess(entry.capture);
    writeJson(write, {
      caseId: id,
      digest: entry.digest,
      session: report.session,
      windows: observationWindows(report, entry.capture, role),
    });
    return;
  }
  if (command === 'worklist') {
    requireCount(values, 2);
    const [directory, file] = values;
    const orders = await loadWorklist(file);
    writeJson(write, await reviewWorklist(directory, orders));
    return;
  }
  if (command === 'audit') {
    requireCount(values, 1);
    writeJson(write, await auditArchive(values[0]));
    return;
  }
  if (command !== 'review' && command !== 'evidence') throw new Error(HELP);
  requireCount(values, 2);
  const [directory, id] = values;
  const entry = await readCase(directory, id);
  if (command === 'evidence') {
    writeJson(write, overview(entry));
  } else {
    writeJson(write, {
      caseId: entry.caseId,
      digest: entry.digest,
      assessment: assess(entry.capture),
    });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    await main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(error.message + '\n');
    process.exitCode = 1;
  }
}

