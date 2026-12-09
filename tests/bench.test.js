import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { captureBench } from '../acquisition/capture.js';
import { decodeCapture } from '../acquisition/protocol.js';
import { readCase, sealCase } from '../archive/vault.js';
import { sha256 } from '../images/catalog.js';
import { assess } from '../review/assessment.js';
import { projectRoot } from '../instrument/build.js';

const exec = (verb, ...args) => spawnSync(process.execPath, ['bin/pulse-bench.js', verb, ...args], {
  cwd: projectRoot,
  encoding: 'utf8',
  timeout: 10_000,
});

function response(run) {
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}

function probe(step) {
  return step.observations.find(entry => entry.role === 'probe');
}

async function archives(context) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'pulse-tests-'));
  context.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

function changeLines(capture, transform) {
  return { ...capture, stdout: Buffer.from(transform(capture.stdout.toString('utf8'))) };
}

test('real supervised mixed run connects runtime maps, ELF image and gauge deviation', async () => {
  const capture = await captureBench('mixed');
  assert.equal(capture.exit.code, 0);
  assert.equal(capture.exit.issue, null);
  assert.equal(decodeCapture(capture.stdout).pid, capture.exit.pid);
  const report = assess(capture);
  assert.equal(report.session.state, 'sealed');
  assert.equal(report.disposition, 'service-required');
  assert.equal(report.observedSteps, report.scheduledSteps);
  assert.deepEqual(report.counts, { attributed: 3, unresolved: 0, alternate: 1, offGauge: 1 });
  const [before, changed, after] = report.steps;
  assert.equal(before.hardware, 'reference-part');
  assert.equal(changed.hardware, 'alternate-part');
  assert.equal(after.hardware, 'reference-part');
  assert.equal(changed.gauge.sampled, -17);
  assert.equal(changed.gauge.expected, -21);
  assert.equal(probe(before).buildId, probe(after).buildId);
  assert.notEqual(probe(before).buildId, probe(changed).buildId);
});

test('reference classification remains stable across independent native executions', async () => {
  const [one, two] = await Promise.all([captureBench('reference'), captureBench('reference')]);
  const [first, second] = [one, two].map(assess);
  assert.notEqual(one.exit.pid, two.exit.pid);
  assert.equal(first.disposition, 'reference-confirmed');
  assert.equal(second.disposition, 'reference-confirmed');
  for (const [index, step] of first.steps.entries()) {
    const next = second.steps[index];
    assert.equal(step.gauge.sampled, next.gauge.sampled);
    assert.equal(probe(step).virtual, probe(next).virtual);
    assert.equal(probe(step).buildId, probe(next).buildId);
  }
});

test('failure after a true observation preserves only the closed prefix', async () => {
  const capture = await captureBench('interrupted');
  const report = assess(capture);
  assert.equal(capture.exit.code, 70);
  assert.match(capture.stdout.toString(), /BEGIN reload -7/);
  assert.match(capture.stderr.toString(), /before sealing/);
  assert.equal(report.session.state, 'partial');
  assert.equal(report.disposition, 'repeat-capture');
  assert.equal(report.scheduledSteps, 3);
  assert.equal(report.observedSteps, 1);
  assert.equal(report.steps[0].proof, 'attributed');
  assert.equal(report.steps[0].name, 'warmup');
});

test('proof insufficiency is not mistaken for the gauge outcome', async () => {
  const capture = await captureBench('reference');
  const modified = changeLines(capture, payload => payload.replace(/^HIT probe [a-f0-9]+$/m, 'HIT probe 0'));
  const report = assess(modified);
  assert.equal(report.session.state, 'sealed');
  assert.equal(report.disposition, 'verify-attribution');
  assert.equal(report.steps[0].gauge.state, 'matches-gauge');
  assert.equal(report.steps[0].hardware, 'unknown');
  assert.equal(report.steps[0].proof, 'unresolved');
  assert.ok(report.steps[0].issues.includes('probe:unmapped'));
  assert.equal(report.steps[1].proof, 'attributed');
});

test('accepted probe part and numeric agreement are separately enforced', async () => {
  const capture = await captureBench('mixed');
  const modified = changeLines(capture, payload => payload.replace('END reload -21 -17', 'END reload -21 -21'));
  const report = assess(modified);
  assert.equal(report.steps[1].hardware, 'alternate-part');
  assert.equal(report.steps[1].gauge.state, 'matches-gauge');
  assert.equal(report.counts.offGauge, 0);
  assert.equal(report.disposition, 'service-required');
});

test('terminal marker cannot override child identity or a non-successful exit', async () => {
  const capture = await captureBench('reference');
  const mismatched = assess({ ...capture, exit: { ...capture.exit, pid: capture.exit.pid + 1 } });
  const killed = assess({ ...capture, exit: { ...capture.exit, code: null, signal: 'SIGTERM' } });
  assert.equal(mismatched.disposition, 'evidence-invalid');
  assert.match(mismatched.session.reason, /PID/);
  assert.equal(killed.disposition, 'repeat-capture');
  assert.match(killed.session.reason, /SIGTERM/);
  assert.equal(killed.observedSteps, 3);
});

test('same-image symbol collision by role is not valid evidence for both decisions', async () => {
  const capture = await captureBench('reference');
  const duplicated = changeLines(capture, wire =>
    wire.replace(/^(HIT reference [a-f0-9]+)$/m, '$1\n$1'));
  const result = assess(duplicated);
  assert.equal(result.steps[0].proof, 'unresolved');
  assert.equal(result.steps[0].observations.length, 3);
  assert.ok(result.steps[0].issues.includes('duplicate-role:reference'));
  assert.equal(result.disposition, 'verify-attribution');
});

test('public capture, review and evidence commands return reproducible distinct views', async context => {
  const directory = await archives(context);
  const sealed = response(exec('capture', 'mixed', directory, 'bench-031'));
  const reviewed = response(exec('review', directory, 'bench-031'));
  const evidence = response(exec('evidence', directory, 'bench-031'));
  assert.deepEqual(reviewed, sealed);
  assert.equal(evidence.digest, sealed.digest);
  assert.equal(evidence.process.code, 0);
  assert.equal(evidence.inventory.length, 3);
  assert.ok(evidence.traceBytes > 100);
  assert.equal(evidence.inventory.find(item => item.name === 'offset.so').buildId,
    probe(sealed.assessment.steps[1]).buildId);
});

test('archive is write-once when two different captures compete for the same case', async context => {
  const directory = await archives(context);
  const [clean, changed] = await Promise.all([captureBench('reference'), captureBench('mixed')]);
  const results = await Promise.allSettled([
    sealCase(directory, 'collision', clean),
    sealCase(directory, 'collision', changed),
  ]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  const failure = results.find(result => result.status === 'rejected');
  assert.match(failure.reason.message, /already contains different evidence/);
  const entry = await readCase(directory, 'collision');
  const winner = results[0].status === 'fulfilled' ? clean : changed;
  assert.equal(entry.capture.profile, winner.profile);
  assert.deepEqual(assess(entry.capture), assess(winner));
  assert.deepEqual(await readdir(directory), ['collision.json']);
});

test('retrying the same bytes preserves the original digest and evidence', async context => {
  const directory = await archives(context);
  const capture = await captureBench('interrupted');
  const [first, second] = await Promise.all([
    sealCase(directory, 'retry', capture), sealCase(directory, 'retry', capture),
  ]);
  assert.deepEqual(first, second);
  const restored = await readCase(directory, 'retry');
  assert.deepEqual(restored.capture.stdout, capture.stdout);
  assert.deepEqual(restored.capture.stderr, capture.stderr);
  assert.deepEqual(restored.capture.exit, capture.exit);
  assert.equal(assess(restored.capture).disposition, 'repeat-capture');
});

test('edited archive and renamed envelopes fail integrity before any conclusion is printed', async context => {
  const directory = await archives(context);
  const capture = await captureBench('reference');
  await sealCase(directory, 'original', capture);
  const file = path.join(directory, 'original.json');
  const stored = await readFile(file, 'utf8');
  await writeFile(path.join(directory, 'misnamed.json'), stored);
  const renamed = exec('review', directory, 'misnamed');
  await writeFile(file, stored.replace('"profile":"reference"', '"profile":"mixed"'));
  const altered = exec('review', directory, 'original');
  for (const result of [renamed, altered]) {
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /identity or integrity/);
  }
});

test('rehashed envelope still validates archived image content identity', async context => {
  const directory = await archives(context);
  const capture = await captureBench('reference');
  await sealCase(directory, 'embedded', capture);
  const filename = path.join(directory, 'embedded.json');
  const envelope = JSON.parse(await readFile(filename, 'utf8'));
  envelope.body.capture.images[0].sha256 = '0'.repeat(64);
  envelope.digest = sha256(JSON.stringify(envelope.body));
  await writeFile(filename, JSON.stringify(envelope));
  await assert.rejects(readCase(directory, 'embedded'), /image digest or identifier/);
});

test('malformed evidence is not replaced and symlink destinations are never followed', async context => {
  const directory = await archives(context);
  const capture = await captureBench('reference');
  const filename = path.join(directory, 'invalid.json');
  await writeFile(filename, '{');
  await symlink(filename, path.join(directory, 'alias.json'));
  await assert.rejects(sealCase(directory, 'invalid', capture), /original was kept/);
  await assert.rejects(sealCase(directory, 'alias', capture), /original was kept/);
  await assert.rejects(readCase(directory, 'alias'), error => error.code === 'ELOOP');
  assert.equal(await readFile(filename, 'utf8'), '{');
  assert.deepEqual((await readdir(directory)).sort(), ['alias.json', 'invalid.json']);
});

test('commands reject invalid profile and escaping case names', async context => {
  const directory = await archives(context);
  const badProfile = exec('capture', '/bin/sh', directory, 'case');
  const escape = exec('review', directory, '../outside');
  assert.equal(badProfile.status, 1);
  assert.match(badProfile.stderr, /unknown profile/);
  assert.equal(escape.status, 1);
  assert.match(escape.stderr, /invalid maintenance case ID/);
  assert.deepEqual(await readdir(directory), []);
});

