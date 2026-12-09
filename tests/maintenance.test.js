import assert from 'node:assert/strict';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { captureBench } from '../acquisition/capture.js';
import { sealCase } from '../archive/vault.js';
import { main } from '../bin/pulse-bench.js';
import { parseWorklist } from '../review/worklist.js';

async function directoryFor(context) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'bench-maintenance-'));
  context.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

async function request(...args) {
  let output = '';
  await main(args, value => { output += value; });
  return JSON.parse(output);
}

test('code windows identify the alternate probe independently of its address and the return gauge', async context => {
  const directory = await directoryFor(context);
  await sealCase(directory, 'swap', await captureBench('mixed'));
  const parts = await request('windows', directory, 'swap', 'probe');
  const gauge = await request('windows', directory, 'swap', 'reference');
  const [first, second, third] = parts.windows;
  assert.equal(first.identity.name, 'reference.so');
  assert.equal(second.identity.name, 'offset.so');
  assert.equal(third.identity.name, 'reference.so');
  assert.equal(first.window.fingerprint, third.window.fingerprint);
  assert.notEqual(first.window.fingerprint, second.window.fingerprint);
  assert.equal(new Set(gauge.windows.map(item => item.window.fingerprint)).size, 1);
  for (const row of parts.windows) {
    assert.equal(row.window.hex.length, row.window.size * 2);
    assert.ok(row.window.anchorIndex < row.window.size);
  }
});

test('comparison reports return to the original code and handles lost coverage separately', async context => {
  const directory = await directoryFor(context);
  for (const profile of ['reference', 'mixed', 'interrupted']) {
    await sealCase(directory, profile, await captureBench(profile));
  }
  const mixed = await request('compare', directory, 'reference', 'mixed');
  const cut = await request('compare', directory, 'reference', 'interrupted');
  assert.deepEqual(mixed.rows.map(step => step.code.image), ['same-file', 'different-file', 'same-file']);
  assert.equal(mixed.rows[1].gauge.difference, 4);
  assert.equal(mixed.result.state, 'change-observed');
  assert.equal(cut.result.state, 'inconclusive');
  assert.equal(cut.result.counts.lackingProof, 2);
  assert.equal(cut.rows[1].gauge, null);
  assert.equal(cut.rows[1].code.entryBytes, 'unknown');
  await assert.rejects(request('compare', directory, 'reference', 'reference'), /independently recorded/);
});

test('worklist preserves a usable decision for later orders when an earlier record is absent', async context => {
  const directory = await directoryFor(context);
  const file = path.join(directory, 'worklist.txt');
  await sealCase(directory, 'clean', await captureBench('reference'));
  await sealCase(directory, 'swapped', await captureBench('mixed'));
  await writeFile(file, JSON.stringify({ version: 1, orders: [
    { ticket: 'MAINT-1', reference: 'clean', candidate: 'not-yet' },
    { ticket: 'MAINT-2', reference: 'clean', candidate: 'swapped' },
  ] }));
  const report = await request('worklist', directory, file);
  assert.deepEqual(report.tickets.map(item => item.ticket), ['MAINT-1', 'MAINT-2']);
  assert.deepEqual(report.totals, { 'gather-records': 1, 'review-change': 1 });
  assert.equal(report.tickets[0].candidate.state, 'missing');
  assert.equal(report.tickets[1].candidate.disposition, 'service-required');
  assert.equal(report.tickets[0].reference.digest, report.tickets[1].reference.digest);
});

test('worklist rejects duplicate tickets before any cabinet access', () => {
  const order = { ticket: 'MAINT-1', reference: 'clean', candidate: 'candidate' };
  const raw = data => Buffer.from(JSON.stringify({ version: 1, orders: data }));
  assert.throws(() => parseWorklist(raw([order, { ...order, candidate: 'other' }])), /ticket repeated/);
  assert.throws(() => parseWorklist(raw([{ ...order, reference: '../escape' }])), /invalid maintenance case/);
  assert.throws(() => parseWorklist(raw([{ ...order, candidate: 'clean' }])), /independently recorded/);
  assert.throws(() => parseWorklist(raw([])), /count outside/);
});

test('cabinet audit exposes corrupted records alongside good cases without opening links', async context => {
  const directory = await directoryFor(context);
  await sealCase(directory, 'z-repeat', await captureBench('interrupted'));
  await sealCase(directory, 'a-clean', await captureBench('reference'));
  await writeFile(path.join(directory, 'b-damaged.json'), '{}');
  await symlink(path.join(directory, 'a-clean.json'), path.join(directory, 'c-alias.json'));
  const audit = await request('audit', directory);
  assert.deepEqual(audit.cases.map(item => item.id), ['a-clean', 'b-damaged', 'z-repeat']);
  assert.deepEqual(audit.other, [{ name: 'c-alias.json', state: 'link' }]);
  assert.equal(audit.cases[0].session, 'sealed');
  assert.equal(audit.cases[1].state, 'unreadable-evidence');
  assert.equal(audit.cases[2].observedSteps, 1);
  assert.deepEqual(audit.totals, { verified: 2, flagged: 2, service: 0, repeat: 1, clear: 1 });
});

