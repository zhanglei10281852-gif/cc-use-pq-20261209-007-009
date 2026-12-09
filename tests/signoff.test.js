import assert from 'node:assert/strict';
import { mkdtemp, rm, readdir, readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import test, { before, after } from 'node:test';
import { captureBench } from '../acquisition/capture.js';
import { sealCase } from '../archive/vault.js';
import { auditArchive } from '../archive/audit.js';
import { main } from '../bin/pulse-bench.js';
import { runWorkOrder009 } from '../bin/workorder-009.js';
import { buildFixtures, projectRoot } from '../instrument/build.js';
import {
  initTicket, attachVersion, signVersion, verifyVersion, getSignoff, getCheck,
  buildTicketStatus, deriveSignId, deriveCheckId, resolveContext, authorize, AccessDeniedError,
} from '../workorder/index.js';

before(() => {
  buildFixtures();
});

async function cabinet(context, prefix = 'pulse-signoff-') {
  const directory = await mkdtemp(path.join(os.tmpdir(), prefix));
  context.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

async function seed(directory, id, profile = 'reference') {
  const capture = await captureBench(profile);
  await sealCase(directory, id, capture);
  return capture;
}

async function request(args, context) {
  let output = '';
  await main(args, chunk => { output += chunk; }, context);
  return JSON.parse(output);
}

function execCli(args, { env = {}, timeoutMs = 30_000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['bin/pulse-bench.js', ...args], {
      cwd: projectRoot,
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: timeoutMs,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (status, signal) => resolve({ status, signal, stdout, stderr }));
  });
}

const FORBIDDEN_KEYS = ['stdout', 'stderr', 'bytes', 'hex', 'pc', 'offset', 'virtual', 'maps', 'anchors', 'window'];
function assertRedacted(value, label) {
  const leaked = new Set();
  const walk = node => {
    if (Array.isArray(node)) return node.forEach(walk);
    if (node && typeof node === 'object') {
      for (const [key, child] of Object.entries(node)) {
        if (FORBIDDEN_KEYS.includes(key)) leaked.add(key);
        walk(child);
      }
    }
  };
  walk(value);
  assert.deepEqual([...leaked], [], `${label} leaked raw fields: ${[...leaked].join(',')}`);
  assert.ok(!/"hex"\s*:/.test(JSON.stringify(value)), `${label} has code hex`);
  assert.ok(!/"bytes"\s*:/.test(JSON.stringify(value)), `${label} has image bytes`);
}

test('work order 009 narrative covers the real switch, interleaved reads, roles and closure', async context => {
  const directory = await cabinet(context, 'pulse-wo009-test-');
  const report = await runWorkOrder009(directory, { log: () => {} });
  assert.equal(report.states.interleaved, 'partially-signed');
  assert.equal(report.states.afterReview, 'partially-signed');
  assert.equal(report.states.final, 'verified');
  assert.equal(report.decisions.original, 'reference-confirmed');
  assert.equal(report.decisions.candidate, 'service-required');
  assert.equal(report.decisions.attempt, 'repeat-capture');
  assert.equal(report.decisions.comparison, 'change-observed');
  assert.equal(report.decisions.candidateReload.image, 'offset.so');
  assert.equal(report.decisions.candidateReload.difference, 4);
  assert.equal(report.cabinetLayout.signoffs.length, 2);
  assert.ok(report.cabinetLayout.checks.length >= 3);
  // The actual case envelopes and attestation records are left on disk.
  const files = await readdir(directory);
  assert.ok(files.includes('wo009-original.json'));
  assert.ok(files.includes('wo009-candidate.json'));
  const certs = await readdir(path.join(directory, 'workorders', 'signoffs'));
  assert.equal(certs.filter(name => name.endsWith('.json')).length, 2);
  const audit = await auditArchive(directory);
  assert.equal(audit.workorders.length, 1);
  assert.equal(audit.workorders[0].state, 'verified-ledger');
  assert.equal(audit.workorders[0].signoffs, 2);
  assert.equal(audit.other.length, 0);
});

test('role context resolution accepts flags, env and programmatic context with aliases', () => {
  const fromFlags = resolveContext({ args: ['ticket', 'status', 'd', 'WO-1', '--as', 'maintainer', '--operator', 'wang'] });
  assert.equal(fromFlags.role, 'maintainer');
  assert.equal(fromFlags.operator, 'wang');
  assert.deepEqual(fromFlags.positionals, ['ticket', 'status', 'd', 'WO-1']);
  const fromEquals = resolveContext({ args: ['sign', 'd', 'WO-1', 'c', '--role=reviewer', '--user=zhou'] });
  assert.equal(fromEquals.role, 'reviewer');
  assert.equal(fromEquals.operator, 'zhou');
  const fromEnv = resolveContext({ args: ['ticket', 'status', 'd', 'WO-1'], env: { PULSE_ROLE: 'signer', PULSE_OPERATOR: 'lin' } });
  assert.equal(fromEnv.role, 'signer');
  assert.equal(fromEnv.operator, 'lin');
  const precedence = resolveContext({
    args: ['x', '--as', 'reviewer'],
    context: { role: 'maintainer', operator: 'prog' },
    env: { PULSE_ROLE: 'signer' },
  });
  assert.equal(precedence.role, 'maintainer');
  assert.equal(precedence.operator, 'prog');
  assert.equal(resolveContext({ args: [], env: {} }).role, null);
  assert.equal(resolveContext({ args: ['x', '--as', 'worker'] }).role, 'maintainer');
  assert.equal(resolveContext({ args: ['x', '--as', '查验员'] }).role, 'reviewer');
  assert.throws(() => resolveContext({ args: ['x', '--as', 'ghost'] }), /unknown role/);
  assert.throws(() => resolveContext({ args: ['x', '--bogus', '1'] }), /unknown option/);
  assert.throws(() => resolveContext({ args: ['x', '--as'] }), /requires a value/);

  assert.throws(() => authorize({ role: 'maintainer' }, 'sign:create', 'sign'), AccessDeniedError);
  assert.doesNotThrow(() => authorize({ role: null }, 'sign:create', 'sign'));
  assert.doesNotThrow(() => authorize({ role: 'signer' }, 'sign:create', 'sign'));
  assert.throws(() => authorize({ role: 'reviewer' }, 'sign:create', 'sign'), /权限不足/);
});

test('maintainer via CLI flags gets redacted status and is refused every raw or mutation entry', async context => {
  const directory = await cabinet(context);
  await seed(directory, 'clean', 'reference');
  await initTicket(directory, 'WO-010', { operator: 'setup' });
  await attachVersion(directory, 'WO-010', 'clean', { slot: 'original', operator: 'setup' });
  await signVersion(directory, 'WO-010', 'clean', { operator: 'linqian' });

  const status = await execCli(['ticket', 'status', directory, 'WO-010', '--as', 'maintainer', '--operator', 'wang']);
  assert.equal(status.status, 0, status.stderr);
  const report = JSON.parse(status.stdout);
  assert.equal(report.access.role, 'maintainer');
  assert.equal(report.state, 'signed-pending-verification');
  assertRedacted(report, 'cli maintainer status');
  assert.equal(report.versions[0].signoff.signer, 'linqian');

  // Role flag before the command is also parsed.
  const before = await execCli(['--as', 'maintainer', 'ticket', 'status', directory, 'WO-010']);
  assert.equal(before.status, 0, before.stderr);
  assert.equal(JSON.parse(before.stdout).access.role, 'maintainer');

  const deniedCommands = [
    ['review', directory, 'clean'],
    ['evidence', directory, 'clean'],
    ['windows', directory, 'clean', 'probe'],
    ['compare', directory, 'clean', 'clean'],
    ['sign-brief', directory, 'WO-010', 'clean'],
    ['sign', directory, 'WO-010', 'clean', '--operator', 'wang'],
    ['ticket', 'attach', directory, 'WO-010', 'clean', '--operator', 'wang'],
    ['verify', directory, 'WO-010', deriveSignId('WO-010', (await readCaseDigest(directory, 'clean'))), '--operator', 'wang'],
  ];
  for (const args of deniedCommands) {
    const result = await execCli([...args, '--as', 'maintainer']);
    assert.equal(result.status, 1, `expected denial for ${args[0]}; stdout=${result.stdout}`);
    assert.match(result.stderr, /permission denied|权限不足|ACCESS_DENIED/i, `denial message for ${args[0]}: ${result.stderr}`);
    assert.equal(result.stdout, '', `denied command ${args[0]} must print no JSON`);
  }

  // Environment-selected role has the same boundary.
  const envReview = await execCli(['review', directory, 'clean'], { env: { PULSE_ROLE: 'maintainer' } });
  assert.equal(envReview.status, 1);
  assert.match(envReview.stderr, /权限不足/);
  const envStatus = await execCli(['ticket', 'status', directory, 'WO-010'], { env: { PULSE_ROLE: 'maintainer', PULSE_OPERATOR: 'wang' } });
  assert.equal(envStatus.status, 0, envStatus.stderr);
  assertRedacted(JSON.parse(envStatus.stdout), 'env maintainer status');

  // Unknown role is a usage failure, not a silent trusted run.
  const badRole = await execCli(['ticket', 'status', directory, 'WO-010', '--as', 'ghost']);
  assert.equal(badRole.status, 1);
  assert.match(badRole.stderr, /unknown role/);
});

async function readCaseDigest(directory, id) {
  const { readCase } = await import('../archive/vault.js');
  return (await readCase(directory, id)).digest;
}

test('sign-off identifier is content-bound: one id never yields two conclusions', async context => {
  const directory = await cabinet(context);
  const original = await seed(directory, 'orig', 'reference');
  const candidate = await seed(directory, 'cand', 'mixed');
  await initTicket(directory, 'WO-100', { operator: 'shift-a' });
  await attachVersion(directory, 'WO-100', 'orig', { slot: 'original', operator: 'shift-a' });

  const first = await signVersion(directory, 'WO-100', 'orig', { operator: 'linqian' });
  const signId = first.signId;
  assert.equal(signId, deriveSignId('WO-100', first.signoff.digest));
  assert.match(signId, /^SIGN-[A-F0-9]{16}$/);

  // New candidate evidence arrives after the old signature.
  await attachVersion(directory, 'WO-100', 'cand', { slot: 'candidate', operator: 'shift-b' });
  const status = await buildTicketStatus(directory, 'WO-100', { role: 'maintainer' });
  assert.equal(status.state, 'partially-signed');
  const origView = status.versions.find(v => v.caseId === 'orig');
  const candView = status.versions.find(v => v.caseId === 'cand');
  assert.equal(origView.lifecycle, 'signed-awaiting-check');
  assert.equal(origView.signoff.signId, signId);
  assert.equal(candView.lifecycle, 'awaiting-signoff');
  assert.equal(candView.signoff, null);

  // Looking up the old issuance identifier still returns exactly the old
  // artifact conclusion, never the later candidate conclusion.
  const cert = await getSignoff(directory, signId);
  assert.equal(cert.body.digest, await readCaseDigest(directory, 'orig'));
  assert.equal(cert.body.caseId, 'orig');
  assert.equal(cert.body.conclusion.disposition, 'reference-confirmed');
  assert.ok(!JSON.stringify(cert).includes(await readCaseDigest(directory, 'cand')));

  // Signing the candidate mints a distinct identifier bound to its digest and
  // to the service-required conclusion.
  const second = await signVersion(directory, 'WO-100', 'cand', { operator: 'linqian' });
  assert.notEqual(second.signId, signId);
  assert.equal(second.signoff.digest, await readCaseDigest(directory, 'cand'));
  assert.equal(second.signoff.conclusion.disposition, 'service-required');
  const candidateCert = await getSignoff(directory, second.signId);
  assert.equal(candidateCert.body.conclusion.disposition, 'service-required');

  // Re-signing the same version is idempotent and returns the same certificate.
  const again = await signVersion(directory, 'WO-100', 'orig', { operator: 'another-signer' });
  assert.equal(again.signId, signId);
  assert.equal(again.created, false);
  assert.equal(again.signoff.signer, 'linqian');

  const certFiles = (await readdir(path.join(directory, 'workorders', 'signoffs'))).sort();
  assert.deepEqual(certFiles, [signId + '.json', second.signId + '.json'].sort());
});

test('new evidence arriving before any sign-off is signed as the current version; ordering is per digest', async context => {
  const directory = await cabinet(context);
  await seed(directory, 'first-cand', 'mixed');
  await seed(directory, 'first-orig', 'reference');
  await initTicket(directory, 'WO-101', { operator: 'shift-b' });
  await attachVersion(directory, 'WO-101', 'first-cand', { slot: 'candidate', operator: 'shift-b' });
  const candSign = await signVersion(directory, 'WO-101', 'first-cand', { operator: 'linqian' });
  await attachVersion(directory, 'WO-101', 'first-orig', { slot: 'original', operator: 'shift-a' });
  const origSign = await signVersion(directory, 'WO-101', 'first-orig', { operator: 'linqian' });

  assert.notEqual(candSign.signId, origSign.signId);
  const byId = new Map([
    [candSign.signId, await getSignoff(directory, candSign.signId)],
    [origSign.signId, await getSignoff(directory, origSign.signId)],
  ]);
  assert.equal(byId.get(candSign.signId).body.conclusion.disposition, 'service-required');
  assert.equal(byId.get(origSign.signId).body.conclusion.disposition, 'reference-confirmed');

  const status = await buildTicketStatus(directory, 'WO-101', { role: 'reviewer' });
  assert.equal(status.state, 'signed-pending-verification');
  assert.equal(status.maintenanceDecision.state, 'change-observed');
});

test('concurrent in-process signs for one version converge on one issuance identifier', async context => {
  const directory = await cabinet(context);
  await seed(directory, 'race', 'reference');
  await initTicket(directory, 'WO-RACE', { operator: 'setup' });
  await attachVersion(directory, 'WO-RACE', 'race', { operator: 'setup' });

  const results = await Promise.all(Array.from({ length: 10 }, () =>
    request(['sign', directory, 'WO-RACE', 'race'], { role: 'signer', operator: 'racer' })));
  const ids = new Set(results.map(result => result.signId));
  assert.deepEqual([...ids], [deriveSignId('WO-RACE', await readCaseDigest(directory, 'race'))]);
  assert.equal(results.filter(result => result.created).length, 1);
  const files = (await readdir(path.join(directory, 'workorders', 'signoffs'))).filter(name => name.endsWith('.json'));
  assert.deepEqual(files, [ids.values().next().value + '.json']);
  const envelope = JSON.parse(await readFile(path.join(directory, 'workorders', 'tickets', 'WO-RACE.json'), 'utf8'));
  assert.equal(envelope.body.signoffs.length, 1);
  assert.equal(envelope.body.versions.length, 1);
});

test('concurrent cross-process signs serialize and never duplicate the certificate', async context => {
  const directory = await cabinet(context);
  await seed(directory, 'proc-race', 'reference');
  await initTicket(directory, 'WO-PROC', { operator: 'setup' });

  const processes = await Promise.all(Array.from({ length: 6 }, (_, index) =>
    execCli(['sign', directory, 'WO-PROC', 'proc-race', '--as', 'signer', '--operator', `racer-${index}`])));
  for (const result of processes) {
    assert.equal(result.status, 0, result.stderr);
    const parsed = JSON.parse(result.stdout);
    assert.equal(parsed.signId, deriveSignId('WO-PROC', await readCaseDigest(directory, 'proc-race')));
  }
  const files = (await readdir(path.join(directory, 'workorders', 'signoffs'))).filter(name => name.endsWith('.json'));
  assert.equal(files.length, 1);
  const status = await buildTicketStatus(directory, 'WO-PROC', { role: 'maintainer' });
  assert.equal(status.counts.signed, 1);
  assertRedacted(status, 'cross-process status');
});

test('concurrent signs of two versions keep two identifiers and two conclusions', async context => {
  const directory = await cabinet(context);
  await seed(directory, 'a-orig', 'reference');
  await seed(directory, 'a-cand', 'mixed');
  await initTicket(directory, 'WO-MULTI', { operator: 'setup' });
  await attachVersion(directory, 'WO-MULTI', 'a-orig', { slot: 'original', operator: 'setup' });
  await attachVersion(directory, 'WO-MULTI', 'a-cand', { slot: 'candidate', operator: 'setup' });

  const results = await Promise.all([
    ...Array.from({ length: 4 }, () => request(['sign', directory, 'WO-MULTI', 'a-orig'], { role: 'signer', operator: 'lin' })),
    ...Array.from({ length: 4 }, () => request(['sign', directory, 'WO-MULTI', 'a-cand'], { role: 'signer', operator: 'lin' })),
  ]);
  const origId = deriveSignId('WO-MULTI', await readCaseDigest(directory, 'a-orig'));
  const candId = deriveSignId('WO-MULTI', await readCaseDigest(directory, 'a-cand'));
  assert.notEqual(origId, candId);
  for (const result of results) assert.ok([origId, candId].includes(result.signId));

  const origCert = await getSignoff(directory, origId);
  const candCert = await getSignoff(directory, candId);
  assert.equal(origCert.body.conclusion.disposition, 'reference-confirmed');
  assert.equal(candCert.body.conclusion.disposition, 'service-required');
  assert.notEqual(origCert.body.digest, candCert.body.digest);

  const status = await buildTicketStatus(directory, 'WO-MULTI', { role: 'signer' });
  assert.equal(status.state, 'signed-pending-verification');
  assert.equal(status.counts.signed, 2);
  // Privileged view carries full assessment coordinates; maintainer view does not.
  assert.ok(status.versions[0].assessment.steps[0].observations[0].pc);
  const redacted = await buildTicketStatus(directory, 'WO-MULTI', { role: 'maintainer' });
  assertRedacted(redacted, 'multi-version maintainer');
});

test('independent verification recomputes from bytes and separates confirmed, incomplete and discrepancy', async context => {
  const directory = await cabinet(context);
  await seed(directory, 'good', 'reference');
  await seed(directory, 'swapped', 'mixed');
  await seed(directory, 'broken', 'interrupted');
  await initTicket(directory, 'WO-CHECK', { operator: 'setup' });
  await attachVersion(directory, 'WO-CHECK', 'good', { slot: 'original', operator: 'setup' });
  await attachVersion(directory, 'WO-CHECK', 'swapped', { slot: 'candidate', operator: 'setup' });
  await attachVersion(directory, 'WO-CHECK', 'broken', { slot: 'other', kind: 'attempt', operator: 'setup' });
  const signed = await signVersion(directory, 'WO-CHECK', 'good', { operator: 'linqian' });

  const checkedSign = await verifyVersion(directory, 'WO-CHECK', signed.signId, { operator: 'zhoudu' });
  assert.equal(checkedSign.result, 'confirmed');
  assert.equal(checkedSign.checkId, deriveCheckId('WO-CHECK', signed.signoff.digest, 'zhoudu'));
  assert.ok(checkedSign.check.checks.every(check => check.ok || check.code === 'evidence-closure'));
  const stored = await getCheck(directory, checkedSign.checkId);
  assert.equal(stored.body.result, 'confirmed');

  const checkedCandidate = await verifyVersion(directory, 'WO-CHECK', 'swapped', { operator: 'zhoudu' });
  assert.equal(checkedCandidate.result, 'confirmed');
  assert.equal(checkedCandidate.check.finding.artifacts[1].probe.image, 'offset.so');
  assert.equal(checkedCandidate.check.finding.artifacts[1].gauge.difference, 4);

  const checkedBroken = await verifyVersion(directory, 'WO-CHECK', 'broken', { operator: 'zhoudu' });
  assert.equal(checkedBroken.result, 'incomplete');
  assert.ok(checkedBroken.check.checks.some(check => check.code === 'evidence-closure' && check.ok === false));

  // Idempotent re-check by the same reviewer returns the same record.
  const again = await verifyVersion(directory, 'WO-CHECK', signed.signId, { operator: 'zhoudu' });
  assert.equal(again.checkId, checkedSign.checkId);
  assert.equal(again.created, false);

  // Reviewer cannot sign through the library entry either.
  await assert.rejects(
    () => main(['sign', directory, 'WO-CHECK', 'swapped'], () => {}, { role: 'reviewer', operator: 'zhoudu' }),
    /权限不足/,
  );
  // Signer cannot record an independent check.
  await assert.rejects(
    () => main(['verify', directory, 'WO-CHECK', signed.signId], () => {}, { role: 'signer', operator: 'linqian' }),
    /权限不足/,
  );

  const status = await buildTicketStatus(directory, 'WO-CHECK', { role: 'maintainer' });
  const good = status.versions.find(v => v.caseId === 'good');
  const swapped = status.versions.find(v => v.caseId === 'swapped');
  const broken = status.versions.find(v => v.caseId === 'broken');
  assert.equal(good.lifecycle, 'signed-verified');
  assert.equal(swapped.lifecycle, 'awaiting-signoff');
  assert.equal(swapped.checks.length, 1);
  assert.equal(broken.lifecycle, 'evidence-gap');
  assertRedacted(status, 'check ticket status');
});

test('non-admissible captures cannot be signed and tampered attestations fail integrity', async context => {
  const directory = await cabinet(context);
  await seed(directory, 'cut', 'interrupted');
  await initTicket(directory, 'WO-GAP', { operator: 'setup' });
  await attachVersion(directory, 'WO-GAP', 'cut', { operator: 'setup' });
  const brief = await signBriefSafe(directory, 'WO-GAP', 'cut');
  assert.equal(brief.admissible, false);
  assert.ok(brief.gaps.some(gap => gap.code === 'capture-incomplete'));
  await assert.rejects(
    () => signVersion(directory, 'WO-GAP', 'cut', { operator: 'linqian' }),
    /not admissible|evidence is not admissible/,
  );

  await seed(directory, 'ok', 'reference');
  await attachVersion(directory, 'WO-GAP', 'ok', { slot: 'original', operator: 'setup' });
  const signed = await signVersion(directory, 'WO-GAP', 'ok', { operator: 'linqian' });
  const certPath = path.join(directory, 'workorders', 'signoffs', signed.signId + '.json');
  const raw = await readFile(certPath, 'utf8');
  const tampered = raw.replace('"signer":"linqian"', '"signer":"forger"');
  assert.notEqual(tampered, raw);
  await writeFile(certPath, tampered);
  await assert.rejects(() => getSignoff(directory, signed.signId), /integrity/);

  // The cabinet audit flags the damaged ledger/cert ecosystem without touching
  // the sealed case.
  const audit = await auditArchive(directory);
  const ledgerRow = audit.workorders.find(row => row.ticket === 'WO-GAP');
  assert.equal(ledgerRow.state, 'verified-ledger'); // ledger itself still valid
  assert.equal(audit.cases.find(c => c.id === 'cut').disposition, 'repeat-capture');
});

async function signBriefSafe(directory, ticket, caseId) {
  const { signBrief } = await import('../workorder/attestations.js');
  return signBrief(directory, ticket, caseId);
}

test('ticket identifiers and case identifiers reject traversal and malformed names', async context => {
  const directory = await cabinet(context);
  await assert.rejects(() => initTicket(directory, '../escape', {}), /invalid work order ticket/);
  await assert.rejects(() => initTicket(directory, 'lower-ticket', {}), /invalid work order ticket/);
  await assert.rejects(() => buildTicketStatus(directory, 'WO-MISSING', {}), /not registered/);
  await assert.rejects(() => signVersion(directory, 'WO-1', '../etc/passwd', { operator: 'a' }), /invalid maintenance case/);
  const result = await execCli(['ticket', 'status', directory, 'WO-009', '--as', 'maintainer']);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /not registered/);
});

test('maintainer reads stay consistent while sign-offs and attachments happen concurrently', async context => {
  const directory = await cabinet(context);
  await seed(directory, 'i-orig', 'reference');
  await seed(directory, 'i-cand', 'mixed');
  await initTicket(directory, 'WO-INTERLEAVE', { operator: 'setup' });
  await attachVersion(directory, 'WO-INTERLEAVE', 'i-orig', { slot: 'original', operator: 'setup' });
  await attachVersion(directory, 'WO-INTERLEAVE', 'i-cand', { slot: 'candidate', operator: 'setup' });

  const readers = Array.from({ length: 8 }, () =>
    request(['ticket', 'status', directory, 'WO-INTERLEAVE'], { role: 'maintainer', operator: 'wang' }));
  const writers = [
    ...Array.from({ length: 4 }, () =>
      request(['sign', directory, 'WO-INTERLEAVE', 'i-orig'], { role: 'signer', operator: 'lin' })),
    ...Array.from({ length: 4 }, () =>
      request(['sign', directory, 'WO-INTERLEAVE', 'i-cand'], { role: 'signer', operator: 'lin' })),
  ];
  const [statuses, signs] = await Promise.all([Promise.all(readers), Promise.all(writers)]);

  for (const status of statuses) {
    assert.ok(['pending-signoff', 'partially-signed', 'signed-pending-verification'].includes(status.state),
      `torn or unexpected state: ${status.state}`);
    assertRedacted(status, 'racing maintainer read');
    for (const version of status.versions) {
      assert.ok(version.lifecycle);
      if (version.signoff) assert.match(version.signoff.signId, /^SIGN-[A-F0-9]{16}$/);
    }
  }
  assert.equal(new Set(signs.map(result => result.signId)).size, 2);
  const finalStatus = await buildTicketStatus(directory, 'WO-INTERLEAVE', { role: 'maintainer' });
  assert.equal(finalStatus.state, 'signed-pending-verification');
  assert.equal(finalStatus.counts.signed, 2);
  assertRedacted(finalStatus, 'final interleaved status');
});

test('audit recognizes the work-order cabinet and keeps legacy totals intact', async context => {
  const directory = await cabinet(context);
  await seed(directory, 'a', 'reference');
  await seed(directory, 'b', 'mixed');
  await initTicket(directory, 'WO-AUDIT', { operator: 'setup' });
  await attachVersion(directory, 'WO-AUDIT', 'a', { slot: 'original', operator: 'setup' });
  await attachVersion(directory, 'WO-AUDIT', 'b', { slot: 'candidate', operator: 'setup' });
  await signVersion(directory, 'WO-AUDIT', 'a', { operator: 'lin' });
  await verifyVersion(directory, 'WO-AUDIT', 'a', { operator: 'zhou' });
  const audit = await auditArchive(directory);
  assert.deepEqual(audit.cases.map(c => c.id).sort(), ['a', 'b']);
  assert.deepEqual(audit.other, []);
  assert.equal(audit.workorders.length, 1);
  assert.deepEqual(audit.workorders[0], {
    ticket: 'WO-AUDIT', state: 'verified-ledger', digest: audit.workorders[0].digest,
    versions: 2, signoffs: 1, checks: 1,
  });
  assert.equal(audit.totals.verified, 2);
  assert.equal(audit.totals.clear, 1);
  assert.equal(audit.totals.service, 1);
});
