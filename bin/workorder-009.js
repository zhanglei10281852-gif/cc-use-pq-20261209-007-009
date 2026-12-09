// Work order 009 walkthrough: original probe signed on the first shift, the
// candidate replacement submitted on the same ticket by the next shift, with
// sign-off and ordinary maintainer reads interleaved. Every evidence record
// comes from a real execution of the self-built x86-64 pulse bench
// (reference.so / offset.so) and is sealed in the local cabinet.
//
// Run with:  npm run acceptance:009
// Optional:  node bin/workorder-009.js [cabinet-directory]
//
// The default cabinet is /workspace/evidence/workorder-009 (git-ignored) and
// is rebuilt on each run so the actual case envelopes, sign-off certificates
// and verification records remain available for inspection afterwards.

import assert from 'node:assert/strict';
import { mkdir, readdir, rm } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { main } from './pulse-bench.js';
import { buildFixtures, projectRoot } from '../instrument/build.js';
import { deriveSignId } from '../workorder/records.js';

export const TICKET = 'WO-009';
export const TITLE = '工单 009：原探头案卷签核与候选件切换独立查验';
const ORIG_CASE = 'wo009-original';
const CAND_CASE = 'wo009-candidate';
const CUT_CASE = 'wo009-attempt';

const FORBIDDEN_KEYS = ['stdout', 'stderr', 'bytes', 'hex', 'pc', 'offset', 'virtual', 'maps', 'anchors', 'window'];

function assertNoRawContent(value, label) {
  const seen = [];
  const walk = node => {
    if (Array.isArray(node)) return node.forEach(walk);
    if (node && typeof node === 'object') {
      for (const [key, child] of Object.entries(node)) {
        if (FORBIDDEN_KEYS.includes(key)) seen.push(key);
        walk(child);
      }
    }
  };
  walk(value);
  assert.deepEqual(seen, [], `${label} leaked raw-record/artifact-byte fields: ${[...new Set(seen)].join(',')}`);
  const text = JSON.stringify(value);
  assert.ok(!/"hex"\s*:/.test(text), `${label} contains code-window hex bytes`);
  assert.ok(!/"bytes"\s*:/.test(text), `${label} contains archived image bytes`);
}

export async function runWorkOrder009(directory, { log = line => process.stdout.write(line + '\n') } = {}) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const narrative = [];
  const say = line => { narrative.push(line); log(line); };

  async function call(...args) {
    let output = '';
    await main(args, chunk => { output += chunk; });
    return JSON.parse(output);
  }
  async function denied(label, ...args) {
    let error = null;
    try {
      await main(args, () => {});
    } catch (caught) {
      error = caught;
    }
    assert.ok(error, `expected ${label} to be refused for a maintainer`);
    assert.match(error.message, /permission denied|权限不足|ACCESS_DENIED/i,
      `${label} denial lacked an authorization message: ${error.message}`);
    return error;
  }

  say('== 工单 009：以实际自建台架运行建立案卷 ==');
  const orig = await call('capture', 'reference', directory, ORIG_CASE);
  assert.equal(orig.assessment.disposition, 'reference-confirmed');
  assert.deepEqual(orig.assessment.counts, { attributed: 3, unresolved: 0, alternate: 0, offGauge: 0 });
  const cand = await call('capture', 'mixed', directory, CAND_CASE);
  assert.equal(cand.assessment.disposition, 'service-required');
  const reload = cand.assessment.steps[1];
  assert.equal(reload.name, 'reload');
  assert.equal(reload.hardware, 'alternate-part');
  assert.equal(reload.gauge.difference, 4);
  assert.equal(reload.observations.find(o => o.role === 'probe').image, 'offset.so');
  const cut = await call('capture', 'interrupted', directory, CUT_CASE);
  assert.equal(cut.assessment.disposition, 'repeat-capture');
  assert.equal(cut.assessment.session.state, 'partial');
  assert.match(cut.assessment.session.reason, /process exit: 70/);
  const cutEvidence = await call('evidence', directory, CUT_CASE);
  assert.equal(cutEvidence.process.code, 70);
  assert.match(cutEvidence.stderr, /before sealing/);
  say(`  原件运行 ${ORIG_CASE} ${orig.digest.slice(0, 12)}… reference 全步 reference.so，结论 reference-confirmed`);
  say(`  候选运行 ${CAND_CASE} ${cand.digest.slice(0, 12)}… mixed 在 reload 实际调用 offset.so，偏差 +4，结论 service-required`);
  say(`  中断尝试 ${CUT_CASE} ${cut.digest.slice(0, 12)}… 退出 70，仅 warmup 闭合，登记为证据缺口`);

  say('== 建立工单并把原件案卷登记为第一个发布版本 ==');
  const opened = await call('ticket', 'init', directory, TICKET, '--title', TITLE, '--operator', 'shift-a');
  assert.equal(opened.created, true);
  const attachedOrig = await call('ticket', 'attach', directory, TICKET, ORIG_CASE,
    '--slot', 'original', '--kind', 'release', '--operator', 'linqian');
  assert.equal(attachedOrig.attached, true);
  assert.equal(attachedOrig.analysis.admissible, true);

  say('== 签核员完成前查阅签核摘要：哪次真实运行、哪份可复核证据 ==');
  const brief = await call('sign-brief', directory, TICKET, ORIG_CASE, '--as', 'signer', '--operator', 'linqian');
  const signOrigId = deriveSignId(TICKET, orig.digest);
  assert.equal(brief.signId, signOrigId);
  assert.equal(brief.binding.digest, orig.digest);
  assert.equal(brief.binding.caseId, ORIG_CASE);
  assert.equal(brief.binding.profile, 'reference');
  assert.ok(brief.binding.startedAt);
  assert.equal(brief.binding.process.code, 0);
  assert.ok(brief.binding.inventory.some(image => image.name === 'reference.so' && /^[a-f0-9]{40}$/.test(image.buildId)));
  assert.equal(brief.assessment.disposition, 'reference-confirmed');
  say(`  待签标识 ${brief.signId} 绑定 ${ORIG_CASE}@${orig.digest.slice(0, 16)}… 运行时刻 ${brief.binding.startedAt}`);

  say('== 前班签核员人工签核原件版本 ==');
  const signedOrig = await call('sign', directory, TICKET, ORIG_CASE,
    '--as', 'signer', '--operator', 'linqian', '--note', '前班复核柜内原件案卷后签核');
  assert.equal(signedOrig.signId, signOrigId);
  assert.equal(signedOrig.created, true);
  assert.equal(signedOrig.signoff.signer, 'linqian');
  assert.equal(signedOrig.signoff.digest, orig.digest);
  assert.equal(signedOrig.signoff.conclusion.disposition, 'reference-confirmed');
  say(`  签发标识 ${signOrigId} 已签发，结论仅绑定原件 digest`);

  say('== 另一班在同一工单换上候选件并提交新证据（交错窗口开始）==');
  const attachedCand = await call('ticket', 'attach', directory, TICKET, CAND_CASE,
    '--slot', 'candidate', '--kind', 'release', '--operator', 'shift-b');
  assert.equal(attachedCand.analysis.disposition, 'service-required');
  const attachedCut = await call('ticket', 'attach', directory, TICKET, CUT_CASE,
    '--slot', 'other', '--kind', 'attempt', '--operator', 'shift-b');
  assert.equal(attachedCut.analysis.admissible, false);

  say('== 普通维修员查询当前签核与待核状态（最小可见视图）==');
  const maintStatus = await call('ticket', 'status', directory, TICKET, '--as', 'maintainer', '--operator', 'wang');
  assert.equal(maintStatus.state, 'partially-signed');
  assert.equal(maintStatus.counts.signed, 1);
  assert.equal(maintStatus.counts.unsigned, 1);
  assert.equal(maintStatus.counts.blocked, 1);
  const origView = maintStatus.versions.find(v => v.caseId === ORIG_CASE);
  const candView = maintStatus.versions.find(v => v.caseId === CAND_CASE);
  const cutView = maintStatus.versions.find(v => v.caseId === CUT_CASE);
  assert.equal(origView.lifecycle, 'signed-awaiting-check');
  assert.equal(origView.signoff.signId, signOrigId);
  assert.equal(candView.lifecycle, 'awaiting-signoff');
  assert.equal(candView.signoff, null);
  assert.equal(cutView.lifecycle, 'evidence-gap');
  assert.ok(cutView.gaps.some(gap => gap.code === 'capture-incomplete'));
  assert.equal(maintStatus.maintenanceDecision.state, 'change-observed');
  assertNoRawContent(maintStatus, 'maintainer ticket status');
  say(`  状态=${maintStatus.state}；原件 ${signOrigId} 已签；候选件仅新采集待签；中断尝试带采证缺口`);
  say(`  工单处理结论（原件↔候选对照）：${maintStatus.maintenanceDecision.state}`);

  say('== 普通维修员通过项目入口尝试取原始记录/工件字节或签核，全部拒绝 ==');
  await denied('maintainer review', 'review', directory, ORIG_CASE, '--as', 'maintainer', '--operator', 'wang');
  await denied('maintainer evidence', 'evidence', directory, ORIG_CASE, '--as', 'maintainer', '--operator', 'wang');
  await denied('maintainer windows', 'windows', directory, CAND_CASE, 'probe', '--as', 'maintainer', '--operator', 'wang');
  await denied('maintainer sign', 'sign', directory, TICKET, CAND_CASE, '--as', 'maintainer', '--operator', 'wang');
  await denied('maintainer attach', 'ticket', 'attach', directory, TICKET, CAND_CASE, '--as', 'maintainer', '--operator', 'wang');
  await denied('maintainer verify', 'verify', directory, TICKET, signOrigId, '--as', 'maintainer', '--operator', 'wang');
  await denied('maintainer sign-brief', 'sign-brief', directory, TICKET, ORIG_CASE, '--as', 'maintainer', '--operator', 'wang');
  const redactedCert = await call('signoff', 'show', directory, signOrigId, '--as', 'maintainer', '--operator', 'wang');
  assert.equal(redactedCert.role, 'maintainer');
  assert.equal(redactedCert.signoff.conclusion.disposition, 'reference-confirmed');
  assertNoRawContent(redactedCert, 'maintainer signoff certificate');
  say('  review/evidence/windows/sign/attach/verify/sign-brief 对 maintainer 均返回权限不足；签发标识查询只给结论级视图');

  say('== 独立复核员在自己权限内脱离原台架重算并核对实际运行件 ==');
  const reviewOrig = await call('review', directory, ORIG_CASE, '--as', 'reviewer', '--operator', 'zhoudu');
  assert.deepEqual(reviewOrig.assessment, orig.assessment);
  const windowsCand = await call('windows', directory, CAND_CASE, 'probe', '--as', 'reviewer', '--operator', 'zhoudu');
  assert.equal(windowsCand.windows[1].identity.name, 'offset.so');
  assert.ok(windowsCand.windows[1].window.hex.length > 0);
  const pair = await call('compare', directory, ORIG_CASE, CAND_CASE, '--as', 'reviewer', '--operator', 'zhoudu');
  assert.equal(pair.result.state, 'change-observed');
  assert.equal(pair.rows[1].code.entryBytes, 'different');
  assert.equal(pair.rows[1].gauge.difference, 4);

  const checkOrigSign = await call('verify', directory, TICKET, signOrigId,
    '--as', 'reviewer', '--operator', 'zhoudu', '--note', '脱离原台架按归档字节重算');
  assert.equal(checkOrigSign.result, 'confirmed');
  assert.ok(checkOrigSign.check.checks.some(c => c.code === 'signoff-binding' && c.ok));
  assert.ok(checkOrigSign.check.checks.some(c => c.code === 'signed-conclusion-recomputed' && c.ok));
  const checkCand = await call('verify', directory, TICKET, CAND_CASE, '--as', 'reviewer', '--operator', 'zhoudu');
  assert.equal(checkCand.result, 'confirmed');
  assert.equal(checkCand.check.finding.artifacts[1].probe.image, 'offset.so');
  assert.equal(checkCand.check.finding.artifacts[1].gauge.difference, 4);
  const checkCut = await call('verify', directory, TICKET, CUT_CASE, '--as', 'reviewer', '--operator', 'zhoudu');
  assert.equal(checkCut.result, 'incomplete');
  say(`  复核员查验原签核 ${checkOrigSign.checkId}=confirmed；候选实际运行件 reload=offset.so/+4；中断件=incomplete`);

  await denied('reviewer signing', 'sign', directory, TICKET, CAND_CASE, '--as', 'reviewer', '--operator', 'zhoudu');
  await denied('signer verification', 'verify', directory, TICKET, signOrigId, '--as', 'signer', '--operator', 'linqian');

  const statusAfterChecks = await call('ticket', 'status', directory, TICKET, '--as', 'maintainer', '--operator', 'wang');
  const origAfter = statusAfterChecks.versions.find(v => v.caseId === ORIG_CASE);
  const candAfter = statusAfterChecks.versions.find(v => v.caseId === CAND_CASE);
  assert.equal(origAfter.lifecycle, 'signed-verified');
  assert.equal(candAfter.lifecycle, 'awaiting-signoff');
  assert.equal(candAfter.checks.length, 1);
  assert.equal(statusAfterChecks.state, 'partially-signed');
  say('  查验后维修员视图：原件 signed-verified；候选仍只是新采集（附复核记录），两版状态互不混淆');

  say('== 旧签发标识在新证据到柜后仍只证明此前确认的原件版本 ==');
  const oldCert = await call('signoff', 'show', directory, signOrigId);
  assert.equal(oldCert.signoff.digest, orig.digest);
  assert.equal(oldCert.signoff.conclusion.disposition, 'reference-confirmed');
  assert.ok(!JSON.stringify(oldCert).includes(cand.digest));
  assert.ok(!JSON.stringify(oldCert).includes(cut.digest));
  say(`  ${signOrigId} 重查结果仍是 ${ORIG_CASE} 的 reference-confirmed，查不出候选件的 service-required 结论`);

  say('== 候选件随后办理独立签核；并发签同一版本只产生一个签发标识 ==');
  const signCandId = deriveSignId(TICKET, cand.digest);
  const bursts = await Promise.all([0, 1, 2, 3].map(() =>
    call('sign', directory, TICKET, CAND_CASE, '--as', 'signer', '--operator', 'linqian',
      '--note', '候选件证据经复核后签核')));
  for (const result of bursts) assert.equal(result.signId, signCandId);
  const createdFlags = bursts.map(result => result.created);
  assert.ok(createdFlags.some(Boolean), 'one concurrent sign must commit the certificate');
  assert.equal(createdFlags.filter(Boolean).length, 1, 'exactly one concurrent sign commits');
  const certDir = path.join(directory, 'workorders', 'signoffs');
  const certFiles = (await readdir(certDir)).filter(name => name.endsWith('.json')).sort();
  assert.deepEqual(certFiles, [signCandId + '.json', signOrigId + '.json'].sort());
  const checkCandSign = await call('verify', directory, TICKET, signCandId,
    '--as', 'reviewer', '--operator', 'zhoudu');
  assert.equal(checkCandSign.result, 'confirmed');

  const finalStatus = await call('ticket', 'status', directory, TICKET, '--as', 'maintainer', '--operator', 'wang');
  assert.equal(finalStatus.state, 'verified');
  assert.equal(finalStatus.counts.signed, 2);
  assert.equal(finalStatus.counts.checked, 2);
  assert.equal(finalStatus.counts.blocked, 1);
  const finalOrig = finalStatus.versions.find(v => v.caseId === ORIG_CASE);
  const finalCand = finalStatus.versions.find(v => v.caseId === CAND_CASE);
  assert.equal(finalOrig.signoff.signId, signOrigId);
  assert.equal(finalCand.signoff.signId, signCandId);
  assertNotSameConclusion(finalOrig, finalCand);
  assertNoRawContent(finalStatus, 'final maintainer ticket status');
  say(`  候选签发标识 ${signCandId} 单独绑定候选 digest 与 service-required 结论；两个标识对应两份不同工件结论`);
  say(`  最终工单状态=${finalStatus.state}（两个发布版本均签核并查验；中断尝试保留证据缺口）`);

  const report = {
    ticket: TICKET,
    title: TITLE,
    directory,
    cabinetLayout: {
      cases: [ORIG_CASE, CAND_CASE, CUT_CASE],
      signoffs: [signOrigId, signCandId],
      checks: [...new Set([checkOrigSign.checkId, checkCand.checkId, checkCut.checkId, checkCandSign.checkId])],
    },
    digests: { original: orig.digest, candidate: cand.digest, attempt: cut.digest },
    states: {
      interleaved: maintStatus.state,
      afterReview: statusAfterChecks.state,
      final: finalStatus.state,
    },
    decisions: {
      original: orig.assessment.disposition,
      candidate: cand.assessment.disposition,
      attempt: cut.assessment.disposition,
      comparison: pair.result.state,
      candidateReload: { image: reload.observations.find(o => o.role === 'probe').image, difference: reload.gauge.difference },
    },
    narrative,
  };
  say('== 工单 009 全过程断言通过 ==');
  return report;
}

function assertNotSameConclusion(originalView, candidateView) {
  const origConclusion = originalView.conclusion ?? originalView.signoff?.conclusion;
  const candConclusion = candidateView.conclusion ?? candidateView.signoff?.conclusion;
  assert.ok(origConclusion && candConclusion, 'both final version views must carry conclusions');
  assert.notEqual(origConclusion.disposition, candConclusion.disposition);
  assert.equal(origConclusion.disposition, 'reference-confirmed');
  assert.equal(candConclusion.disposition, 'service-required');
  assert.notEqual(
    origConclusion.steps[1].observations.find(o => o.role === 'probe').sha256,
    candConclusion.steps[1].observations.find(o => o.role === 'probe').sha256,
  );
}

const entry = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (entry) {
  try {
    buildFixtures();
    const directory = process.argv[2] ?? path.join(projectRoot, 'evidence', 'workorder-009');
    await rm(directory, { recursive: true, force: true });
    const report = await runWorkOrder009(directory);
    process.stdout.write('\n' + JSON.stringify({
      ticket: report.ticket,
      directory: report.directory,
      states: report.states,
      decisions: report.decisions,
      signoffs: report.cabinetLayout.signoffs,
      checks: report.cabinetLayout.checks,
    }, null, 2) + '\n');
  } catch (error) {
    process.stderr.write('work order 009 scenario failed: ' + (error.stack ?? error.message) + '\n');
    process.exitCode = 1;
  }
}
