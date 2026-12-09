// Human sign-off and independent verification.
//
// A sign-off certificate's identifier is derived from (ticket, case envelope
// digest). The same identifier therefore can never resolve to two different
// artifact conclusions: the chain is
//   SIGN-ID -> certificate body -> caseId + case digest -> sealed envelope
//           -> archived ELF bytes / protocol trace -> recomputed assessment.
// Concurrent signers committing the same version converge on one certificate
// via O_EXCL record commit and ledger de-duplication.

import path from 'node:path';
import { readCase } from '../archive/vault.js';
import {
  workOrderRoot, signoffFile, checkFile, readEnvelopeRecord,
  putImmutableRecord, deriveSignId, deriveCheckId, contentDigest,
  validateSignId, validateCheckId,
} from './records.js';
import { analyzeEntry, mutateTicketLedger, loadTicketLedger } from './ledger.js';
import { validateOperator } from './roles.js';

const ISO = () => new Date().toISOString();
const SIGN_ID_PATTERN = /^SIGN-[A-F0-9]{16}$/;

export const SIGN_STATEMENT =
  '本签核仅绑定证书所列工单、caseId 与案卷 digest 指向的一次真实运行及其可复核证据；' +
  '它不构成对同一工单任何其他证据版本（例如后到的候选件运行）的放行。';

async function readCert(filename, kind, expectedId) {
  const envelope = await readEnvelopeRecord(filename);
  const body = envelope.body;
  const bodyId = kind === 'signoff' ? body?.signId : body?.checkId;
  if (!body || body.kind !== `pulse-${kind === 'signoff' ? 'signoff' : 'independent-check'}` ||
      body.schema !== 1 || bodyId !== expectedId) {
    throw new Error('attestation record shape or identifier does not match its record body');
  }
  return { body, digest: envelope.digest };
}

export async function getSignoff(archiveDirectory, signId) {
  validateSignId(signId);
  const workRoot = await workOrderRoot(archiveDirectory);
  const record = await readCert(signoffFile(workRoot, signId), 'signoff', signId);
  const body = record.body;
  if (deriveSignId(body.ticket, body.digest) !== signId) {
    throw new Error('sign-off certificate binding failed: identifier does not match ticket and evidence digest');
  }
  return record;
}

export async function getCheck(archiveDirectory, checkId) {
  validateCheckId(checkId);
  const workRoot = await workOrderRoot(archiveDirectory);
  const record = await readCert(checkFile(workRoot, checkId), 'check', checkId);
  const body = record.body;
  if (deriveCheckId(body.ticket, body.digest, body.reviewer) !== checkId) {
    throw new Error('verification record binding failed: identifier does not match ticket, evidence and reviewer');
  }
  return record;
}

export async function listSignoffs(archiveDirectory, ticket) {
  const workRoot = await workOrderRoot(archiveDirectory);
  const ledger = await loadTicketLedger(workRoot, ticket);
  const certificates = [];
  for (const ref of ledger.signoffs) {
    try {
      const record = await getSignoff(archiveDirectory, ref.signId);
      certificates.push({ ref, certificate: record.body, certDigest: record.digest });
    } catch (error) {
      certificates.push({ ref, error: error.message });
    }
  }
  return { ticket: ledger.ticket, signoffs: ledger.signoffs, certificates };
}

// Pre-sign disclosure: the signer sees exactly which real run and which
// reviewable evidence they are about to certify, without writing anything.
export async function signBrief(archiveDirectory, ticket, caseId) {
  const entry = await readCase(archiveDirectory, caseId);
  const analysis = analyzeEntry(entry);
  const signId = deriveSignId(ticket, entry.digest);
  let existing = null;
  try {
    const record = await getSignoff(archiveDirectory, signId);
    existing = { signId, signedAt: record.body.signedAt, signer: record.body.signer };
  } catch {
    existing = null;
  }
  return {
    kind: 'pulse-sign-brief',
    ticket,
    caseId,
    signId,
    alreadySigned: Boolean(existing),
    existingSignature: existing,
    binding: {
      caseId: entry.caseId,
      digest: entry.digest,
      profile: entry.capture.profile,
      startedAt: entry.capture.startedAt,
      durationMs: entry.capture.durationMs,
      process: {
        pid: entry.capture.exit.pid,
        code: entry.capture.exit.code,
        signal: entry.capture.exit.signal,
        issue: entry.capture.exit.issue,
      },
      inventory: entry.capture.images.map(image => ({
        name: image.name, buildId: image.buildId, sha256: image.sha256,
        device: image.device, inode: image.inode,
      })),
    },
    admissible: analysis.admissible,
    disposition: analysis.disposition,
    gaps: analysis.gaps,
    assessment: analysis.report,
    statement: SIGN_STATEMENT,
  };
}

export async function signVersion(archiveDirectory, ticket, caseId, { operator, note = null } = {}) {
  const signer = validateOperator(operator);
  const entry = await readCase(archiveDirectory, caseId);
  const analysis = analyzeEntry(entry);
  if (!analysis.admissible) {
    const detail = analysis.gaps.map(gap => gap.message).join('；');
    throw new Error(
      `cannot sign ${caseId} on ${ticket}: the evidence is not admissible for sign-off (${detail}). ` +
      'Capture a complete attributed run or resolve the attribution gaps first.',
    );
  }
  const signId = deriveSignId(ticket, entry.digest);
  const workRoot = await workOrderRoot(archiveDirectory);
  await loadTicketLedger(workRoot, ticket);

  // Idempotent fast path: the same (ticket, digest) already has its
  // content-bound certificate. Concurrent losers land here as well.
  let existingRecord = null;
  try {
    existingRecord = await getSignoff(archiveDirectory, signId);
  } catch {
    existingRecord = null;
  }
  if (existingRecord) {
    const certificate = existingRecord.body;
    if (certificate.caseId !== caseId || certificate.digest !== entry.digest || certificate.ticket !== ticket) {
      throw new Error('sign-off identifier binding conflict; refusing to reuse an issuance identifier');
    }
    await mutateTicketLedger(archiveDirectory, ticket, async ledger => {
      if (!ledger.signoffs.some(ref => ref.signId === signId)) {
        ledger.signoffs.push({
          signId, caseId, digest: entry.digest,
          signer: certificate.signer, signedAt: certificate.signedAt,
          certDigest: existingRecord.digest,
        });
      }
      if (!ledger.versions.some(version => version.caseId === caseId)) {
        ledger.versions.push({
          seq: ledger.versions.length + 1, slot: 'other', kind: 'release', label: null,
          caseId, digest: entry.digest, attachedAt: certificate.signedAt, attachedBy: certificate.signer,
        });
      }
    });
    return { signoff: certificate, certDigest: existingRecord.digest, signId, created: false, analysis };
  }

  const signedAt = ISO();
  const body = {
    kind: 'pulse-signoff',
    schema: 1,
    id: signId,
    signId,
    ticket,
    caseId,
    digest: entry.digest,
    profile: entry.capture.profile,
    run: {
      startedAt: entry.capture.startedAt,
      durationMs: entry.capture.durationMs,
      pid: entry.capture.exit.pid,
      exit: {
        code: entry.capture.exit.code,
        signal: entry.capture.exit.signal,
        issue: entry.capture.exit.issue,
      },
    },
    assessmentDigest: contentDigest(analysis.report),
    conclusion: analysis.report,
    admissible: true,
    gaps: analysis.gaps,
    signer,
    signedAt,
    note: typeof note === 'string' && note.trim() ? note.trim() : null,
    statement: SIGN_STATEMENT,
  };

  const commit = await putImmutableRecord(path.join(workRoot, 'signoffs'), signId, body);
  let certificate = body;
  let certDigest = commit.envelope?.digest ?? null;
  if (!commit.created) {
    // A concurrent signer committed the identical identifier first.
    const winner = await getSignoff(archiveDirectory, signId);
    certificate = winner.body;
    certDigest = winner.digest;
  }

  await mutateTicketLedger(archiveDirectory, ticket, async ledger => {
    if (!ledger.signoffs.some(ref => ref.signId === signId)) {
      ledger.signoffs.push({
        signId, caseId, digest: entry.digest,
        signer: certificate.signer, signedAt: certificate.signedAt, certDigest,
      });
    }
    if (!ledger.versions.some(version => version.caseId === caseId)) {
      ledger.versions.push({
        seq: ledger.versions.length + 1, slot: 'other', kind: 'release', label: null,
        caseId, digest: entry.digest, attachedAt: signedAt, attachedBy: signer,
      });
    }
  });

  return { signoff: certificate, certDigest, signId, created: commit.created, analysis };
}

function artifactFindings(report) {
  return report.steps.map(step => {
    const probe = step.observations.find(observation => observation.role === 'probe') ?? null;
    return {
      step: step.name,
      input: step.input,
      hardware: step.hardware,
      proof: step.proof,
      gauge: step.gauge,
      probe: probe ? {
        state: probe.state,
        image: probe.image ?? null,
        buildId: probe.buildId ?? null,
        sha256: probe.sha256 ?? null,
        symbols: probe.names ?? null,
      } : null,
    };
  });
}

export async function verifyVersion(archiveDirectory, ticket, target, { operator, note = null } = {}) {
  const reviewer = validateOperator(operator);
  const workRoot = await workOrderRoot(archiveDirectory);
  await loadTicketLedger(workRoot, ticket);
  let targetKind;
  let targetId;
  let expectedCaseId;
  let expectedDigest = null;
  let signedCertificate = null;

  if (SIGN_ID_PATTERN.test(target)) {
    targetKind = 'signoff';
    targetId = target;
    signedCertificate = await getSignoff(archiveDirectory, target);
    if (signedCertificate.body.ticket !== ticket) {
      throw new Error(`sign-off ${target} belongs to another work order`);
    }
    expectedCaseId = signedCertificate.body.caseId;
    expectedDigest = signedCertificate.body.digest;
  } else {
    targetKind = 'case';
    targetId = target;
    expectedCaseId = target;
    // Prefer the ledger-pinned digest so a reviewer checks the version that
    // the work order registered, not an unrelated file with the same id.
    try {
      const ledger = await loadTicketLedger(workRoot, ticket);
      const version = ledger.versions.find(item => item.caseId === target);
      if (version) expectedDigest = version.digest;
      const ref = ledger.signoffs.find(item => item.caseId === target);
      if (ref) signedCertificate = await getSignoff(archiveDirectory, ref.signId).catch(() => null);
    } catch {
      // Ledger was just verified; keep the direct case lookup as fallback.
    }
  }

  const entry = await readCase(archiveDirectory, expectedCaseId);
  if (expectedDigest && entry.digest !== expectedDigest) {
    throw new Error(`evidence digest for ${expectedCaseId} no longer matches the work-order binding`);
  }
  const analysis = analyzeEntry(entry);
  const actualAssessmentDigest = contentDigest(analysis.report);

  const checks = [];
  checks.push({
    code: 'case-envelope-integrity',
    ok: true,
    detail: `案卷 ${entry.caseId} 信封摘要 ${entry.digest} 校验通过，工件字节与 Build ID 自洽`,
  });
  if (signedCertificate) {
    const cert = signedCertificate.body;
    checks.push({
      code: 'signoff-binding',
      ok: cert.digest === entry.digest && deriveSignId(ticket, entry.digest) === cert.signId,
      detail: `签发标识 ${cert.signId} 唯一绑定 digest ${entry.digest}`,
    });
    checks.push({
      code: 'signed-conclusion-recomputed',
      ok: cert.assessmentDigest === actualAssessmentDigest,
      expected: cert.assessmentDigest,
      actual: actualAssessmentDigest,
      detail: cert.assessmentDigest === actualAssessmentDigest
        ? '按归档字节与原始记录重算的结论与签核快照一致'
        : '重算结论与签核快照不一致',
    });
  }
  checks.push({
    code: 'run-identity',
    ok: analysis.report.session.state !== 'invalid',
    detail: {
      profile: entry.capture.profile,
      startedAt: entry.capture.startedAt,
      pid: entry.capture.exit.pid,
      exit: entry.capture.exit,
      session: analysis.report.session,
    },
  });
  const findings = artifactFindings(analysis.report);
  const attributionOk = analysis.report.steps.every(step =>
    step.proof === 'attributed' &&
    step.observations.filter(o => o.role === 'probe').length === 1 &&
    step.observations.find(o => o.role === 'probe')?.state === 'attributed');
  checks.push({
    code: 'artifact-attribution',
    ok: attributionOk,
    detail: findings,
  });
  checks.push({
    code: 'evidence-closure',
    ok: analysis.report.session.state === 'sealed',
    detail: analysis.report.session.state === 'sealed'
      ? `采证闭合，${analysis.report.observedSteps}/${analysis.report.scheduledSteps} 个步骤完整`
      : `采证未闭合: ${analysis.report.session.reason}`,
  });

  const integrityFailures = checks.filter(check => check.ok === false &&
    ['signoff-binding', 'signed-conclusion-recomputed', 'case-envelope-integrity'].includes(check.code));
  let result;
  if (integrityFailures.length) result = 'discrepancy';
  else if (!analysis.admissible) result = 'incomplete';
  else result = 'confirmed';

  const checkId = deriveCheckId(ticket, entry.digest, reviewer);
  const checkedAt = ISO();
  const body = {
    kind: 'pulse-independent-check',
    schema: 1,
    id: checkId,
    checkId,
    ticket,
    target: { kind: targetKind, id: targetId, signId: signedCertificate?.body?.signId ?? null },
    caseId: entry.caseId,
    digest: entry.digest,
    assessmentDigest: actualAssessmentDigest,
    reviewer,
    checkedAt,
    result,
    checks,
    finding: {
      disposition: analysis.disposition,
      sessionState: analysis.sessionState,
      counts: analysis.report.counts,
      artifacts: findings,
      gaps: analysis.gaps,
    },
    note: typeof note === 'string' && note.trim() ? note.trim() : null,
    statement: '独立查验仅依据归档案卷重算；查验记录不改变签核的版本绑定。',
  };

  let existing = null;
  try {
    existing = await getCheck(archiveDirectory, checkId);
  } catch {
    existing = null;
  }
  if (existing) {
    await mutateTicketLedger(archiveDirectory, ticket, async ledger => {
      if (!ledger.checks.some(ref => ref.checkId === checkId)) {
        ledger.checks.push({
          checkId, caseId: entry.caseId, digest: entry.digest,
          reviewer, checkedAt: existing.body.checkedAt, result: existing.body.result,
          targetSignId: existing.body.target?.signId ?? null,
        });
      }
    });
    return { check: existing.body, checkDigest: existing.digest, checkId, created: false, result: existing.body.result };
  }

  const commit = await putImmutableRecord(path.join(workRoot, 'checks'), checkId, body);
  let record = body;
  let checkDigest = commit.envelope?.digest ?? null;
  if (!commit.created) {
    const winner = await getCheck(archiveDirectory, checkId);
    record = winner.body;
    checkDigest = winner.digest;
  }

  await mutateTicketLedger(archiveDirectory, ticket, async ledger => {
    if (!ledger.checks.some(ref => ref.checkId === checkId)) {
      ledger.checks.push({
        checkId, caseId: entry.caseId, digest: entry.digest,
        reviewer, checkedAt: record.checkedAt, result: record.result,
        targetSignId: record.target?.signId ?? null,
      });
    }
  });

  return { check: record, checkDigest, checkId, created: commit.created, result };
}
