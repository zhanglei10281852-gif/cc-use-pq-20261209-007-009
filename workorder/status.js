// Role-aware ticket status. This is the sanctioned entry for ordinary
// maintenance workers: it answers "what is signed and what is still pending"
// with conclusion-grade data. The maintainer projection deliberately contains
// no raw protocol records (no stdout/stderr/maps/addresses) and no artifact
// bytes (no ELF payloads or code-window hex). Review roles receive the full
// assessment and may use the evidence commands for byte-level inspection.

import { readCase } from '../archive/vault.js';
import { compareCases, independentlyRecorded } from '../review/comparison.js';
import { workOrderRoot } from './records.js';
import { loadTicketLedger, analyzeEntry } from './ledger.js';
import { getSignoff, getCheck } from './attestations.js';
import { roleView } from './roles.js';

const FORBIDDEN_KEYS = new Set(['stdout', 'stderr', 'bytes', 'hex', 'pc', 'offset', 'virtual', 'maps', 'anchors', 'window']);

// Conclusion-grade projection of an assessment: keeps the maintenance finding
// (which hardware, which gauge, which image identity) but drops runtime
// coordinates and every byte payload.
export function publicConclusion(report) {
  if (!report) return null;
  return {
    schema: report.schema,
    profile: report.profile,
    startedAt: report.startedAt,
    disposition: report.disposition,
    session: { state: report.session.state, reason: report.session.reason ?? null },
    observedSteps: report.observedSteps,
    scheduledSteps: report.scheduledSteps,
    counts: report.counts,
    steps: report.steps.map(step => ({
      name: step.name,
      input: step.input,
      proof: step.proof,
      hardware: step.hardware,
      gauge: step.gauge,
      issues: step.issues,
      observations: step.observations.map(observation => ({
        role: observation.role,
        state: observation.state,
        image: observation.image ?? null,
        buildId: observation.buildId ?? null,
        sha256: observation.sha256 ?? null,
        symbols: observation.names ?? null,
      })),
    })),
  };
}

export function publicSignoff(certificate) {
  if (!certificate) return null;
  return {
    kind: certificate.kind,
    signId: certificate.signId,
    ticket: certificate.ticket,
    caseId: certificate.caseId,
    digest: certificate.digest,
    profile: certificate.profile,
    run: certificate.run ? {
      startedAt: certificate.run.startedAt,
      durationMs: certificate.run.durationMs,
      pid: certificate.run.pid,
      exit: certificate.run.exit,
    } : null,
    signer: certificate.signer,
    signedAt: certificate.signedAt,
    note: certificate.note ?? null,
    admissible: certificate.admissible,
    assessmentDigest: certificate.assessmentDigest,
    conclusion: publicConclusion(certificate.conclusion),
    statement: certificate.statement,
  };
}

export function publicCheck(record) {
  if (!record) return null;
  return {
    kind: record.kind,
    checkId: record.checkId,
    ticket: record.ticket,
    target: record.target,
    caseId: record.caseId,
    digest: record.digest,
    reviewer: record.reviewer,
    checkedAt: record.checkedAt,
    result: record.result,
    checks: record.checks.map(check => ({ code: check.code, ok: check.ok, detail: check.detail ?? null })),
    finding: record.finding ? {
      disposition: record.finding.disposition,
      sessionState: record.finding.sessionState,
      counts: record.finding.counts,
      artifacts: record.finding.artifacts,
      gaps: record.finding.gaps,
    } : null,
    note: record.note ?? null,
  };
}

function redactDeep(value) {
  if (Array.isArray(value)) return value.map(redactDeep);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [key, child] of Object.entries(value)) {
      if (FORBIDDEN_KEYS.has(key)) continue;
      out[key] = redactDeep(child);
    }
    return out;
  }
  return value;
}

function compactComparison(comparison) {
  return {
    state: comparison.result.state,
    counts: comparison.result.counts,
    reference: comparison.reference,
    candidate: comparison.candidate,
    rows: comparison.rows.map(row => ({
      step: row.step,
      reference: row.reference ? { state: row.reference.state, image: row.reference.image ?? null } : null,
      candidate: row.candidate ? { state: row.candidate.state, image: row.candidate.image ?? null } : null,
      code: row.code,
      gauge: row.gauge,
    })),
  };
}

const STATE_LABELS = {
  empty: '工单尚无证据版本',
  'pending-signoff': '已采集，尚未签核',
  'partially-signed': '部分版本已签核：旧签核只覆盖其绑定版本，新证据待签',
  'signed-pending-verification': '全部发布版本已签核，等待独立查验',
  verified: '全部发布版本已签核并通过独立查验',
};

function headline(state, counts) {
  switch (state) {
    case 'verified':
      return `工单 ${counts.ticket} 的全部发布版本均有独立签发标识并通过复核员独立查验`;
    case 'signed-pending-verification':
      return `全部 ${counts.release} 个发布版本已人工签核，其中 ${counts.checked} 个已通过独立查验`;
    case 'partially-signed':
      return `已有 ${counts.signed} 个版本签核、${counts.unsigned} 个发布版本仍只处于新采集状态；` +
        '每份签核仅证明其签发标识绑定的那次真实运行与证据版本';
    case 'pending-signoff':
      return `工单已有 ${counts.release} 个发布版本采集在柜，尚无人工签核`;
    default:
      return STATE_LABELS[state] ?? state;
  }
}

export async function buildTicketStatus(archiveDirectory, ticket, { role = null } = {}) {
  const workRoot = await workOrderRoot(archiveDirectory);
  const ledger = await loadTicketLedger(workRoot, ticket);
  const privileged = role !== 'maintainer';

  const signoffByDigest = new Map();
  for (const ref of ledger.signoffs) {
    try {
      const record = await getSignoff(archiveDirectory, ref.signId);
      signoffByDigest.set(ref.digest, { ref, certificate: record.body, certDigest: record.digest });
    } catch (error) {
      signoffByDigest.set(ref.digest, { ref, error: error.message });
    }
  }

  const checksByDigest = new Map();
  for (const ref of ledger.checks) {
    let record = null;
    try {
      record = (await getCheck(archiveDirectory, ref.checkId)).body;
    } catch (error) {
      record = { checkId: ref.checkId, error: error.message };
    }
    if (!checksByDigest.has(ref.digest)) checksByDigest.set(ref.digest, []);
    checksByDigest.get(ref.digest).push({ ref, record });
  }

  const versions = [];
  const entriesById = new Map();
  for (const version of [...ledger.versions].sort((a, b) => a.seq - b.seq)) {
    let entry = null;
    let analysis = null;
    let unavailable = null;
    try {
      entry = await readCase(archiveDirectory, version.caseId);
      entriesById.set(version.caseId, entry);
      analysis = analyzeEntry(entry);
      if (entry.digest !== version.digest) {
        unavailable = { state: 'digest-mismatch', detail: '案卷摘要与工单登记不一致' };
      }
    } catch (error) {
      unavailable = {
        state: error.code === 'ENOENT' ? 'missing' : 'unreadable',
        detail: error.message,
      };
    }

    const signBinding = signoffByDigest.get(version.digest) ?? null;
    const certificate = signBinding?.certificate ?? null;
    const checks = (checksByDigest.get(version.digest) ?? []).map(item => item.record);
    const confirmedCheck = checks.find(check => check?.result === 'confirmed' &&
      (!certificate || check.target?.signId == null || check.target.signId === certificate.signId)) ??
      checks.find(check => check?.result === 'confirmed') ?? null;

    let lifecycle;
    const gaps = [];
    if (unavailable) {
      lifecycle = 'evidence-unavailable';
      gaps.push({ code: 'evidence-unavailable', severity: 'blocker', message: `${version.caseId}: ${unavailable.detail}` });
    } else {
      gaps.push(...analysis.gaps);
      if (!analysis.admissible) {
        lifecycle = 'evidence-gap';
      } else if (certificate) {
        lifecycle = confirmedCheck ? 'signed-verified' : 'signed-awaiting-check';
        if (!confirmedCheck) {
          gaps.push({
            code: 'awaiting-independent-check', severity: 'workflow',
            message: `已由 ${certificate.signer} 签核（${certificate.signId}），尚缺独立复核查验记录`,
          });
        }
      } else {
        lifecycle = 'awaiting-signoff';
        gaps.push({
          code: 'awaiting-signoff', severity: 'workflow',
          message: '该版本仅完成真实运行采集与封存，尚未办理人工签核',
        });
      }
    }

    const base = {
      seq: version.seq,
      slot: version.slot,
      kind: version.kind,
      label: version.label,
      caseId: version.caseId,
      digest: version.digest,
      attachedAt: version.attachedAt,
      attachedBy: version.attachedBy,
      lifecycle,
      admissible: analysis?.admissible ?? false,
      gaps,
      signoff: certificate ? (privileged ? {
        ...certificate,
        certDigest: signBinding.certDigest,
      } : publicSignoff(certificate)) : null,
      checks: privileged
        ? checks
        : checks.map(check => check.error ? { checkId: check.checkId, error: check.error } : publicCheck(check)),
      latestVerification: confirmedCheck
        ? (privileged ? confirmedCheck : publicCheck(confirmedCheck))
        : null,
    };
    if (privileged && entry && analysis) {
      base.profile = entry.capture.profile;
      base.startedAt = entry.capture.startedAt;
      base.run = {
        pid: entry.capture.exit.pid,
        exit: entry.capture.exit,
        durationMs: entry.capture.durationMs,
      };
      base.assessment = analysis.report;
    } else if (entry) {
      base.profile = entry.capture.profile;
      base.startedAt = entry.capture.startedAt;
      base.run = {
        pid: entry.capture.exit.pid,
        exitCode: entry.capture.exit.code,
        signal: entry.capture.exit.signal,
        issue: entry.capture.exit.issue,
        durationMs: entry.capture.durationMs,
      };
      base.conclusion = publicConclusion(analysis.report);
    }
    versions.push(base);
  }

  // Maintenance decision from the registered original/candidate pair.
  let comparison = null;
  const originalRef = ledger.versions.find(v => v.slot === 'original');
  const candidateRef = ledger.versions.find(v => v.slot === 'candidate');
  if (originalRef && candidateRef) {
    const left = entriesById.get(originalRef.caseId);
    const right = entriesById.get(candidateRef.caseId);
    if (left && right && left.digest === originalRef.digest && right.digest === candidateRef.digest) {
      try {
        if (independentlyRecorded(left, right)) {
          comparison = compactComparison(compareCases(left, right));
        }
      } catch (error) {
        comparison = { state: 'inconclusive', reason: error.message };
      }
    }
  }

  const releaseVersions = versions.filter(version => version.kind === 'release');
  const coverage = releaseVersions.length ? releaseVersions : versions;
  const signedCount = coverage.filter(version => version.signoff).length;
  const checkedCount = coverage.filter(version => version.lifecycle === 'signed-verified').length;
  const blockedCount = versions.filter(version =>
    version.gaps.some(gap => gap.severity === 'blocker')).length;
  const unsignedCount = coverage.length - signedCount;

  let state;
  if (versions.length === 0) state = 'empty';
  else if (signedCount === 0) state = 'pending-signoff';
  else if (signedCount < coverage.length) state = 'partially-signed';
  else if (checkedCount < signedCount) state = 'signed-pending-verification';
  else state = 'verified';

  const counts = {
    ticket,
    versions: versions.length,
    release: releaseVersions.length,
    attempt: versions.length - releaseVersions.length,
    signed: signedCount,
    unsigned: unsignedCount,
    checked: checkedCount,
    blocked: blockedCount,
    gapEntries: versions.reduce((sum, version) => sum + version.gaps.length, 0),
  };

  const access = roleView(role);
  const status = {
    schema: 1,
    kind: 'pulse-ticket-status',
    ticket: ledger.ticket,
    title: ledger.title,
    generatedAt: new Date().toISOString(),
    state,
    stateLabel: STATE_LABELS[state],
    headline: headline(state, counts),
    scopeNotice: '每个签发标识只绑定一个工单内的 caseId 与案卷 digest；后到的新证据不会改写旧签核的证明范围。',
    counts,
    maintenanceDecision: comparison,
    versions,
    ledger: {
      createdAt: ledger.createdAt,
      createdBy: ledger.createdBy,
      updatedAt: ledger.updatedAt,
    },
    access: {
      role: access.role,
      roleLabel: access.label,
      trustedLocal: access.trustedLocal,
      rawRunRecords: access.rawRunRecords,
      artifactBytes: access.artifactBytes,
      signOff: access.sign,
      independentCheck: access.verify,
      ticketWrite: access.ticketWrite,
      supportedEntry: 'node bin/pulse-bench.js ticket status <archive> <TICKET> [--as role]',
    },
  };

  return privileged ? status : redactDeep(status);
}
