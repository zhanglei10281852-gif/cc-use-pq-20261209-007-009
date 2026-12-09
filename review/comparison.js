import { assess } from './assessment.js';
import { observationWindows } from '../images/bytes.js';

function materialize(entry) {
  const report = assess(entry.capture);
  return {
    report,
    caseId: entry.caseId,
    digest: entry.digest,
    steps: new Map(report.steps.map(step => [step.name, step])),
    windows: report.session.state === 'invalid' ? new Map() :
      new Map(observationWindows(report, entry.capture, 'probe').map(item => [item.step, item])),
  };
}

function identify(left, right) {
  return {
    image: left.identity.sha256 === right.identity.sha256 ? 'same-file' : 'different-file',
    entryBytes: left.window.fingerprint === right.window.fingerprint ? 'equal' : 'different',
  };
}

function view(window) {
  if (!window) return null;
  return window.state === 'available' ? {
    state: window.state,
    buildId: window.identity.buildId,
    sha256: window.identity.sha256,
    fingerprint: window.window.fingerprint,
  } : { state: window.state };
}

function missingSide(left, right) {
  if (left?.state !== 'available' && right?.state !== 'available') return 'both-unavailable';
  return left?.state === 'available' ? 'candidate-unavailable' : 'reference-unavailable';
}

function comparableSteps(reference, candidate) {
  const labels = new Set([...reference.steps.keys(), ...candidate.steps.keys()]);
  const rows = [];
  for (const label of labels) {
    const left = reference.windows.get(label);
    const right = candidate.windows.get(label);
    const paired = left?.state === 'available' && right?.state === 'available';
    const referenceStep = reference.steps.get(label);
    const candidateStep = candidate.steps.get(label);
    const sameInput = referenceStep && candidateStep && referenceStep.input === candidateStep.input;
    const gauge = sameInput ? {
      input: referenceStep.input,
      reference: referenceStep.gauge.sampled,
      candidate: candidateStep.gauge.sampled,
      difference: candidateStep.gauge.sampled - referenceStep.gauge.sampled,
    } : null;
    rows.push({
      step: label,
      reference: view(left),
      candidate: view(right),
      code: paired && sameInput ? identify(left, right) : {
        image: paired ? 'different-input' : missingSide(left, right),
        entryBytes: 'unknown',
      },
      gauge,
    });
  }
  return rows;
}

function summarize(rows, before, after) {
  const counts = { sameImage: 0, switchedImage: 0, entryDifference: 0, gaugeDifference: 0, lackingProof: 0 };
  for (const row of rows) {
    if (row.code.image === 'same-file') counts.sameImage++;
    else if (row.code.image === 'different-file') counts.switchedImage++;
    else counts.lackingProof++;
    if (row.code.entryBytes === 'different') counts.entryDifference++;
    if (row.gauge?.difference) counts.gaugeDifference++;
  }
  if (before.state === 'invalid' || after.state === 'invalid') {
    return { state: 'invalid-case', counts };
  }
  const complete = before.state === 'sealed' && after.state === 'sealed' && counts.lackingProof === 0;
  if (!complete) return { state: 'inconclusive', counts };
  if (counts.switchedImage || counts.entryDifference || counts.gaugeDifference) {
    return { state: 'change-observed', counts };
  }
  return { state: 'no-observed-change', counts };
}

export function independentlyRecorded(referenceEntry, candidateEntry) {
  const left = referenceEntry.capture;
  const right = candidateEntry.capture;
  return referenceEntry.caseId !== candidateEntry.caseId && referenceEntry.digest !== candidateEntry.digest &&
    (left.exit.pid !== right.exit.pid || left.startedAt !== right.startedAt || !left.stdout.equals(right.stdout));
}

export function compareCases(referenceEntry, candidateEntry) {
  if (!independentlyRecorded(referenceEntry, candidateEntry)) {
    throw new Error('comparison requires two independently recorded cases');
  }
  const reference = materialize(referenceEntry);
  const candidate = materialize(candidateEntry);
  const rows = comparableSteps(reference, candidate);
  return {
    schema: 1,
    reference: {
      caseId: reference.caseId,
      digest: reference.digest,
      disposition: reference.report.disposition,
      session: reference.report.session,
    },
    candidate: {
      caseId: candidate.caseId,
      digest: candidate.digest,
      disposition: candidate.report.disposition,
      session: candidate.report.session,
    },
    result: summarize(rows, reference.report.session, candidate.report.session),
    rows,
  };
}

