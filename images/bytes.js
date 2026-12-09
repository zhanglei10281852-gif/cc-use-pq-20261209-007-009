import { createHash } from 'node:crypto';
import { inspectImage } from './elf.js';

const HEX = /^[a-f0-9]{1,16}$/;
const RADIUS = 12;
const HASH_PREFIX = 'pulse-bench-code-window:v1\n';

function fromHex(raw, label) {
  if (typeof raw !== 'string' || !HEX.test(raw)) throw new Error('invalid ' + label);
  return BigInt('0x' + raw);
}

function findLoad(profile, offset, virtual) {
  const candidates = profile.loads.filter(segment =>
    segment.executable && offset >= segment.offset && offset < segment.offset + segment.fileSize &&
    virtual === segment.virtual + offset - segment.offset,
  );
  if (!candidates.length) throw new Error('observation no longer has its recorded executable range');
  const bounds = new Set(candidates.map(candidate => candidate.offset + ':' + candidate.fileSize));
  if (bounds.size !== 1) throw new Error('observation has multiple distinct code ranges');
  return candidates[0];
}

function symbolRange(profile, anchor, segment) {
  const matched = profile.symbols.filter(symbol =>
    anchor.names.includes(symbol.name) &&
    anchor.virtual >= symbol.start && anchor.virtual < symbol.start + symbol.length,
  );
  if (!matched.length) return null;
  const starts = new Set(matched.map(symbol => symbol.start));
  const lengths = new Set(matched.map(symbol => symbol.length));
  if (starts.size > 1 || lengths.size > 1) return null;
  const [symbol] = matched;
  return {
    start: segment.offset + symbol.start - segment.virtual,
    end: segment.offset + symbol.start + symbol.length - segment.virtual,
  };
}

function fingerprint(bytes, relativeOffset) {
  return createHash('sha256')
    .update(HASH_PREFIX)
    .update(String(relativeOffset) + '\n')
    .update(bytes)
    .digest('hex');
}

export function inspectObservation(observation, image) {
  if (!observation || observation.state !== 'attributed') {
    throw new Error('code window requires attributed evidence');
  }
  if (!image || image.name !== observation.image || image.sha256 !== observation.sha256 ||
      image.buildId !== observation.buildId) {
    throw new Error('wrong archived image for the observation');
  }
  const profile = inspectImage(image.bytes);
  const offset = fromHex(observation.offset, 'observed file offset');
  const virtual = fromHex(observation.virtual, 'observed ELF virtual address');
  const load = findLoad(profile, offset, virtual);
  const range = symbolRange(profile, { names: observation.names, virtual }, load) ?? {
    start: load.offset,
    end: load.offset + load.fileSize,
  };
  const padding = BigInt(RADIUS);
  const start = offset - range.start < padding ? range.start : offset - padding;
  const end = range.end - offset <= padding ? range.end : offset + padding + 1n;
  const bytes = image.bytes.subarray(Number(start), Number(end));
  const index = Number(offset - start);
  return {
    regionOffset: start.toString(16),
    anchorIndex: index,
    size: bytes.length,
    hex: bytes.toString('hex'),
    fingerprint: fingerprint(bytes, index),
  };
}

function place(step, role, inventory) {
  const selected = step.observations.filter(observation => observation.role === role);
  if (selected.length !== 1) {
    return { step: step.name, role, state: selected.length ? 'ambiguous-role' : 'missing-role' };
  }
  const [observation] = selected;
  if (observation.state !== 'attributed') {
    return { step: step.name, role, state: observation.state };
  }
  if (step.proof !== 'attributed') {
    return { step: step.name, role, state: 'unresolved-step' };
  }
  const window = inspectObservation(observation, inventory.get(observation.image));
  return {
    step: step.name,
    role,
    state: 'available',
    identity: {
      name: observation.image,
      buildId: observation.buildId,
      sha256: observation.sha256,
      symbols: observation.names,
    },
    window,
  };
}

export function observationWindows(assessment, capture, role) {
  if (role !== 'probe' && role !== 'reference') throw new Error('unknown observation role');
  if (assessment.session.state === 'invalid') throw new Error('invalid capture cannot supply code windows');
  const inventory = new Map(capture.images.map(image => [image.name, image]));
  return assessment.steps.map(step => place(step, role, inventory));
}

