import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { decodeMap } from '../acquisition/maps.js';
import { attributeAnchor, createCatalog, snapshotImage } from '../images/catalog.js';
import { inspectImage, locateFileOffset, MAX_IMAGE_BYTES } from '../images/elf.js';
import { buildPath } from '../instrument/build.js';

const imageFile = name => path.join(buildPath, name);

function executableSymbol(profile, name) {
  const symbol = profile.symbols.find(item => item.name === name);
  assert.ok(symbol, name + ' is present in the build');
  const segment = profile.loads.find(item =>
    item.executable && symbol.start >= item.virtual && symbol.start < item.virtual + item.fileSize);
  assert.ok(segment, 'executable file-backed symbol');
  return { symbol, segment, offset: segment.offset + symbol.start - segment.virtual };
}

function mapping(image, offset, pcBase = 0x500000000000n) {
  return {
    start: pcBase,
    end: pcBase + 0x1000n,
    offset,
    executable: true,
    device: image.device,
    inode: image.inode,
    name: image.filename,
    deleted: false,
  };
}

test('compiled position-independent images expose distinct ELF notes for the two probes', async () => {
  const first = inspectImage(await readFile(imageFile('reference.so')));
  const second = inspectImage(await readFile(imageFile('offset.so')));
  assert.match(first.buildId, /^[a-f0-9]{40}$/);
  assert.match(second.buildId, /^[a-f0-9]{40}$/);
  assert.notEqual(first.buildId, second.buildId);
  const ref = executableSymbol(first, 'probe_response');
  const offset = executableSymbol(second, 'probe_response');
  assert.equal(ref.offset, offset.offset, 'address equality alone would lose ownership');
});

test('PIE file offset is translated to a symbol and segment-local virtual address', async () => {
  const image = inspectImage(await readFile(imageFile('pulse-bench')));
  const { offset, symbol } = executableSymbol(image, 'bench_reference');
  assert.deepEqual(locateFileOffset(image, offset), {
    state: 'attributed',
    virtual: symbol.start.toString(16),
    names: ['bench_reference'],
  });
  const last = locateFileOffset(image, offset + symbol.length - 1n);
  assert.ok(last.names.includes('bench_reference'));
  assert.ok(!(locateFileOffset(image, offset + symbol.length).names ?? []).includes('bench_reference'));
});

test('end of file-backed executable segment cannot claim an adjacent data range', async () => {
  const image = inspectImage(await readFile(imageFile('reference.so')));
  const { segment } = executableSymbol(image, 'probe_response');
  const end = segment.offset + segment.fileSize;
  assert.equal(locateFileOffset(image, end - 1n).state, 'attributed');
  assert.equal(locateFileOffset(image, end).state, 'outside-code');
});

test('ambiguous executable loads do not silently choose the first translation', () => {
  const shared = { offset: 0n, fileSize: 8n, executable: true };
  const image = {
    loads: [{ ...shared, virtual: 32n }, { ...shared, virtual: 64n }],
    symbols: [],
  };
  assert.deepEqual(locateFileOffset(image, 7n), { state: 'ambiguous-load' });
  assert.deepEqual(locateFileOffset(image, 8n), { state: 'outside-code' });
});

test('malformed ELF offsets and header layouts cannot escape file bounds', async () => {
  const bytes = await readFile(imageFile('pulse-bench'));
  for (const length of [0, 63, 82]) {
    assert.throws(() => inspectImage(bytes.subarray(0, length)), /ELF:/);
  }
  const layout = Buffer.from(bytes);
  layout.writeBigUInt64LE(0xfffffffffffffff0n, 32);
  assert.throws(() => inspectImage(layout), /extends beyond/);
  assert.throws(() => inspectImage(Buffer.alloc(MAX_IMAGE_BYTES + 1)), /size outside/);
});

test('ELF readers handle unsupported machine and missing build identity before attribution', async () => {
  const bytes = await readFile(imageFile('reference.so'));
  const machine = Buffer.from(bytes);
  machine.writeUInt16LE(183, 18);
  assert.throws(() => inspectImage(machine), /unsupported machine/);
  const missing = Buffer.from(bytes);
  const gnu = missing.indexOf(Buffer.from([71, 78, 85, 0]));
  assert.ok(gnu > 0);
  missing[gnu] = 0;
  assert.throws(() => inspectImage(missing), /build identifier/);
});

test('mapping identity must agree with the archived bytes as well as the pathname', async () => {
  const image = await snapshotImage(imageFile('reference.so'), 'reference.so');
  const profile = inspectImage(image.bytes);
  const catalog = createCatalog([image]);
  const { offset } = executableSymbol(profile, 'probe_response');
  const map = mapping(image, offset);
  const verified = attributeAnchor([map], catalog, map.start);
  assert.equal(verified.state, 'attributed');
  assert.equal(verified.buildId, image.buildId);
  assert.equal(verified.sha256, image.sha256);
  const wrongInode = { ...map, inode: (BigInt(map.inode) + 1n).toString() };
  const wrongDevice = { ...map, device: map.device + '0' };
  assert.equal(attributeAnchor([wrongInode], catalog, map.start).state, 'image-identity-mismatch');
  assert.equal(attributeAnchor([wrongDevice], catalog, map.start).state, 'image-identity-mismatch');
});

test('deleted, anonymous, unknown and non-executable observations stay distinct', async () => {
  const image = await snapshotImage(imageFile('offset.so'), 'offset.so');
  const catalog = createCatalog([image]);
  const mark = 0x1000n;
  const deleted = decodeMap('1000-2000 r-xp 0000 00:01 32 /tmp/a (deleted)');
  const anonymous = decodeMap('1000-2000 r-xp 0000 00:00 0');
  const unknown = decodeMap('1000-2000 r-xp 0000 00:01 32 /tmp/a');
  const nonexec = decodeMap('1000-2000 r--p 0000 00:01 32 /tmp/a');
  assert.equal(attributeAnchor([], catalog, mark).state, 'unmapped');
  assert.equal(attributeAnchor([deleted], catalog, mark).state, 'deleted-mapping');
  assert.equal(attributeAnchor([anonymous], catalog, mark).state, 'anonymous-code');
  assert.equal(attributeAnchor([unknown], catalog, mark).state, 'image-unavailable');
  assert.equal(attributeAnchor([nonexec], catalog, mark).state, 'non-executable');
});

test('the same virtual address can bind to different image identities across snapshots', async () => {
  const original = await snapshotImage(imageFile('reference.so'), 'reference.so');
  const alternative = await snapshotImage(imageFile('offset.so'), 'offset.so');
  const catalog = createCatalog([original, alternative]);
  const a = executableSymbol(inspectImage(original.bytes), 'probe_response');
  const b = executableSymbol(inspectImage(alternative.bytes), 'probe_response');
  const oldMap = mapping(original, a.offset);
  const newMap = mapping(alternative, b.offset);
  assert.equal(oldMap.start, newMap.start);
  const left = attributeAnchor([oldMap], catalog, oldMap.start);
  const right = attributeAnchor([newMap], catalog, newMap.start);
  assert.equal(left.image, 'reference.so');
  assert.equal(right.image, 'offset.so');
  assert.notEqual(left.buildId, right.buildId);
});

test('catalog rejects aliasing and changing the digest while retaining the build identifier', async () => {
  const image = await snapshotImage(imageFile('offset.so'), 'offset.so');
  assert.throws(() => createCatalog([image, { ...image, name: 'other.so' }]), /duplicate/);
  assert.throws(() => createCatalog([image, { ...image, filename: '/another/offset.so' }]), /duplicate/);
  assert.throws(() => createCatalog([{ ...image, sha256: '0'.repeat(64) }]), /does not match/);
  assert.throws(() => createCatalog([{ ...image, filename: '/tmp/../lab/offset.so' }]), /invalid/);
});

