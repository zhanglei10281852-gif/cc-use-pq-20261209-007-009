import assert from 'node:assert/strict';
import test from 'node:test';
import { decodeCapture, MAX_STDOUT } from '../acquisition/protocol.js';
import { buildMapIndex, decodeMap, locateMap } from '../acquisition/maps.js';

const mapLine = '0000000000400000-0000000000401000 r-xp 00001000 08:03 123   /lab/bench part';
const mapTwo = '0000000000401000-0000000000402000 r--p 00002000 08:03 123   /lab/bench part';
const step = [
  'BEGIN warmup 12',
  'MAP ' + mapLine,
  'MAP ' + mapTwo,
  'HIT reference 400210',
  'END warmup 36 36',
];
const buffer = lines => Buffer.from(lines.join('\n') + '\n');
const decode = (...lines) => decodeCapture(buffer(lines));
const valid = () => ['BENCH 1 733', ...step, 'DONE'];

test('mapping identity is normalized without losing pathname spaces', () => {
  const mapping = decodeMap(mapLine);
  assert.equal(mapping.start, 0x400000n);
  assert.equal(mapping.end, 0x401000n);
  assert.equal(mapping.offset, 0x1000n);
  assert.equal(mapping.name, '/lab/bench part');
  assert.equal(mapping.device, '8:3');
  assert.equal(mapping.inode, '123');
  assert.equal(mapping.executable, true);
  assert.equal(mapping.deleted, false);
});

test('maps distinguish unnamed and Linux deleted files', () => {
  const deleted = decodeMap('1000-2000 r-xp 0000 00:12 45 /lab/item (deleted)');
  const anonymous = decodeMap('2000-3000 r-xp 0000 00:00 0 ');
  const stack = decodeMap('3000-4000 rw-p 0000 00:00 0 [stack]');
  assert.equal(deleted.deleted, true);
  assert.equal(anonymous.name, '');
  assert.equal(anonymous.inode, '0');
  assert.equal(stack.name, '[stack]');
  assert.equal(stack.executable, false);
});

test('maps resolve first byte and keep adjacent regions half-open', () => {
  const left = decodeMap(mapLine);
  const right = decodeMap(mapTwo);
  const index = buildMapIndex([right, left]);
  assert.equal(locateMap(index, 0x3fffffn), null);
  assert.equal(locateMap(index, 0x400000n), left);
  assert.equal(locateMap(index, 0x400fffn), left);
  assert.equal(locateMap(index, 0x401000n), right);
  assert.equal(locateMap(index, 0x402000n), null);
});

test('maps keep high virtual addresses exact and reject overflowing offsets', () => {
  const high = decodeMap('ffffffffff600000-ffffffffff601000 --xp 0000 00:00 0 [vsyscall]');
  assert.equal(high.start, 0xffffffffff600000n);
  assert.equal(locateMap([high], high.start + 1n), high);
  assert.throws(() => decodeMap('1000-2000 r-xp ffffffffffffffff 00:00 0'), /interval/);
  assert.throws(() => decodeMap('2000-1000 r-xp 0000 00:00 0'), /interval/);
  assert.throws(() => decodeMap('1000-1000 r-xp 0000 00:00 0'), /interval/);
});

test('kernel map snapshot rejects overlap even when rows arrive out of order', () => {
  const small = decodeMap('2000-3000 r-xp 0000 00:00 0');
  const large = decodeMap('1000-4000 r-xp 0000 00:00 0');
  assert.throws(() => buildMapIndex([small, large]), /overlapping/);
  assert.throws(() => buildMapIndex([small, small]), /overlapping/);
  assert.deepEqual(buildMapIndex([]), []);
});

test('completed protocol preserves separate gauge values and original virtual address', () => {
  const result = decode(...valid());
  assert.equal(result.pid, 733);
  assert.equal(result.integrity, 'complete');
  assert.equal(result.ended, true);
  assert.equal(result.steps.length, 1);
  const [warmup] = result.steps;
  assert.equal(warmup.name, 'warmup');
  assert.equal(warmup.reference, 36);
  assert.equal(warmup.measured, 36);
  assert.deepEqual(warmup.anchors, [{ label: 'reference', pc: 0x400210n }]);
});

test('terminal text without line feed cannot seal an interrupted capture', () => {
  const result = decodeCapture(Buffer.from(['BENCH 1 733', ...step, 'DONE'].join('\n')));
  assert.equal(result.integrity, 'partial');
  assert.equal(result.ended, false);
  assert.equal(result.steps.length, 1);
  assert.match(result.issue, /mid-record/);
});

test('unclosed phase cannot lend its maps, measurements or observations to the prefix', () => {
  const result = decode('BENCH 1 733', ...step, 'BEGIN reload -7',
    'MAP ' + mapLine, 'HIT probe 400210');
  assert.equal(result.integrity, 'partial');
  assert.equal(result.steps.length, 1);
  assert.equal(result.steps[0].anchors[0].label, 'reference');
  assert.equal(result.issue, 'unsealed step: reload');
});

test('separate snapshots are scoped to their own phases', () => {
  const result = decode('BENCH 1 733', ...step, 'BEGIN reload -7',
    'MAP ' + mapTwo, 'HIT probe 401000', 'END reload -21 -17', 'DONE');
  assert.equal(result.integrity, 'complete');
  assert.equal(result.steps[1].maps.length, 1);
  assert.equal(result.steps[1].maps[0].start, 0x401000n);
  assert.equal(result.steps[1].input, -7);
  assert.equal(result.steps[1].reference, -21);
  assert.equal(result.steps[1].measured, -17);
});

test('overlapping snapshots fail before that step becomes admissible', () => {
  const result = decode('BENCH 1 733', ...step, 'BEGIN reload -7',
    'MAP ' + mapLine, 'MAP ' + mapLine, 'HIT probe 400210', 'END reload -21 -21', 'DONE');
  assert.equal(result.integrity, 'invalid');
  assert.equal(result.steps.length, 1);
  assert.match(result.issue, /overlapping mappings/);
});

test('frame boundaries detect mid-step mapping change and out-of-order observations', () => {
  const afterHit = decode('BENCH 1 733', ...step.slice(0, -1), 'MAP ' + mapLine);
  const missingMaps = decode('BENCH 1 733', 'BEGIN warmup 12', 'HIT reference 400210');
  assert.match(afterHit.issue, /changed after observation/);
  assert.match(missingMaps.issue, /before the mapping snapshot/);
  assert.equal(afterHit.steps.length + missingMaps.steps.length, 0);
});

test('malformed step closure never replaces a previously sealed duplicate', () => {
  const mismatch = decode('BENCH 1 733', ...step.slice(0, -1), 'END reload 36 36');
  const reused = decode('BENCH 1 733', ...step, ...step, 'DONE');
  assert.match(mismatch.issue, /closing does not match/);
  assert.equal(mismatch.steps.length, 0);
  assert.match(reused.issue, /step name reused/);
  assert.equal(reused.steps.length, 1);
});

test('trailing bytes after DONE invalidate the trace even without a final newline', () => {
  const payload = Buffer.concat([buffer(valid()), Buffer.from('HIT probe 400210')]);
  const result = decodeCapture(payload);
  assert.equal(result.integrity, 'invalid');
  assert.match(result.issue, /bytes after terminal marker/);
  assert.equal(result.steps.length, 1);
});

test('record budgets are applied before allocating unbounded protocol state', () => {
  const raw = decodeCapture(Buffer.alloc(MAX_STDOUT + 1, 32));
  const line = decode('BENCH 1 733', 'A'.repeat(4097));
  const rows = decode('BENCH 1 733', 'BEGIN warmup 12', ...Array(257).fill('MAP ' + mapLine));
  const hits = decode('BENCH 1 733', 'BEGIN warmup 12', 'MAP ' + mapLine,
    ...Array(65).fill('HIT reference 400210'));
  assert.match(raw.issue, /capture size/);
  assert.match(line.issue, /line exceeds/);
  assert.match(rows.issue, /mapping row limit/);
  assert.match(hits.issue, /observation limit/);
});

test('bad UTF-8 and out-of-range signed measurements remain distinguishable', () => {
  const garbage = decodeCapture(Buffer.concat([buffer(['BENCH 1 733']), Buffer.from([255, 10])]));
  const value = decode('BENCH 1 733', ...step.slice(0, -1), 'END warmup 36 2147483648');
  assert.equal(garbage.integrity, 'invalid');
  assert.match(garbage.issue, /record 2: .*utf-8/i);
  assert.match(value.issue, /outside signed 32-bit range/);
  assert.equal(value.steps.length, 0);
});

