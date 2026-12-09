const ROW = /^([0-9a-f]{1,16})-([0-9a-f]{1,16}) ([r-][w-][x-][ps]) ([0-9a-f]{1,16}) ([0-9a-f]{1,8}):([0-9a-f]{1,8}) +([0-9]{1,20})(?: +(.*))?$/;
const MAX_ADDRESS = 1n << 64n;

export function decodeMap(row) {
  const match = ROW.exec(row);
  if (!match) throw new Error('invalid Linux mapping row');
  const [, low, high, flags, startOffset, major, minor, number, name = ''] = match;
  const start = BigInt('0x' + low);
  const end = BigInt('0x' + high);
  const offset = BigInt('0x' + startOffset);
  const inode = BigInt(number);
  if (start >= end || offset + end - start > MAX_ADDRESS || inode >= MAX_ADDRESS) {
    throw new Error('invalid Linux mapping interval');
  }
  return {
    start,
    end,
    executable: flags[2] === 'x',
    offset,
    device: BigInt('0x' + major).toString(16) + ':' + BigInt('0x' + minor).toString(16),
    inode: inode.toString(),
    name,
    deleted: name.endsWith(' (deleted)'),
  };
}

export function buildMapIndex(rows) {
  const sorted = [...rows].sort((left, right) => left.start < right.start ? -1 : 1);
  for (let index = 1; index < sorted.length; index++) {
    if (sorted[index - 1].end > sorted[index].start) {
      throw new Error('overlapping mappings in a single snapshot');
    }
  }
  return sorted;
}

export function locateMap(index, pc) {
  let low = 0;
  let high = index.length;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    const candidate = index[mid];
    if (pc < candidate.start) high = mid;
    else if (pc >= candidate.end) low = mid + 1;
    else return candidate;
  }
  return null;
}

