// The bench archives only bounded little-endian x86-64 ELF images.
const ELF_HEADER = 64;
const PROGRAM_HEADER = 56;
const SECTION_HEADER = 64;
const SYMBOL_ENTRY = 24;
const MAX_HEADERS = 4096;
const MAX_SYMBOLS = 100_000;
const ADDRESS_LIMIT = 1n << 64n;

export const MAX_IMAGE_BYTES = 2 * 1024 * 1024;

function fail(message) {
  throw new Error('ELF: ' + message);
}

function windowOf(bytes, offset, size, label) {
  if (offset < 0n || size < 0n || offset + size > BigInt(bytes.length)) {
    fail(label + ' extends beyond the image');
  }
  return bytes.subarray(Number(offset), Number(offset + size));
}

function table(bytes, offset, count, width, minimum, label) {
  if (count < 1 || count > MAX_HEADERS || width < minimum) {
    fail('unsupported ' + label + ' layout');
  }
  return windowOf(bytes, offset, BigInt(count * width), label);
}

function header(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < ELF_HEADER || bytes.length > MAX_IMAGE_BYTES) {
    fail('image size outside evidence profile');
  }
  if (bytes.readUInt32BE() !== 0x7f454c46 || bytes[4] !== 2 || bytes[5] !== 1 || bytes[6] !== 1) {
    fail('expected ELF64 little-endian version 1');
  }
  const type = bytes.readUInt16LE(16);
  if (![2, 3].includes(type) || bytes.readUInt16LE(18) !== 62 || bytes.readUInt32LE(20) !== 1) {
    fail('unsupported machine, object type or version');
  }
  if (bytes.readUInt16LE(52) !== ELF_HEADER) {
    fail('unexpected ELF header size');
  }
  return {
    programOffset: bytes.readBigUInt64LE(32),
    sectionOffset: bytes.readBigUInt64LE(40),
    programSize: bytes.readUInt16LE(54),
    programCount: bytes.readUInt16LE(56),
    sectionSize: bytes.readUInt16LE(58),
    sectionCount: bytes.readUInt16LE(60),
  };
}

function readSegments(bytes, layout) {
  const data = table(
    bytes, layout.programOffset, layout.programCount,
    layout.programSize, PROGRAM_HEADER, 'program headers',
  );
  const loads = [];
  const notes = [];
  for (let i = 0; i < layout.programCount; i++) {
    const base = i * layout.programSize;
    const type = data.readUInt32LE(base);
    if (type !== 1 && type !== 4) continue;
    const offset = data.readBigUInt64LE(base + 8);
    const virtual = data.readBigUInt64LE(base + 16);
    const fileSize = data.readBigUInt64LE(base + 32);
    const memorySize = data.readBigUInt64LE(base + 40);
    const align = data.readBigUInt64LE(base + 48);
    const slice = windowOf(bytes, offset, fileSize, 'program segment');
    if (type === 4) {
      notes.push(slice);
      continue;
    }
    if (memorySize < fileSize || virtual + memorySize > ADDRESS_LIMIT) {
      fail('invalid load span');
    }
    if (align > 1n && ((align & (align - 1n)) !== 0n || (virtual - offset) % align !== 0n)) {
      fail('inconsistent load alignment');
    }
    loads.push({
      offset,
      fileSize,
      virtual,
      executable: Boolean(data.readUInt32LE(base + 4) & 1),
    });
  }
  if (!loads.some(segment => segment.executable && segment.fileSize > 0n)) {
    fail('image has no file-backed executable load');
  }
  return { loads, notes };
}

function aligned4(size) {
  return Math.ceil(size / 4) * 4;
}

function readBuildId(notes) {
  const candidates = new Set();
  for (const note of notes) {
    let cursor = 0;
    while (cursor < note.length) {
      if (note.length - cursor < 12) {
        if (note.subarray(cursor).every(byte => byte === 0)) break;
        fail('incomplete note header');
      }
      const nameSize = note.readUInt32LE(cursor);
      const descSize = note.readUInt32LE(cursor + 4);
      const type = note.readUInt32LE(cursor + 8);
      const nameStart = cursor + 12;
      const descStart = nameStart + aligned4(nameSize);
      const next = descStart + aligned4(descSize);
      if (next > note.length) fail('incomplete note record');
      const name = note.subarray(nameStart, nameStart + nameSize);
      if (type === 3 && name.equals(Buffer.from([71, 78, 85, 0]))) {
        if (descSize < 8 || descSize > 64) fail('unsupported GNU build identifier');
        candidates.add(note.subarray(descStart, descStart + descSize).toString('hex'));
      }
      cursor = next;
    }
  }
  if (candidates.size !== 1) fail('exactly one GNU build identifier is required');
  return candidates.values().next().value;
}

function readSections(bytes, layout) {
  if (!layout.sectionCount && !layout.sectionOffset) return [];
  const data = table(
    bytes, layout.sectionOffset, layout.sectionCount,
    layout.sectionSize, SECTION_HEADER, 'section headers',
  );
  return Array.from({ length: layout.sectionCount }, (_, i) => {
    const base = i * layout.sectionSize;
    return {
      type: data.readUInt32LE(base + 4),
      flags: data.readBigUInt64LE(base + 8),
      offset: data.readBigUInt64LE(base + 24),
      size: data.readBigUInt64LE(base + 32),
      link: data.readUInt32LE(base + 40),
      entrySize: data.readBigUInt64LE(base + 56),
    };
  });
}

function symbolName(strings, start) {
  if (start >= strings.length) fail('symbol name offset exceeds string table');
  const end = strings.indexOf(0, start);
  if (end < 0) fail('unterminated symbol name');
  const name = strings.toString('utf8', start, end);
  return /^[A-Za-z_.$][A-Za-z0-9_.$@-]{0,159}$/.test(name) ? name : null;
}

function readSymbols(bytes, sections, loads) {
  const symbols = new Map();
  let count = 0;
  for (const section of sections) {
    if (![2, 11].includes(section.type)) continue;
    if (section.entrySize !== BigInt(SYMBOL_ENTRY) || section.size % section.entrySize !== 0n) {
      fail('unsupported symbol table entry size');
    }
    const linked = sections[section.link];
    if (linked?.type !== 3) fail('symbol table has no string table');
    const data = windowOf(bytes, section.offset, section.size, 'symbol table');
    const strings = windowOf(bytes, linked.offset, linked.size, 'string table');
    count += data.length / SYMBOL_ENTRY;
    if (count > MAX_SYMBOLS) fail('symbol budget exceeded');
    for (let base = 0; base < data.length; base += SYMBOL_ENTRY) {
      const target = sections[data.readUInt16LE(base + 6)];
      if ((data[base + 4] & 15) !== 2 || !target || !(target.flags & 4n)) continue;
      const start = data.readBigUInt64LE(base + 8);
      const length = data.readBigUInt64LE(base + 16);
      if (!length || !loads.some(segment =>
        segment.executable && start >= segment.virtual &&
        start + length <= segment.virtual + segment.fileSize
      )) continue;
      const name = symbolName(strings, data.readUInt32LE(base));
      if (name) symbols.set(name + ':' + start + ':' + length, { name, start, length });
    }
  }
  return Array.from(symbols.values());
}

export function inspectImage(bytes) {
  const layout = header(bytes);
  const { loads, notes } = readSegments(bytes, layout);
  return {
    loads,
    buildId: readBuildId(notes),
    symbols: readSymbols(bytes, readSections(bytes, layout), loads),
  };
}

export function locateFileOffset(image, offset) {
  const candidates = image.loads.filter(segment =>
    segment.executable && offset >= segment.offset && offset < segment.offset + segment.fileSize,
  );
  const positions = new Set(candidates.map(segment => segment.virtual + offset - segment.offset));
  if (positions.size !== 1) return { state: positions.size ? 'ambiguous-load' : 'outside-code' };
  const virtual = positions.values().next().value;
  const names = image.symbols
    .filter(symbol => virtual >= symbol.start && virtual < symbol.start + symbol.length)
    .map(symbol => symbol.name);
  return {
    state: 'attributed',
    virtual: virtual.toString(16),
    names: Array.from(new Set(names)).sort(),
  };
}

