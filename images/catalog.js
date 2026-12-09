import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open, realpath } from 'node:fs/promises';
import path from 'node:path';
import { inspectImage, locateFileOffset, MAX_IMAGE_BYTES } from './elf.js';
import { locateMap } from '../acquisition/maps.js';

const NAME = /^[a-z][a-z0-9.-]{0,39}$/;
const DEVICE = /^[a-f0-9]{1,8}:[a-f0-9]{1,8}$/;
const INODE = /^[1-9][0-9]{0,19}$/;
export const MAX_IMAGES = 8;

export function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function deviceId(device) {
  const major = ((device >> 8n) & 0xfffn) | ((device >> 32n) & 0xfffff000n);
  const minor = (device & 0xffn) | ((device >> 12n) & 0xffffff00n);
  return major.toString(16) + ':' + minor.toString(16);
}

function identity(stats) {
  return { device: deviceId(stats.dev), inode: stats.ino.toString() };
}

function checkPath(filename) {
  return typeof filename === 'string' && filename.startsWith('/') && filename.length <= 1024 &&
    path.posix.normalize(filename) === filename && !/[\u0000-\u001f\u007f]/u.test(filename) &&
    !filename.endsWith(' (deleted)');
}

function fileChanged(before, after) {
  return before.dev !== after.dev || before.ino !== after.ino || before.size !== after.size ||
    before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs;
}

export async function snapshotImage(filename, name) {
  const canonical = await realpath(filename);
  if (!checkPath(canonical) || !NAME.test(name)) throw new Error('invalid fixture image location');
  const file = await open(canonical, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await file.stat({ bigint: true });
    if (!before.isFile() || before.size < 64n || before.size > BigInt(MAX_IMAGE_BYTES)) {
      throw new Error('fixture is not an ELF image within the evidence size limit');
    }
    const bytes = Buffer.alloc(Number(before.size));
    let cursor = 0;
    while (cursor < bytes.length) {
      const { bytesRead } = await file.read(bytes, cursor, bytes.length - cursor, cursor);
      if (!bytesRead) throw new Error('fixture shortened while being read');
      cursor += bytesRead;
    }
    if (fileChanged(before, await file.stat({ bigint: true }))) {
      throw new Error('fixture changed while being read');
    }
    const profile = inspectImage(bytes);
    return {
      name,
      filename: canonical,
      ...identity(before),
      sha256: sha256(bytes),
      buildId: profile.buildId,
      bytes,
    };
  } finally {
    await file.close();
  }
}

export function createCatalog(images) {
  if (!Array.isArray(images) || images.length === 0 || images.length > MAX_IMAGES) {
    throw new Error('invalid image inventory size');
  }
  const paths = new Map();
  const aliases = new Set();
  const names = new Set();
  for (const image of images) {
    if (!NAME.test(image.name) || !checkPath(image.filename) ||
        !DEVICE.test(image.device) || !INODE.test(image.inode)) {
      throw new Error('invalid archived image identity');
    }
    const key = image.device + '/' + image.inode;
    if (names.has(image.name) || paths.has(image.filename) || aliases.has(key)) {
      throw new Error('duplicate archived image identity');
    }
    const profile = inspectImage(image.bytes);
    if (image.sha256 !== sha256(image.bytes) || image.buildId !== profile.buildId) {
      throw new Error('archived image digest or identifier does not match its bytes');
    }
    paths.set(image.filename, { image, profile });
    aliases.add(key);
    names.add(image.name);
  }
  return paths;
}

export function attributeAnchor(maps, catalog, pc) {
  const map = locateMap(maps, pc);
  if (!map) return { state: 'unmapped' };
  if (!map.executable) return { state: 'non-executable' };
  if (map.deleted) return { state: 'deleted-mapping' };
  if (!map.inode || map.inode === '0' || !map.name.startsWith('/')) {
    return { state: 'anonymous-code' };
  }
  const item = catalog.get(map.name);
  if (!item) return { state: 'image-unavailable' };
  if (map.inode !== item.image.inode || map.device !== item.image.device) {
    return { state: 'image-identity-mismatch' };
  }
  const offset = map.offset + pc - map.start;
  const result = locateFileOffset(item.profile, offset);
  if (result.state !== 'attributed') return result;
  return {
    ...result,
    offset: offset.toString(16),
    image: item.image.name,
    buildId: item.image.buildId,
    sha256: item.image.sha256,
  };
}

