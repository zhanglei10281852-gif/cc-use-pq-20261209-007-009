import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, renameSync, rmSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const projectRoot = fileURLToPath(new URL('../', import.meta.url));
export const buildPath = path.join(projectRoot, 'build');

function compile(args) {
  const child = spawnSync('/usr/bin/gcc', args, {
    cwd: projectRoot,
    stdio: 'inherit',
    timeout: 30_000,
  });
  if (child.error) throw child.error;
  if (child.status !== 0) {
    throw new Error('The bench fixture compiler failed: ' + (child.signal ?? child.status));
  }
}

function verifyCompiler() {
  const result = spawnSync('/usr/bin/gcc', ['-dumpfullversion'], { encoding: 'utf8', timeout: 5000 });
  if (result.error) throw result.error;
  if (result.status !== 0 || result.stdout.trim() !== '12.2.0') {
    throw new Error('Native fixtures require GCC 12.2.0');
  }
  const linker = spawnSync('/usr/bin/ld', ['--version'], { encoding: 'utf8', timeout: 5000 });
  if (linker.error) throw linker.error;
  if (linker.status !== 0 || !linker.stdout.split('\n', 1)[0].endsWith(' 2.40')) {
    throw new Error('Native fixtures require GNU binutils 2.40');
  }
}

export function buildFixtures() {
  if (process.platform !== 'linux' || process.arch !== 'x64') {
    throw new Error('The pulse bench uses Linux x86-64 ELF fixtures');
  }
  verifyCompiler();
  mkdirSync(buildPath, { recursive: true });
  const staging = mkdtempSync(path.join(buildPath, '.compile-'));
  try {
    const flags = ['-O2', '-Wall', '-Wextra', '-Werror', '-Wl,--build-id=sha1'];
    compile([
      ...flags, '-fPIE', '-pie', '-rdynamic',
      'instrument/bench.S', '-ldl', '-o', path.join(staging, 'pulse-bench'),
    ]);
    for (const [name, bias] of [['reference.so', 0], ['offset.so', 4]]) {
      compile([
        ...flags, '-fPIC', '-shared', '-DPROBE_BIAS=' + bias,
        'instrument/probe.S', '-o', path.join(staging, name),
      ]);
    }
    for (const name of ['pulse-bench', 'reference.so', 'offset.so']) {
      renameSync(path.join(staging, name), path.join(buildPath, name));
    }
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  buildFixtures();
}

