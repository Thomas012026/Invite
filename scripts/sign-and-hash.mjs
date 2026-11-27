#!/usr/bin/env node
/**
 * sign-and-hash.mjs
 *
 * Verifies Authenticode / codesign, computes SHA-256, and writes a
 * registry entry that points the Worker at the GitHub Release asset.
 *
 * Usage:
 *   node scripts/sign-and-hash.mjs dist/InviteRecorder-Setup.exe \
 *     --owner your-org --repo invite-recorder --tag v1.4.2
 */
import { createHash } from 'node:crypto';
import { readFile, writeFile, stat, mkdir } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { dirname, basename, resolve } from 'node:path';

const pexec = promisify(execFile);

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      const v = argv[++i];
      out[k] = v;
    } else out._.push(a);
  }
  return out;
}
const args = parseArgs(process.argv.slice(2));
const filePath = args._[0];
if (!filePath) {
  console.error('Usage: node scripts/sign-and-hash.mjs <file> --owner O --repo R --tag T');
  process.exit(2);
}
const abs = resolve(filePath);
const fileName = basename(abs);
const fileId = process.env.FILE_ID || 'invite-recorder-setup';
const allowUnsigned = process.env.ALLOW_UNSIGNED === '1';

const owner = args.owner || process.env.GH_OWNER;
const repo = args.repo || process.env.GH_REPO;
const tag = args.tag || process.env.GH_TAG;
if (!owner || !repo || !tag) {
  console.error('❌ --owner, --repo, and --tag are required (or set GH_OWNER/GH_REPO/GH_TAG).');
  process.exit(2);
}

async function sha256(path) {
  const buf = await readFile(path);
  return createHash('sha256').update(buf).digest('hex');
}

async function detectSignature(path) {
  const platform = process.platform;
  if (platform === 'win32') {
    try {
      await pexec('signtool', ['verify', '/pa', '/q', path], { windowsHide: true });
      const { stdout } = await pexec(
        'powershell',
        ['-NoProfile', '-Command',
          `(Get-AuthenticodeSignature -FilePath '${path.replace(/'/g, "''")}').SignerCertificate.Subject`],
        { windowsHide: true }
      );
      return { signed: true, publisher: stdout.trim() || null };
    } catch { return { signed: false, publisher: null }; }
  }
  if (platform === 'darwin') {
    try {
      await pexec('codesign', ['--verify', '--deep', '--strict', path]);
      return { signed: true, publisher: 'Apple Developer ID' };
    } catch { return { signed: false, publisher: null }; }
  }
  try {
    await pexec('osslsigncode', ['verify', '-in', path]);
    return { signed: true, publisher: null };
  } catch { return { signed: false, publisher: null }; }
}

const [hash, sig, info] = await Promise.all([sha256(abs), detectSignature(abs), stat(abs)]);

if (!sig.signed && !allowUnsigned) {
  console.error('❌ File is NOT code-signed. Set ALLOW_UNSIGNED=1 to override (dev only).');
  process.exit(1);
}

const entry = {
  file: fileName,
  github: { owner, repo, tag, assetName: fileName },
  size: info.size,
  sha256: hash,
  signed: sig.signed,
  publisher: process.env.PUBLISHER_NAME || sig.publisher || null
};

const outPath = resolve('worker/src/registry.json');
await mkdir(dirname(outPath), { recursive: true });
let registry = {};
try { registry = JSON.parse(await readFile(outPath, 'utf8')); } catch { /* fresh */ }
registry[fileId] = entry;
await writeFile(outPath, JSON.stringify(registry, null, 2) + '\n');

console.log('✅ registry.json updated');
console.log(JSON.stringify(entry, null, 2));
