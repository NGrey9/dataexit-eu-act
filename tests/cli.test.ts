import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'src', 'cli.ts');

function execCli(args: string[]) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
  });
}

test('CLI returns exit code 0 for Art. 29 Compliant contract (JSON + MD)', () => {
  const res = execCli([
    'audit',
    'fixtures/preset-art29-compliant.json',
    '--date',
    '2027-01-12',
    '--format',
    'json',
  ]);
  assert.equal(res.status, 0, `Expected exit 0, got ${String(res.status)} stderr=${res.stderr}`);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.status, 'COMPLIANT');
  assert.equal(parsed.complianceScore, 100);
  assert.equal(parsed.financials.reclaimableWaiverCents, '0');
});

test('CLI returns exit code 2 (ART29-VIOLATION) for Legacy Hyperscaler Lock-In on 2027-01-12 and exports Notice/HTML', () => {
  const res = execCli([
    'audit',
    'fixtures/preset-hyperscaler-lockin.json',
    '--date',
    '2027-01-12',
    '--format',
    'json',
  ]);
  assert.equal(res.status, 2, `Expected exit 2, got ${String(res.status)} stderr=${res.stderr}`);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.status, 'ART29_VIOLATION');
  assert.equal(parsed.financials.reclaimableWaiverCents, '1080000');
  assert.equal(parsed.financials.reclaimableWaiverFormatted, '€10,800.00');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dataexit-cli-'));
  try {
    const noticePath = path.join(tmpDir, 'switching-notice.md');
    const noticeRes = execCli([
      'audit',
      'fixtures/preset-hyperscaler-lockin.json',
      '--date',
      '2027-01-12',
      '--format',
      'notice',
      '--out',
      noticePath,
    ]);
    assert.equal(noticeRes.status, 2);
    const savedNotice = fs.readFileSync(noticePath, 'utf8');
    assert.ok(savedNotice.includes('€10,800.00'));
    assert.ok(savedNotice.includes('Regulation (EU) 2023/2854'));

    const htmlPath = path.join(tmpDir, 'executive.html');
    const htmlRes = execCli([
      'audit',
      'fixtures/preset-eu-saas-audit.json',
      '--date',
      '2027-01-12',
      '--format',
      'html',
      '--out',
      htmlPath,
    ]);
    assert.equal(htmlRes.status, 2);
    const savedHtml = fs.readFileSync(htmlPath, 'utf8');
    assert.ok(savedHtml.startsWith('<!DOCTYPE html>'));
    assert.ok(savedHtml.includes('€2,450.00'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI supports manifest and presets subcommands and returns exit code 1 on errors', () => {
  const presetList = execCli(['presets']);
  assert.equal(presetList.status, 0);
  const names = JSON.parse(presetList.stdout);
  assert.equal(names.length, 3);

  const manifestRes = execCli(['manifest', 'fixtures/preset-art29-compliant.json']);
  assert.equal(manifestRes.status, 0);
  const manifest = JSON.parse(manifestRes.stdout);
  assert.equal(manifest.manifestSha256.length, 64);

  // Error exit code 1 cases
  const missingFile = execCli(['audit', 'fixtures/does-not-exist.json']);
  assert.equal(missingFile.status, 1);
  assert.match(missingFile.stderr, /Contract file not found/);

  const invalidDate = execCli([
    'audit',
    'fixtures/preset-art29-compliant.json',
    '--date',
    '2027-02-30',
  ]);
  assert.equal(invalidDate.status, 1);
  assert.match(invalidDate.stderr, /Invalid calendar date/);

  const invalidFormat = execCli([
    'audit',
    'fixtures/preset-art29-compliant.json',
    '--format',
    'pdf',
  ]);
  assert.equal(invalidFormat.status, 1);
  assert.match(invalidFormat.stderr, /Invalid --format/);

  const unknownCmd = execCli(['unknown-subcommand']);
  assert.equal(unknownCmd.status, 1);
});
