import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const SCRIPT_PATH = path.join(__dirname, 'playwright-docs-audit.py');

test('Playwright Chromium Subpath Audit passes on 1440x900 & 390x844 with 0 errors and XSS safety', () => {
  const proc = spawnSync('python', [SCRIPT_PATH], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 90_000,
  });
  assert.equal(
    proc.status,
    0,
    `Playwright audit failed (status=${String(proc.status)}):\nSTDOUT:\n${proc.stdout}\nSTDERR:\n${proc.stderr}`,
  );
  const parsed = JSON.parse(proc.stdout) as {
    status: string;
    pageChecks: Array<unknown>;
    xssProbe: { workbenchWindowXssUndefined: boolean; printableHtmlWindowXssUndefined: boolean };
  };
  assert.equal(parsed.status, 'PASS');
  assert.equal(parsed.pageChecks.length, 8); // 4 HTML pages x 2 viewports (1440x900 & 390x844)
  assert.equal(parsed.xssProbe.workbenchWindowXssUndefined, true);
  assert.equal(parsed.xssProbe.printableHtmlWindowXssUndefined, true);
});
