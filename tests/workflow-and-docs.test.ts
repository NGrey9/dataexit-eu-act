import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  PRESET_CONTRACTS,
  auditCloudContract,
  sha256Canonical,
} from '../src/core/data-act-engine.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DOCS_DIR = path.join(ROOT, 'docs');
const WORKFLOW_PATH = path.join(ROOT, 'workflows', 'n8n-dataexit-audit-workflow.json');

interface BrowserWorkbenchApi {
  ART29_BAN_DATE: string;
  PRESETS: Record<string, Record<string, unknown>>;
  sha256Hex: (msg: string) => string;
  sha256Canonical: (val: unknown) => string;
  escapeHtml: (raw: unknown) => string;
  formatCents: (cents: bigint, currency: string) => string;
  auditContractBrowser: (input: Record<string, unknown>) => {
    status: string;
    complianceScore: number;
    financials: {
      reclaimableWaiverCents: string;
      reclaimableWaiverFormatted: string;
    };
  };
}

function loadBrowserWorkbench(): BrowserWorkbenchApi {
  const code = fs.readFileSync(path.join(DOCS_DIR, 'app.js'), 'utf8');
  const sandbox: Record<string, unknown> = {
    TextEncoder,
    Uint8Array,
    Uint32Array,
    DataView,
    BigInt,
    Date,
    Math,
    Number,
    String,
    Boolean,
    Array,
    Object,
    JSON,
    Error,
    RegExp,
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: 'docs/app.js' });
  return sandbox.DataExitWorkbench as BrowserWorkbenchApi;
}

const browserWorkbench = loadBrowserWorkbench();

const EXPECTED_STRICT_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'self'; object-src 'none';";

const HTML_FILES = ['index.html', 'privacy.html', 'terms.html', 'refund.html'];
const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

function inspectHtml(html: string, label: string) {
  assert.match(html, /^<!DOCTYPE html>/i, `${label}: missing DOCTYPE`);
  assert.match(html, /<html\b[^>]*\blang="en"/i, `${label}: missing lang="en"`);
  const cspMatch = html.match(/<meta\b[^>]*http-equiv="Content-Security-Policy"[^>]*content="([^"]+)"/i);
  assert.ok(cspMatch, `${label}: missing CSP`);
  assert.equal(cspMatch?.[1], EXPECTED_STRICT_CSP, `${label}: CSP mismatch`);

  const cleaned = html
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script></script>');
  const stack: string[] = [];
  const tagRe = /<\/?([a-zA-Z][a-zA-Z0-9-]*)(?:\s[^<>]*?)?\/?>/g;
  let m: RegExpExecArray | null;
  while ((m = tagRe.exec(cleaned)) !== null) {
    const full = m[0];
    const tag = (m[1] ?? '').toLowerCase();
    if (VOID_TAGS.has(tag) || full.endsWith('/>')) continue;
    if (full.startsWith('</')) {
      assert.equal(stack.pop(), tag, `${label}: mismatched closing tag </${tag}>`);
    } else {
      stack.push(tag);
    }
  }
  assert.deepEqual(stack, [], `${label}: unclosed tags ${stack.join(', ')}`);

  const h1Count = (cleaned.match(/<h1\b/gi) ?? []).length;
  assert.equal(h1Count, 1, `${label}: expected exactly one <h1>`);

  const ids = new Set<string>();
  const idRe = /\bid="([^"]+)"/g;
  while ((m = idRe.exec(cleaned)) !== null) {
    const id = m[1] ?? '';
    assert.ok(!ids.has(id), `${label}: duplicate id="${id}"`);
    ids.add(id);
  }

  const refs: Array<{ attr: string; value: string }> = [];
  const refRe = /\b(href|src)="([^"]+)"/g;
  while ((m = refRe.exec(cleaned)) !== null) {
    refs.push({ attr: m[1] ?? '', value: m[2] ?? '' });
  }

  return { ids, refs };
}

test('n8n workflow JSON is valid, has connected DAG, and executes BigInt audit accurately across presets', () => {
  const raw = fs.readFileSync(WORKFLOW_PATH, 'utf8');
  const wf = JSON.parse(raw) as {
    name: string;
    nodes: Array<{ id: string; name: string; type: string; position: number[]; parameters: Record<string, unknown> }>;
    connections: Record<string, { main: Array<Array<{ node: string; type: string; index: number }>> }>;
    settings: { executionOrder: string };
  };

  assert.ok(wf.name.includes('DataExit Kit'));
  assert.equal(wf.settings.executionOrder, 'v1');
  assert.ok(Array.isArray(wf.nodes) && wf.nodes.length >= 7);

  const nodeNames = new Set(wf.nodes.map((n) => n.name));
  assert.equal(nodeNames.size, wf.nodes.length, 'n8n workflow has duplicate node names');

  for (const node of wf.nodes) {
    assert.ok(node.id && node.type && Array.isArray(node.position) && node.position.length === 2);
  }
  for (const [src, cfg] of Object.entries(wf.connections)) {
    assert.ok(nodeNames.has(src), `Dangling connection source: ${src}`);
    for (const branch of cfg.main) {
      for (const edge of branch) {
        assert.ok(nodeNames.has(edge.node), `Dangling connection target: ${edge.node}`);
      }
    }
  }

  // Execute embedded n8n Code nodes on Preset A and Preset C
  const auditNode = wf.nodes.find((n) => n.name.includes('Audit EU Data Act Art. 29'));
  const noticeNode = wf.nodes.find((n) => n.name.includes('Generate Art. 25/29 Fee-Waiver Notice'));
  const auditCode = auditNode?.parameters.jsCode;
  const noticeCode = noticeNode?.parameters.jsCode;
  assert.ok(typeof auditCode === 'string', 'Missing audit Code node jsCode');
  assert.ok(typeof noticeCode === 'string', 'Missing notice Code node jsCode');

  const runAuditCode = new Function('$input', auditCode) as (inp: {
    item: { json: unknown };
  }) => { json: Record<string, unknown> };
  const runNoticeCode = new Function('$input', noticeCode) as (inp: {
    item: { json: unknown };
  }) => { json: Record<string, unknown> };

  const outA = runAuditCode({ item: { json: { body: PRESET_CONTRACTS['legacy-hyperscaler-lockin'] } } });
  assert.equal(outA.json.status, 'ART29_VIOLATION');
  assert.equal(outA.json.reclaimableWaiverCents, '1080000');
  assert.equal(outA.json.reclaimableWaiverFormatted, '€10,800.00');

  const noticeOut = runNoticeCode({ item: { json: outA.json } });
  assert.ok(String(noticeOut.json.switchingNoticeMarkdown).includes('€10,800.00'));

  const outC = runAuditCode({ item: { json: PRESET_CONTRACTS['art29-compliant-zero-egress'] } });
  assert.equal(outC.json.status, 'COMPLIANT');
  assert.equal(outC.json.complianceScore, 100);
});

test('docs/ enforces Strict CSP, zero XSS sinks/inline styles/handlers/CDNs, subpath-safe links, and VeriStack CTA', () => {
  assert.equal(fs.statSync(path.join(DOCS_DIR, '.nojekyll')).size, 0);
  assert.ok(fs.existsSync(path.join(DOCS_DIR, 'favicon.svg')));
  execFileSync(process.execPath, ['--check', path.join(DOCS_DIR, 'app.js')], { stdio: 'pipe' });

  const parsedMap = new Map<string, { ids: Set<string>; refs: Array<{ attr: string; value: string }> }>();
  for (const file of HTML_FILES) {
    const html = fs.readFileSync(path.join(DOCS_DIR, file), 'utf8');
    parsedMap.set(file, inspectHtml(html, `docs/${file}`));

    assert.doesNotMatch(html, /\bon[a-z]+\s*=/i, `docs/${file}: inline event handler forbidden`);
    assert.doesNotMatch(html, /\bstyle\s*=/i, `docs/${file}: inline style= forbidden`);
    assert.doesNotMatch(html, /<script\b[^>]*src="https?:/i, `docs/${file}: external script forbidden`);
    assert.doesNotMatch(html, /<link\b[^>]*href="https?:/i, `docs/${file}: external stylesheet forbidden`);
  }

  for (const [file, { ids, refs }] of parsedMap.entries()) {
    for (const { attr, value } of refs) {
      assert.ok(!value.startsWith('/'), `docs/${file}: root-absolute URL breaks subpath hosting: ${attr}="${value}"`);
      assert.ok(!value.startsWith('http://'), `docs/${file}: insecure http:// URL ${value}`);
      assert.ok(!value.startsWith('javascript:'), `docs/${file}: javascript: URL forbidden`);
      if (value.startsWith('#')) {
        assert.ok(ids.has(value.slice(1)), `docs/${file}: broken in-page anchor ${value}`);
      } else if (value.startsWith('./')) {
        const [relFile, hash] = value.slice(2).split('#');
        assert.ok(fs.existsSync(path.join(DOCS_DIR, relFile ?? '')), `docs/${file}: broken local link ${value}`);
        if (hash && parsedMap.has(relFile ?? '')) {
          assert.ok(parsedMap.get(relFile ?? '')?.ids.has(hash), `docs/${file}: broken cross-page anchor ${value}`);
        }
      }
    }
  }

  const appJs = fs.readFileSync(path.join(DOCS_DIR, 'app.js'), 'utf8');
  const forbiddenSinks = [
    new RegExp('\\binn' + 'erHTML\\b', 'i'),
    new RegExp('\\bout' + 'erHTML\\b', 'i'),
    new RegExp('\\binsertAdj' + 'acentHTML\\s*\\(', 'i'),
    new RegExp('\\bdocument\\.wr' + 'ite\\s*\\(', 'i'),
    new RegExp('\\bev' + 'al\\s*\\('),
    new RegExp('\\bnew\\s+Fun' + 'ction\\s*\\('),
  ];
  for (const sink of forbiddenSinks) {
    assert.doesNotMatch(appJs, sink, `docs/app.js matched forbidden XSS/code sink ${sink}`);
  }

  const indexHtml = fs.readFileSync(path.join(DOCS_DIR, 'index.html'), 'utf8');
  assert.ok(
    indexHtml.includes('href="https://ngrey9.github.io/veristack-studio/#services"'),
    'docs/index.html missing VeriStack Studio #services CTA',
  );

  // Verify exact 3 live Polar.sh checkout links & zero commercial pro-pack/ leakage
  assert.ok(!fs.existsSync(path.join(ROOT, 'pro-pack')), 'Commercial pro-pack/ must not exist in public MIT repo');
  const expectedPolarLinks = new Set([
    'https://buy.polar.sh/polar_cl_RVO7fN4waq024PEGisT6WznCNQ334u5aE7qwk3HGJdU',
    'https://buy.polar.sh/polar_cl_vV6KFNoYWvdGcXVqilNfCjnJLKrsZ8iwToqFd4Xbio5',
    'https://buy.polar.sh/polar_cl_OsI3n70CNoIne0ShKTEuTAY51c4GJRxbO7FWF4e6LQK',
  ]);
  const indexPolarLinks = [...indexHtml.matchAll(/https:\/\/buy\.polar\.sh\/[A-Za-z0-9_-]+/g)].map((m) => m[0]);
  assert.equal(indexPolarLinks.length, 3, `Expected exactly 3 Polar.sh checkout links in docs/index.html, got ${indexPolarLinks.length}`);
  assert.deepEqual(new Set(indexPolarLinks), expectedPolarLinks, 'Polar.sh checkout links in docs/index.html mismatch');
  const readmeMd = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  for (const polarUrl of expectedPolarLinks) {
    assert.ok(readmeMd.includes(polarUrl), `README.md missing Polar.sh checkout link ${polarUrl}`);
  }

  // Zero placeholders or local workspace path leaks across public files
  const leakPatterns = [
    new RegExp('\\bTO' + 'DO\\b'),
    new RegExp('\\bTB' + 'D\\b'),
    new RegExp('\\bFIX' + 'ME\\b'),
    /Lorem ipsum/i,
    new RegExp('exam' + 'ple\\.com', 'i'),
    new RegExp('Make' + 'Moneyv2', 'i'),
    new RegExp('[A-Za-z]:\\\\proj' + 'ects\\\\', 'i'),
  ];
  const publicFiles = [
    'README.md',
    'LICENSE',
    'docs/index.html',
    'docs/privacy.html',
    'docs/terms.html',
    'docs/refund.html',
    'docs/styles.css',
    'docs/app.js',
    'workflows/n8n-dataexit-audit-workflow.json',
  ];
  for (const rel of publicFiles) {
    const content = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    for (const pat of leakPatterns) {
      assert.doesNotMatch(content, pat, `${rel}: matched forbidden placeholder/path pattern ${pat}`);
    }
  }
});

test('Browser workbench BigInt engine & pure-JS SHA-256 match Node core engine identically', () => {
  // Verify pure-JS SHA-256 bit-for-bit equality with Node node:crypto
  const sampleObj = { b: 2, a: 'EU Data Act Art. 29 €10,800.00' };
  assert.equal(browserWorkbench.sha256Canonical(sampleObj), sha256Canonical(sampleObj));

  for (const key of Object.keys(browserWorkbench.PRESETS)) {
    const presetContract = PRESET_CONTRACTS[key];
    const webPreset = browserWorkbench.PRESETS[key];
    assert.ok(presetContract && webPreset, `Missing preset ${key}`);
    const nodeReport = auditCloudContract(presetContract, { auditDate: '2027-01-12' });
    const webReport = browserWorkbench.auditContractBrowser(webPreset);
    assert.equal(webReport.status, nodeReport.status, `Status mismatch for ${key}`);
    assert.equal(webReport.complianceScore, nodeReport.complianceScore, `Score mismatch for ${key}`);
    assert.equal(
      webReport.financials.reclaimableWaiverCents,
      nodeReport.financials.reclaimableWaiverCents,
      `BigInt waiver mismatch for ${key}`,
    );
    assert.equal(
      webReport.financials.reclaimableWaiverFormatted,
      nodeReport.financials.reclaimableWaiverFormatted,
      `Formatted waiver mismatch for ${key}`,
    );
  }
});

test('Official MCP Registry server.json (2025-12-11), glama.json, Glama-ready Dockerfile/.dockerignore & SHA-pinned GHCR/OIDC workflows', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')) as { version: string };

  const serverJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'server.json'), 'utf8')) as {
    $schema: string;
    name: string;
    title: string;
    description: string;
    version: string;
    websiteUrl: string;
    repository: { url: string; source: string; id: string };
    packages: Array<Record<string, unknown>>;
  };
  assert.equal(serverJson.$schema, 'https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json');
  assert.equal(serverJson.name, 'io.github.NGrey9/dataexit-eu-act');
  assert.equal(serverJson.version, pkg.version);
  assert.ok(serverJson.description.length >= 1 && serverJson.description.length <= 100);
  assert.equal(serverJson.websiteUrl, 'https://ngrey9.github.io/dataexit-eu-act/');
  assert.deepEqual(serverJson.repository, {
    url: 'https://github.com/NGrey9/dataexit-eu-act',
    source: 'github',
    id: '1512457728',
  });
  const ociPkg = serverJson.packages[0]!;
  assert.equal(ociPkg.registryType, 'oci');
  assert.equal(ociPkg.identifier, `ghcr.io/ngrey9/dataexit-eu-act:v${pkg.version}`);
  assert.equal(ociPkg.runtimeHint, 'docker');
  assert.deepEqual(ociPkg.transport, { type: 'stdio' });
  assert.equal('registryBaseUrl' in ociPkg, false);
  assert.equal('version' in ociPkg, false);
  assert.equal('fileSha256' in ociPkg, false);

  const glamaJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'glama.json'), 'utf8')) as {
    $schema: string;
    maintainers: string[];
  };
  assert.equal(glamaJson.$schema, 'https://glama.ai/mcp/schemas/server.json');
  assert.deepEqual(glamaJson.maintainers, ['NGrey9']);

  const dockerfile = fs.readFileSync(path.join(ROOT, 'Dockerfile'), 'utf8');
  assert.match(dockerfile, /^FROM node:24-alpine\b/m);
  assert.ok(dockerfile.includes('io.modelcontextprotocol.server.name="io.github.NGrey9/dataexit-eu-act"'));
  assert.match(dockerfile, /^USER dataexit\b/m);
  assert.match(dockerfile, /^CMD \["node", "src\/mcp-server\.ts"\]\s*$/m);

  const dockerignore = fs.readFileSync(path.join(ROOT, '.dockerignore'), 'utf8');
  for (const item of ['.git', '.github', 'docs', 'tests', 'pro-pack', '*.zip', '.env']) {
    assert.ok(dockerignore.split(/\r?\n/).some((line) => line.trim() === item), `.dockerignore missing ${item}`);
  }

  for (const wfName of ['ghcr.yml', 'mcp-registry-publish.yml']) {
    const yml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', wfName), 'utf8');
    assert.equal(yml.includes('\t'), false, `${wfName} must not contain tabs`);
    assert.match(yml, /\bworkflow_dispatch:/);
    const uses = [...yml.matchAll(/^\s*uses:\s*([^\s#]+)/gm)].map((m) => m[1] ?? '');
    assert.ok(uses.length >= 3, `${wfName} expected >= 3 pinned actions`);
    for (const ref of uses) {
      assert.match(ref, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}$/, `Unpinned action in ${wfName}: ${ref}`);
    }
  }
});

test('1200x630 docs/og-card.png, OG/Twitter meta tags, llms.txt, robots.txt, sitemap.xml & VeriStack 8-server footer bar', () => {
  const pngBuf = fs.readFileSync(path.join(DOCS_DIR, 'og-card.png'));
  assert.equal(pngBuf.subarray(0, 8).toString('hex'), '89504e470d0a1a0a', 'docs/og-card.png missing PNG signature');
  assert.equal(pngBuf.readUInt32BE(16), 1200, 'docs/og-card.png width must be 1200');
  assert.equal(pngBuf.readUInt32BE(20), 630, 'docs/og-card.png height must be 630');

  const indexHtml = fs.readFileSync(path.join(DOCS_DIR, 'index.html'), 'utf8');
  for (const token of [
    '<meta property="og:title"',
    '<meta property="og:description"',
    '<meta property="og:image" content="https://ngrey9.github.io/dataexit-eu-act/og-card.png">',
    '<meta property="og:url" content="https://ngrey9.github.io/dataexit-eu-act/">',
    '<meta property="og:type" content="website">',
    '<meta name="twitter:card" content="summary_large_image">',
    '<meta name="twitter:image" content="https://ngrey9.github.io/dataexit-eu-act/og-card.png">',
    'VeriStack Studio &mdash; 8 Active Official MCP Registry Servers',
    'https://ngrey9.github.io/veristack-studio/',
    'https://ngrey9.github.io/veristack-studio/#mcp-bundle',
    'https://ngrey9.github.io/burnclamp/',
    'https://ngrey9.github.io/pinfence/',
    'https://ngrey9.github.io/hookguard/',
    'https://ngrey9.github.io/rowfence/',
  ]) {
    assert.ok(indexHtml.includes(token), `docs/index.html missing ${token}`);
  }
  for (const m of indexHtml.matchAll(/<a\b[^>]*target="_blank"[^>]*>/g)) {
    assert.match(m[0], /\brel="[^"]*noopener[^"]*noreferrer[^"]*"/, `target="_blank" link missing rel="noopener noreferrer": ${m[0]}`);
  }

  const readmeMd = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  for (const token of [
    'VeriStack Studio — 8 Active Official MCP Registry Servers',
    'https://ngrey9.github.io/veristack-studio/',
    'https://ngrey9.github.io/burnclamp/',
    'https://ngrey9.github.io/pinfence/',
    'https://ngrey9.github.io/hookguard/',
    'https://ngrey9.github.io/rowfence/',
    'https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC',
  ]) {
    assert.ok(readmeMd.includes(token), `README.md missing ${token}`);
  }

  const robots = fs.readFileSync(path.join(DOCS_DIR, 'robots.txt'), 'utf8');
  assert.match(robots, /Allow:\s*\//);
  assert.ok(robots.includes('Sitemap: https://ngrey9.github.io/dataexit-eu-act/sitemap.xml'));

  const sitemap = fs.readFileSync(path.join(DOCS_DIR, 'sitemap.xml'), 'utf8');
  const locs = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1] ?? '');
  assert.equal(locs.length, 5);
  for (const loc of locs) {
    assert.ok(loc.startsWith('https://ngrey9.github.io/dataexit-eu-act/'), `Unexpected sitemap loc: ${loc}`);
    const rel = loc.slice('https://ngrey9.github.io/dataexit-eu-act/'.length) || 'index.html';
    assert.ok(fs.existsSync(path.join(DOCS_DIR, rel)), `sitemap.xml references missing docs/${rel}`);
  }

  const llms = fs.readFileSync(path.join(DOCS_DIR, 'llms.txt'), 'utf8');
  for (const token of [
    'io.github.NGrey9/dataexit-eu-act',
    'ghcr.io/ngrey9/dataexit-eu-act:v1.0.1',
    'https://github.com/NGrey9/dataexit-eu-act',
    'https://ngrey9.github.io/dataexit-eu-act/',
    'https://buy.polar.sh/polar_cl_RVO7fN4waq024PEGisT6WznCNQ334u5aE7qwk3HGJdU',
    'https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC',
  ]) {
    assert.ok(llms.includes(token), `docs/llms.txt missing ${token}`);
  }
});
