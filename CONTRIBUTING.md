# Contributing to DataExit Kit

Thank you for contributing to **DataExit Kit** — the zero-dependency MIT open-source EU Data Act (**Regulation (EU) 2023/2854 — Art. 23, 25, 26, 28, 29, 30 & 31**) cloud switching & zero-egress compliance toolkit.

## Prerequisites

- **Node.js `>= 24.0.0`** (runs native TypeScript directly with zero runtime dependencies)
- **Git**
- *(For Browser Subpath & XSS Audit)* **Python `>= 3.10`** with **Playwright** (`pip install playwright && python -m playwright install chromium`)

## Core Engineering Principles

1. **Zero External Runtime Dependencies:** Keep `"dependencies": {}` in `package.json`. Rely strictly on Node 24 built-ins (`node:crypto`, `node:fs`, `node:path`, `node:test`) and pure browser JavaScript in `docs/app.js`.
2. **`BigInt` Cent-Exact Financial Precision:** Never introduce IEEE-754 floating-point arithmetic for monetary calculations, egress volumes, or Art. 29 waiver totals. Maintain exact boundary behavior for `2027-01-11` (`Art. 29(2)-(4)` reduced-cost cap) vs `2027-01-12` (`Art. 29(1)` absolute `0%` fee ban).
3. **Browser & Node Core Parity:** Whenever updating compliance rules, presets, or SHA-256 manifest logic in `src/core/data-act-engine.ts`, keep `docs/app.js` and `workflows/n8n-dataexit-audit-workflow.json` synchronized and verified by `tests/workflow-and-docs.test.ts`.
4. **Strict CSP & Zero Unsafe DOM Sinks in `docs/`:** Preserve the exact Strict CSP (`connect-src 'none'`), zero external CDNs, zero inline `on*` handlers or `style=` attributes, and zero raw HTML injection sinks. Keep all local asset links relative (`./...`) for GitHub Pages subpath compatibility (`/dataexit-eu-act/`).
5. **Zero Secrets or Real Customer Data:** Never commit vendor credentials, API tokens, real customer billing invoices, or local workspace paths.
6. **AI-Assisted Contributions:** AI-assisted pull requests are welcome provided you have personally reviewed every line, verified legal-engineering boundary conditions and security invariants, passed all local checks, and noted material AI assistance in the PR description.

## Local Verification Workflow

Run all checks locally before opening a pull request:

```bash
# 1. Verify browser workbench JS syntax
node --check docs/app.js

# 2. Run Node 24 unit, CLI, MCP stdio E2E, n8n workflow & docs hygiene tests
npm run test:unit

# 3. Run Playwright Chromium Subpath & XSS Audit (/dataexit-eu-act/, 1440x900 + 390x844)
npm run test:browser

# 4. Run combined full suite (unit + browser)
npm test

# 5. Run strict TypeScript typecheck (with TypeScript + @types/node available)
tsc -p tsconfig.json --noEmit
```

## Pull Request Process

1. Fork [https://github.com/NGrey9/dataexit-eu-act](https://github.com/NGrey9/dataexit-eu-act) and create a focused branch from `main`.
2. Add or update unit, CLI, MCP, n8n, or Playwright tests under `tests/` for every new compliance check, workflow change, or UI behavior.
3. Ensure GitHub Actions CI passes on both `ubuntu-latest` and `windows-latest`.
4. Update `README.md`, `docs/`, or `CHANGELOG.md` for user-visible changes.

## Licensing

By contributing to DataExit Kit, you agree that your contributions will be licensed under the [MIT License](./LICENSE).

## Security Issues

Please follow [SECURITY.md](./SECURITY.md) for private vulnerability disclosures rather than opening public issues.
