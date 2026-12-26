# Changelog

All notable changes to **DataExit Kit** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-12-26

### Added
- Wired live **Polar.sh** Merchant of Record USD checkout links into `docs/index.html` and `README.md` for **DataExit Solo EU Data Act Kit (`$79` one-time)** and **DataExit Enterprise FinOps (`$199` one-time)** with instant **License Key** + **`dataexit-kit-pro-v1.0.0.zip`** (`88,415 B`, SHA-256 `4c83e8f053d64eb53b7948679ff4556443d05696266b9fe9dab3e319818de192`) & `.sha256` delivery (Art. 29 FinOps playbook, AWS/Azure/GCP billing CSV mapper, executive n8n CFO alert & Art. 25/29 legal notice templates).
- Added Polar.sh checkout link & zero `pro-pack/` leakage assertions to `tests/workflow-and-docs.test.ts`.

## [1.0.0] - 2026-12-26

### Added
- **EU Data Act Chapter VI Core Engine (`src/core/data-act-engine.ts`):**
  - Deterministic `BigInt` cent-exact financial calculator (`EUR` & `USD`, petabyte-safe, zero IEEE-754 float drift) enforcing **Regulation (EU) 2023/2854** across `Art. 29(1)` (`2027-01-12` absolute `0%` switching/egress fee ban), `Art. 29(2)-(4)` (`<= 2027-01-11` transitional reduced-cost cap), and `Art. 29(6)` early termination penalties.
  - Full 7-control Chapter VI compliance scoring matrix (`0–100`) covering `Art. 29`, `Art. 25(2)(d)` notice period (`<= 60d`), `Art. 25(2)(a)` transitional switching SLA (`<= 30d`), `Art. 25(2)(g)` retrieval window (`>= 30d`), `Art. 25(2)(h)` erasure guarantee, `Art. 30(1)-(3)` open machine-readable export formats, and `Art. 26 & 28` technical switching register.
  - Canonical SHA-256 Data Portability Manifest generator, Formal Art. 25/29 Switching & Fee-Waiver Notice exporter (Markdown/JSON), and XSS-escaped Printable Boardroom HTML report generator.
- **Zero-Dependency CLI (`src/cli.ts`) & Native `stdio` MCP Server (`src/mcp-server.ts`):**
  - CI/CD CLI (`audit` command) outputting `json`, `md`, `notice`, or `html` with deterministic exit codes (`0` COMPLIANT, `2` ART29-VIOLATION, `1` ERROR).
  - Pure `stdio` JSON-RPC 2.0 MCP Server (NDJSON & `Content-Length` framing) exposing 3 tools: `dataexit_audit_contract`, `dataexit_calculate_egress_savings`, and `dataexit_generate_switching_notice`.
- **Direct-Import n8n Workflow (`workflows/n8n-dataexit-audit-workflow.json`):**
  - 9-node monthly schedule + POST webhook FinOps billing auditor running embedded `BigInt` Code nodes and generating Art. 25/29 fee-waiver notices with `HTTP 422` breach responses.
- **Zero-Install Offline Browser Workbench (`docs/`):**
  - Strict CSP (`connect-src 'none'`), zero external CDNs, zero unsafe DOM injection sinks, pure-JS FIPS 180-4 SHA-256 bit-for-bit aligned with Node `node:crypto`, 3 enterprise presets, live `BigInt` waiver calculator, and direct `.md` / `.json` / XSS-proof `.html` downloads.
  - Legal & compliance pages (`docs/privacy.html`, `docs/terms.html`, `docs/refund.html`), `docs/favicon.svg`, and `docs/.nojekyll` configured for GitHub Pages (`https://ngrey9.github.io/dataexit-eu-act/`).
- **OpenSSF Governance, CI & Automated Verification:**
  - Full automated verification suite (`tests/data-act-engine.test.ts`, `tests/cli.test.ts`, `tests/mcp-server.test.ts`, `tests/workflow-and-docs.test.ts`, `tests/playwright-audit.test.ts`, `tests/playwright-docs-audit.py`).
  - Cross-platform GitHub Actions CI (`.github/workflows/ci.yml` on `ubuntu-latest` and `windows-latest`), MIT `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `.gitignore`, and `.gitattributes`.
