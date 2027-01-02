# DataExit Kit — EU Data Act Article 29 Cloud Switching & Zero-Egress Compliance Toolkit

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ngrey9-dataexit-eu-act-b48ced2f/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ngrey9-dataexit-eu-act-b48ced2f)

> **Statutory Deadline: `12 January 2027` (`2027-01-12`)** — Under **Regulation (EU) 2023/2854 (EU Data Act), Article 29(1)**, cloud and B2B SaaS providers serving European Union customers are **strictly prohibited from charging switching fees or data egress fees (`0%` allowed)**.

- **Repository:** [https://github.com/NGrey9/dataexit-eu-act](https://github.com/NGrey9/dataexit-eu-act)
- **Live Zero-Install Browser Workbench (100% Offline Strict CSP):** [https://ngrey9.github.io/dataexit-eu-act/](https://ngrey9.github.io/dataexit-eu-act/)
- **Live Polar.sh USD Checkout (Instant License Key + `dataexit-kit-pro-v1.0.0.zip` `88,415 B` & `.sha256`):**
  - **Starter EU Data Act Pack (`$19 USD` one-time · `DATAEXIT-STARTER-`, 3 activations):** [https://buy.polar.sh/polar_cl_RVO7fN4waq024PEGisT6WznCNQ334u5aE7qwk3HGJdU](https://buy.polar.sh/polar_cl_RVO7fN4waq024PEGisT6WznCNQ334u5aE7qwk3HGJdU)
  - **Solo EU Data Act Kit (`$79 USD` one-time):** [https://buy.polar.sh/polar_cl_vV6KFNoYWvdGcXVqilNfCjnJLKrsZ8iwToqFd4Xbio5](https://buy.polar.sh/polar_cl_vV6KFNoYWvdGcXVqilNfCjnJLKrsZ8iwToqFd4Xbio5)
  - **Enterprise FinOps (`$199 USD` one-time):** [https://buy.polar.sh/polar_cl_OsI3n70CNoIne0ShKTEuTAY51c4GJRxbO7FWF4e6LQK](https://buy.polar.sh/polar_cl_OsI3n70CNoIne0ShKTEuTAY51c4GJRxbO7FWF4e6LQK)

**DataExit Kit** is a zero-dependency **TypeScript / Node 24** FinOps & legal-engineering toolkit for auditing cloud/SaaS contracts against **EU Data Act Chapter VI (Articles 23, 25, 26, 28, 29, 30 & 31)** using deterministic **`BigInt` cent-exact arithmetic**, generating formal **Art. 25/29 Switching & Fee-Waiver Notices**, verifying **SHA-256 Data Portability Manifests**, automating monthly billing audits via **n8n**, integrating with AI agents via a **Native MCP Server (`stdio`)**, and running instant client-side audits inside a **Strict-CSP Zero-Install Browser Workbench**.

---

## Key Capabilities

- **`BigInt` Cent-Exact Financial Engine (`src/core/data-act-engine.ts`):** Zero IEEE-754 floating-point drift across multi-terabyte/petabyte egress volumes (`EUR` and `USD`), separating **Art. 29(1) post-`2027-01-12` 0% fee ban**, **Art. 29(2)-(4) transitional reduced-cost cap (`<= 2027-01-11`)**, and **Art. 29(6) early termination penalties**.
- **Full Chapter VI Compliance Matrix (7 Controls, `0–100` Score):**
  - `Art. 29(1)` / `Art. 29(2)-(4)` — Zero switching & data egress fees (40 pts)
  - `Art. 25(2)(d)` — Switching initiation notice period `<= 60` calendar days / 2 months (15 pts)
  - `Art. 25(2)(a)` — Mandatory transitional switching period `<= 30` calendar days (15 pts; up to 210 days only with justified `Art. 25(4)` technical notice)
  - `Art. 25(2)(g)` — Minimum post-transition data retrieval window `>= 30` calendar days (10 pts)
  - `Art. 25(2)(h)` — Contractual full erasure guarantee + SHA-256 Deletion Attestation template (5 pts)
  - `Art. 30(1)-(3)` — Structured open machine-readable export formats (`JSON`, `JSON-LD`, `CSV`, `Parquet`, `SQL`, `Avro`, `ORC`, `S3-compatible`, `OCI`) & open switching interfaces (10 pts)
  - `Art. 26 & Art. 28` — Published online switching technical register (5 pts)
- **CLI Verifier (`src/cli.ts`):** CI/CD-ready exit codes (`0` = `COMPLIANT`, `2` = `ART29-VIOLATION` / Chapter VI breach, `1` = `ERROR`), exporting `json`, `md`, `notice`, or XSS-proof printable `html`.
- **Native MCP Server (`src/mcp-server.ts`):** Pure `stdio` JSON-RPC 2.0 server (NDJSON & Content-Length framing, zero dependencies) exposing 3 tools:
  1. `dataexit_audit_contract`
  2. `dataexit_calculate_egress_savings`
  3. `dataexit_generate_switching_notice`
- **Direct-Import n8n Workflow (`workflows/n8n-dataexit-audit-workflow.json`):** Monthly Schedule + POST Webhook FinOps pipeline that evaluates egress billing with `BigInt` math and auto-generates Art. 25/29 fee-waiver letters on non-compliance (`HTTP 422`).
- **Zero-Install Interactive Browser Workbench (`docs/`):** Hosted at [https://ngrey9.github.io/dataexit-eu-act/](https://ngrey9.github.io/dataexit-eu-act/) — 100% client-side, Strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'self'; object-src 'none';`), 3 interactive enterprise presets, direct `.md` / `.json` / `.html` downloads, and zero external CDNs.

---

## Quickstart (Node 24 · Zero Dependencies)

Requires **Node.js `>= 24.0.0`** (runs native TypeScript directly with zero `npm install` needed).

### 1. Audit a Cloud Contract via CLI

```bash
# Audit Legacy Hyperscaler Lock-In (120 TB @ €0.09/GB = €10,800.00 illegal egress post-2027-01-12) -> exit code 2
node src/cli.ts audit fixtures/preset-hyperscaler-lockin.json --date 2027-01-12 --format json

# Generate Formal EU Data Act Art. 25/29 Switching & Fee-Waiver Notice (.md)
node src/cli.ts audit fixtures/preset-hyperscaler-lockin.json --date 2027-01-12 --format notice --out switching-notice.md

# Audit EU B2B SaaS Vendor (Missing Art. 30 Open Export + 60-day Transition Breach) -> exit code 2
node src/cli.ts audit fixtures/preset-eu-saas-audit.json --date 2027-01-12 --format md

# Audit Art. 29 Compliant Zero-Egress Contract (100/100 PASS) -> exit code 0
node src/cli.ts audit fixtures/preset-art29-compliant.json --date 2027-01-12 --format json
```

### 2. Connect Native MCP Server (Claude Desktop / Cursor / Windsurf)

```json
{
  "mcpServers": {
    "dataexit-eu-act": {
      "command": "node",
      "args": ["src/mcp-server.ts"]
    }
  }
}
```

### 3. Import n8n Monthly Cloud Egress Workflow

Import `workflows/n8n-dataexit-audit-workflow.json` into n8n (**Workflows → Import from File**). Trigger monthly on the 1st at 08:00 UTC or via `POST /webhook/dataexit-art29-egress-audit`.

### 4. Run Automated Verification Suite

```bash
# Run full unit, CLI, MCP E2E, n8n workflow, docs CSP, and Playwright Chromium Subpath Audit
npm test

# Run Node unit & E2E tests only
npm run test:unit

# Run Playwright Chromium Subpath Audit (/dataexit-eu-act/, 1440x900 + 390x844 + XSS probe)
npm run test:browser

# Run strict TypeScript typecheck (requires TypeScript + @types/node)
tsc -p tsconfig.json --noEmit
```

---

## Open Core (MIT) & Commercial Kits (Live Polar.sh USD Checkout)

| Edition | Pricing | Included & Instant Polar.sh Checkout |
| :--- | :---: | :--- |
| **MIT Open Core** | **`$0` (MIT)** | `BigInt` Art. 29 engine, CLI verifier, Native MCP Server, n8n workflow template, Zero-Install Browser Workbench ([Live Demo](https://ngrey9.github.io/dataexit-eu-act/)) |
| **DataExit Starter EU Data Act Pack** | **`$19 USD` one-time** *(Polar.sh MoR · `DATAEXIT-STARTER-`, 3 act.)* | Instant **Starter License Key** + **`dataexit-kit-pro-v1.0.0.zip`** (`88,415 B`) & **`.sha256`** — indie & startup Art. 29 FinOps playbook, AWS/Azure/GCP CSV-to-JSON mapper, and Art. 25/29 switching & erasure notice templates · [Buy Starter Pack — $19 via Polar.sh](https://buy.polar.sh/polar_cl_RVO7fN4waq024PEGisT6WznCNQ334u5aE7qwk3HGJdU) |
| **DataExit Solo EU Data Act Kit** | **`$79 USD` one-time** *(Polar.sh MoR)* | Instant **License Key** + **`dataexit-kit-pro-v1.0.0.zip`** (`88,415 B`) & **`.sha256`** — full commercial single-company Art. 29 FinOps playbook, AWS/Azure/GCP multi-cloud billing CSV-to-JSON mapper, and Art. 25/29 DOCX legal notice templates · [Buy Solo Kit — $79 via Polar.sh](https://buy.polar.sh/polar_cl_vV6KFNoYWvdGcXVqilNfCjnJLKrsZ8iwToqFd4Xbio5) |
| **DataExit Enterprise FinOps** | **`$199 USD` one-time** *(Polar.sh MoR)* | Instant organization **License Key** + **`dataexit-kit-pro-v1.0.0.zip`** (`88,415 B`) & **`.sha256`** — unlimited seats, AWS/Azure/GCP billing CSV mapper, executive monthly n8n CFO alert workflow, full Art. 29 FinOps playbook & legal notice templates + VAT/GST invoice · [Buy Enterprise FinOps — $199 via Polar.sh](https://buy.polar.sh/polar_cl_OsI3n70CNoIne0ShKTEuTAY51c4GJRxbO7FWF4e6LQK) |

> **Commercial Archive Integrity (`dataexit-kit-pro-v1.0.0.zip`):** Paid Pro Pack FinOps playbooks, multi-cloud billing mappers, and legal notice templates are delivered exclusively through Polar.sh File Download Benefit (kept strictly separate from this MIT public repository). Verify your downloaded archive offline against SHA-256 `4c83e8f053d64eb53b7948679ff4556443d05696266b9fe9dab3e319818de192` (`88,415 B`). All Polar.sh purchases include a **14-day money-back guarantee** ([docs/refund.html](./docs/refund.html)).

Need hands-on B2B engineering or fixed-price EU Data Act implementation before `12 January 2027`? Explore fixed-price EU compliance implementations at **[VeriStack Studio Services](https://ngrey9.github.io/veristack-studio/#services)**.

---

## VeriStack Studio — 8 Active Official MCP Registry Servers

**DataExit Kit** (`io.github.NGrey9/dataexit-eu-act` · `ghcr.io/ngrey9/dataexit-eu-act:v1.0.1`) is part of the **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)** zero-dependency, Strict-CSP offline ecosystem (`8` active Official MCP Registry servers, `0` telemetry):

| Server | Focus | Live Workbench | Official MCP Registry |
| :--- | :--- | :--- | :--- |
| **BurnClamp (`$9–$39`)** | AI Agent & MCP FinOps · `BigInt` Micro-USD · Bloat X-Ray | [ngrey9.github.io/burnclamp/](https://ngrey9.github.io/burnclamp/) | `io.github.NGrey9/burnclamp` |
| **PinFence (`$9–$39`)** | MCP Tool-Poisoning · `O(n)` Tag-Block Decoder · `mcp.lock.json` | [ngrey9.github.io/pinfence/](https://ngrey9.github.io/pinfence/) | `io.github.NGrey9/pinfence` |
| **HookGuard (`$9–$39`)** | 7-Scheme RFC 4231 HMAC Verifier · `20->100` Loopback Chaos | [ngrey9.github.io/hookguard/](https://ngrey9.github.io/hookguard/) | `io.github.NGrey9/hookguard` |
| **RowFence (`$9–$39`)** | 12 Postgres/Supabase RLS Rules · 4×4 Matrix · pgTAP Gen | [ngrey9.github.io/rowfence/](https://ngrey9.github.io/rowfence/) | `io.github.NGrey9/rowfence` |

Save `$48` (`$97` value -> `$49 USD` one-time) with the **[VeriStack MCP Security + FinOps All-in-One Bundle (Polar.sh)](https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC)** (includes **BurnClamp Team `$39` + PinFence SecOps `$39` + DataExit Starter `$19`**) or browse all 8 servers at **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)**.

---

## Governance, Legal & License

- **Governance:** [Security Policy](./SECURITY.md) · [Contributing](./CONTRIBUTING.md) · [Changelog](./CHANGELOG.md)
- **Legal & Privacy:** [Privacy Policy](./docs/privacy.html) · [Terms of Service](./docs/terms.html) · [14-Day Refund Policy](./docs/refund.html)
- **License:** Released under the [MIT License](./LICENSE) © 2026 Nguyen Thanh Nhan / VeriStack Studio (NGrey9).

*DataExit Kit provides deterministic FinOps calculations and technical compliance templates under Regulation (EU) 2023/2854; it does not constitute formal legal advice. Review formal legal notices with qualified EU counsel prior to service.*
