# Security Policy

## Supported Versions

Security updates are maintained for the active `1.x` release line:

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities publicly in GitHub Issues, Discussions, or Pull Requests before coordinated triage is complete.

Report vulnerabilities privately through either channel:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   [https://github.com/NGrey9/dataexit-eu-act/security/advisories/new](https://github.com/NGrey9/dataexit-eu-act/security/advisories/new)
2. **Direct Maintainer Security Email:**
   `nguyennhanqng123@gmail.com` (subject prefix: `[DataExit Kit Security]`)

Please include:
- Affected component (`src/core/data-act-engine.ts`, `src/cli.ts`, `src/mcp-server.ts`, `workflows/n8n-dataexit-audit-workflow.json`, or `docs/`) and version or commit SHA.
- Minimal sanitized contract JSON or reproduction steps (never send real vendor invoices, confidential customer names, or credentials) and observed vs. expected behavior.
- Potential security impact (e.g., DOM XSS or printable HTML escaping bypass, MCP JSON-RPC framing bug, prototype pollution in JSON/n8n payload parsing, or `BigInt` overflow/calculation integrity error).

## Response & Remediation SLA

We follow coordinated vulnerability disclosure practices aligned with OpenSSF guidelines:

- **Initial Acknowledgement:** Within **48 hours** of report receipt.
- **Triage & Severity Classification:** Within **5 business days**, confirming reproducibility and target remediation milestone.
- **Critical XSS, Injection, or Calculation Integrity Bugs:** Prioritized for emergency patch release and regression test coverage within **24–72 hours** of verification.
- **Standard Coordinated Disclosure Window:** **90 calendar days** from initial report, or earlier upon mutual agreement once a verified patch and regression test are published.
- **Credit:** Reporters are credited in `CHANGELOG.md` and GitHub Security Advisories unless anonymity is requested.

## Security Architecture & Tested Invariants

DataExit Kit enforces the following security invariants verified in automated tests:

1. **Zero External Runtime Dependencies & Offline Execution:** `"dependencies": {}` in `package.json`. Contract auditing, `BigInt` cent-exact waiver math, canonical SHA-256 hashing, CLI, and `stdio` MCP Server execute offline with zero telemetry or outbound network requests.
2. **Strict-CSP Browser Workbench (`docs/`):** Every HTML page enforces `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'self'; object-src 'none';` with zero external CDNs, zero inline scripts/handlers/styles, and zero unsafe DOM HTML injection sinks.
3. **XSS-Hardened Exports:** All contract fields (entity names, provider names, contract IDs, and custom notes) are escaped before rendering into the browser DOM or exported Printable HTML reports, verified by active Playwright XSS probes (`window.__xss === undefined`, `0` dialogs).
4. **Cross-Runtime Hash & Calculation Parity:** The pure-JS FIPS 180-4 SHA-256 and `BigInt` arithmetic in `docs/app.js` are continuously tested for bit-for-bit parity against Node 24 `node:crypto` and `src/core/data-act-engine.ts`.
5. **Deterministic CI & n8n Enforcement:** CLI returns strict exit codes (`0` COMPLIANT, `2` ART29-VIOLATION, `1` ERROR) and the n8n workflow enforces `HTTP 422` non-compliance alerts with zero external code execution.
