#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ART29_BAN_DATE,
  PRESET_CONTRACTS,
  auditCloudContract,
  generateAuditMarkdownReport,
  generatePrintableHtmlReport,
  generateSwitchingNoticeMarkdown,
  type CloudContractInput,
} from './core/data-act-engine.ts';

const CLI_VERSION = '1.0.0';
const VALID_FORMATS = new Set(['json', 'md', 'notice', 'html']);

export interface CliResult {
  exitCode: 0 | 1 | 2;
  stdout: string;
  stderr: string;
}

function usageText(): string {
  return [
    `DataExit Kit CLI v${CLI_VERSION} — EU Data Act (Regulation (EU) 2023/2854 Art. 23, 25, 29, 30)`,
    ``,
    `Usage:`,
    `  dataexit audit <contract.json> [--date YYYY-MM-DD] [--format json|md|notice|html] [--out <file>]`,
    `  dataexit manifest <contract.json> [--date YYYY-MM-DD] [--out <file>]`,
    `  dataexit presets [--name <legacy-hyperscaler-lockin|eu-b2b-saas-audit|art29-compliant-zero-egress>]`,
    `  dataexit --help | --version`,
    ``,
    `Exit Codes:`,
    `  0  COMPLIANT (passes EU Data Act Chapter VI & Art. 29 controls)`,
    `  2  ART29-VIOLATION / NON-COMPLIANT (one or more statutory breaches found)`,
    `  1  ERROR (invalid CLI arguments, missing file, malformed JSON, or invalid date)`,
    ``,
    `Examples:`,
    `  dataexit audit fixtures/preset-hyperscaler-lockin.json --date ${ART29_BAN_DATE} --format json`,
    `  dataexit audit fixtures/preset-hyperscaler-lockin.json --date ${ART29_BAN_DATE} --format notice --out notice.md`,
  ].join('\n');
}

function parseFlags(args: string[]): { positionals: string[]; flags: Map<string, string> } {
  const positionals: string[] = [];
  const flags = new Map<string, string>();
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i] ?? '';
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx > 2) {
        flags.set(token.slice(2, eqIdx), token.slice(eqIdx + 1));
      } else {
        const key = token.slice(2);
        const next = args[i + 1];
        if (next === undefined || next.startsWith('--')) {
          flags.set(key, 'true');
        } else {
          flags.set(key, next);
          i += 1;
        }
      }
    } else {
      positionals.push(token);
    }
  }
  return { positionals, flags };
}

function readContractFile(filePath: string): CloudContractInput {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Contract file not found: ${resolved}`);
  }
  const raw = fs.readFileSync(resolved, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Malformed JSON in ${filePath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Contract JSON in ${filePath} must be an object`);
  }
  return parsed as CloudContractInput;
}

export function runCli(argv: string[]): CliResult {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    return { exitCode: 0, stdout: `${usageText()}\n`, stderr: '' };
  }
  if (argv.includes('--version') || argv.includes('-v')) {
    return { exitCode: 0, stdout: `${CLI_VERSION}\n`, stderr: '' };
  }

  const [command, ...rest] = argv;
  const { positionals, flags } = parseFlags(rest);

  try {
    if (command === 'presets') {
      const name = flags.get('name') ?? positionals[0];
      if (!name) {
        return {
          exitCode: 0,
          stdout: `${JSON.stringify(Object.keys(PRESET_CONTRACTS), null, 2)}\n`,
          stderr: '',
        };
      }
      const preset = PRESET_CONTRACTS[name];
      if (!preset) {
        return {
          exitCode: 1,
          stdout: '',
          stderr: `Error: Unknown preset "${name}". Available: ${Object.keys(PRESET_CONTRACTS).join(', ')}\n`,
        };
      }
      return {
        exitCode: 0,
        stdout: `${JSON.stringify(preset, null, 2)}\n`,
        stderr: '',
      };
    }

    if (command === 'manifest') {
      const target = positionals[0];
      if (!target) {
        return {
          exitCode: 1,
          stdout: '',
          stderr: 'Error: Missing <contract.json> argument for "manifest" command.\n',
        };
      }
      const contract = readContractFile(target);
      const dateOpt = flags.get('date');
      const report = auditCloudContract(contract, dateOpt ? { auditDate: dateOpt } : {});
      const output = `${JSON.stringify(report.portabilityManifest, null, 2)}\n`;
      const outFile = flags.get('out');
      if (outFile) {
        fs.mkdirSync(path.dirname(path.resolve(outFile)), { recursive: true });
        fs.writeFileSync(path.resolve(outFile), output, 'utf8');
      }
      return { exitCode: 0, stdout: output, stderr: '' };
    }

    if (command === 'audit') {
      const target = positionals[0];
      if (!target) {
        return {
          exitCode: 1,
          stdout: '',
          stderr: 'Error: Missing <contract.json> argument for "audit" command.\n',
        };
      }
      const format = (flags.get('format') ?? 'json').toLowerCase();
      if (!VALID_FORMATS.has(format)) {
        return {
          exitCode: 1,
          stdout: '',
          stderr: `Error: Invalid --format "${format}". Expected one of: json, md, notice, html.\n`,
        };
      }
      const dateOpt = flags.get('date');
      const contract = readContractFile(target);
      const report = auditCloudContract(contract, dateOpt ? { auditDate: dateOpt } : {});

      let output: string;
      if (format === 'json') {
        output = `${JSON.stringify(report, null, 2)}\n`;
      } else if (format === 'md') {
        output = `${generateAuditMarkdownReport(report)}\n`;
      } else if (format === 'notice') {
        output = `${generateSwitchingNoticeMarkdown(report, {
          destinationProviderName: flags.get('destination'),
          authorizedSignatory: flags.get('signatory'),
          contactEmail: flags.get('email'),
        })}\n`;
      } else {
        output = `${generatePrintableHtmlReport(report)}\n`;
      }

      const outFile = flags.get('out');
      if (outFile) {
        fs.mkdirSync(path.dirname(path.resolve(outFile)), { recursive: true });
        fs.writeFileSync(path.resolve(outFile), output, 'utf8');
      }

      return {
        exitCode: report.exitCode,
        stdout: output,
        stderr: '',
      };
    }

    return {
      exitCode: 1,
      stdout: '',
      stderr: `Error: Unknown command "${String(command)}". Run "dataexit --help" for usage.\n`,
    };
  } catch (err) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `Error: ${err instanceof Error ? err.message : String(err)}\n`,
    };
  }
}

const isDirectEntry =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  const result = runCli(process.argv.slice(2));
  if (result.stdout) {
    process.stdout.write(result.stdout);
  }
  if (result.stderr) {
    process.stderr.write(result.stderr);
  }
  process.exitCode = result.exitCode;
}
