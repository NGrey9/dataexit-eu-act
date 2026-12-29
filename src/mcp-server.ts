#!/usr/bin/env node
import path from 'node:path';
import type { Readable, Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import {
  ART29_BAN_DATE,
  auditCloudContract,
  calculateEgressSavings,
  generateSwitchingNoticeJson,
  generateSwitchingNoticeMarkdown,
  type CloudContractInput,
  type EgressSavingsInput,
  type NoticeOptions,
} from './core/data-act-engine.ts';

const SERVER_NAME = 'dataexit-eu-act';
const SERVER_VERSION = '1.0.1';
const PROTOCOL_VERSION = '2025-03-26';

const JSON_RPC_ERRORS = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
} as const;

type FramingMode = 'ndjson' | 'content-length';

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export const MCP_TOOLS = [
  {
    name: 'dataexit_audit_contract',
    description:
      'Audit a Cloud or B2B SaaS contract & egress billing inventory against EU Data Act (Regulation (EU) 2023/2854 Art. 23, 25, 26, 28, 29, 30) using BigInt cent-exact math. Returns compliance score, statutory violations, reclaimable fee waiver, and SHA-256 Data Portability Manifest.',
    annotations: {
      title: 'Audit Cloud/SaaS Contract for EU Data Act Art. 29',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      required: ['contract'],
      properties: {
        contract: {
          type: 'object',
          description:
            'Cloud/SaaS contract inventory with contractId, customerName, providerName, egressVolumeTb/Gb, egressRatePerGb, noticePeriodDays, transitionPeriodDays, dataRetrievalPeriodDays, openExportFormats, etc.',
          required: ['contractId', 'customerName', 'providerName'],
          properties: {
            contractId: { type: 'string' },
            customerName: { type: 'string' },
            customerEntityCountry: { type: 'string' },
            providerName: { type: 'string' },
            providerType: { type: 'string', enum: ['IaaS', 'PaaS', 'SaaS'] },
            serviceRegion: { type: 'string' },
            currency: { type: 'string', enum: ['EUR', 'USD'] },
            switchingDate: { type: 'string' },
            egressVolumeTb: { type: ['string', 'number'] },
            egressVolumeGb: { type: ['string', 'number'] },
            egressRatePerGb: { type: ['string', 'number'] },
            flatSwitchingFee: { type: ['string', 'number'] },
            disclosedDirectCost: { type: ['string', 'number'] },
            feeTransparencyPublished: { type: 'boolean' },
            earlyTerminationPenalty: { type: ['string', 'number'] },
            noticePeriodDays: { type: 'integer' },
            transitionPeriodDays: { type: 'integer' },
            dataRetrievalPeriodDays: { type: 'integer' },
            erasureGuarantee: { type: 'boolean' },
            openExportFormats: { type: 'array', items: { type: 'string' } },
            openInterfacesAvailable: { type: 'boolean' },
            hasOnlineSwitchingRegister: { type: 'boolean' },
            onlineSwitchingRegisterUrl: { type: 'string' },
            art31CustomExempt: { type: 'boolean' },
            notes: { type: 'string' },
          },
        },
        auditDate: {
          type: 'string',
          description: `Optional ISO YYYY-MM-DD audit date override (default: ${ART29_BAN_DATE}).`,
        },
      },
    },
  },
  {
    name: 'dataexit_calculate_egress_savings',
    description:
      'Calculate exact BigInt cent-precision cloud egress & switching fee savings under EU Data Act Article 29, comparing transitional direct-cost cap (<= 2027-01-11) vs complete 0% ban (>= 2027-01-12).',
    annotations: {
      title: 'Calculate BigInt EU Data Act Egress Waiver Savings',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      required: ['egressRatePerGb'],
      properties: {
        egressVolumeTb: { type: ['string', 'number'] },
        egressVolumeGb: { type: ['string', 'number'] },
        egressRatePerGb: { type: ['string', 'number'] },
        flatSwitchingFee: { type: ['string', 'number'] },
        disclosedDirectCost: { type: ['string', 'number'] },
        feeTransparencyPublished: { type: 'boolean' },
        currency: { type: 'string', enum: ['EUR', 'USD'] },
        auditDate: { type: 'string', description: `ISO YYYY-MM-DD date (default ${ART29_BAN_DATE}).` },
      },
    },
  },
  {
    name: 'dataexit_generate_switching_notice',
    description:
      'Generate an EU Data Act Art. 25 & Art. 29 Formal Switching Notice & Fee-Waiver Letter (Markdown or JSON) plus SHA-256 Data Portability Manifest.',
    annotations: {
      title: 'Generate EU Data Act Art. 25/29 Switching Notice',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      required: ['contract'],
      properties: {
        contract: {
          type: 'object',
          description: 'Cloud/SaaS contract inventory object.',
        },
        auditDate: {
          type: 'string',
          description: `Optional ISO YYYY-MM-DD audit date (default ${ART29_BAN_DATE}).`,
        },
        format: {
          type: 'string',
          enum: ['markdown', 'json'],
          description: 'Output format: "markdown" (default) or "json".',
        },
        destinationProviderName: { type: 'string' },
        authorizedSignatory: { type: 'string' },
        signatoryTitle: { type: 'string' },
        contactEmail: { type: 'string' },
        requestedSwitchingStartDate: { type: 'string' },
      },
    },
  },
] as const;

export function handleMcpMessage(raw: unknown): JsonRpcResponse | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {
      jsonrpc: '2.0',
      id: null,
      error: { code: JSON_RPC_ERRORS.INVALID_REQUEST, message: 'Invalid JSON-RPC request object.' },
    };
  }

  const msg = raw as Partial<JsonRpcRequest>;
  if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return {
      jsonrpc: '2.0',
      id: msg.id ?? null,
      error: { code: JSON_RPC_ERRORS.INVALID_REQUEST, message: 'Malformed JSON-RPC 2.0 envelope.' },
    };
  }

  const isNotification = msg.id === undefined;
  const id = msg.id ?? null;

  if (msg.method === 'notifications/initialized' || msg.method === 'notifications/cancelled') {
    return null;
  }

  if (msg.method === 'initialize') {
    const requestedProtocol =
      typeof msg.params?.protocolVersion === 'string'
        ? msg.params.protocolVersion
        : PROTOCOL_VERSION;
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: requestedProtocol,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: SERVER_NAME,
          version: SERVER_VERSION,
        },
      },
    };
  }

  if (msg.method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (msg.method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        tools: MCP_TOOLS,
      },
    };
  }

  if (msg.method === 'tools/call') {
    const params = msg.params ?? {};
    const toolName = typeof params.name === 'string' ? params.name : '';
    const args =
      params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};

    try {
      if (toolName === 'dataexit_audit_contract') {
        const contract = (args.contract ?? args) as CloudContractInput;
        const auditDate = typeof args.auditDate === 'string' ? args.auditDate : undefined;
        const report = auditCloudContract(contract, auditDate ? { auditDate } : {});
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
            structuredContent: report,
            isError: false,
          },
        };
      }

      if (toolName === 'dataexit_calculate_egress_savings') {
        const result = calculateEgressSavings(args as unknown as EgressSavingsInput);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
            structuredContent: result,
            isError: false,
          },
        };
      }

      if (toolName === 'dataexit_generate_switching_notice') {
        const contract = (args.contract ?? args) as CloudContractInput;
        const auditDate = typeof args.auditDate === 'string' ? args.auditDate : undefined;
        const format = typeof args.format === 'string' ? args.format.toLowerCase() : 'markdown';
        const noticeOpts: NoticeOptions = {
          destinationProviderName:
            typeof args.destinationProviderName === 'string'
              ? args.destinationProviderName
              : undefined,
          authorizedSignatory:
            typeof args.authorizedSignatory === 'string' ? args.authorizedSignatory : undefined,
          signatoryTitle: typeof args.signatoryTitle === 'string' ? args.signatoryTitle : undefined,
          contactEmail: typeof args.contactEmail === 'string' ? args.contactEmail : undefined,
          requestedSwitchingStartDate:
            typeof args.requestedSwitchingStartDate === 'string'
              ? args.requestedSwitchingStartDate
              : undefined,
        };
        const report = auditCloudContract(contract, auditDate ? { auditDate } : {});
        if (format === 'json') {
          const doc = generateSwitchingNoticeJson(report, noticeOpts);
          return {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: JSON.stringify(doc, null, 2) }],
              structuredContent: doc,
              isError: false,
            },
          };
        }
        const markdown = generateSwitchingNoticeMarkdown(report, noticeOpts);
        const doc = generateSwitchingNoticeJson(report, noticeOpts);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: markdown }],
            structuredContent: doc,
            isError: false,
          },
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        error: {
          code: JSON_RPC_ERRORS.INVALID_PARAMS,
          message: `Unknown MCP tool "${toolName}".`,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [
            {
              type: 'text',
              text: `Tool execution error: ${err instanceof Error ? err.message : String(err)}`,
            },
          ],
          isError: true,
        },
      };
    }
  }

  if (isNotification) {
    return null;
  }

  return {
    jsonrpc: '2.0',
    id,
    error: {
      code: JSON_RPC_ERRORS.METHOD_NOT_FOUND,
      message: `Unsupported MCP method "${msg.method}".`,
    },
  };
}

function encodeFrame(response: JsonRpcResponse, mode: FramingMode): Buffer {
  const payload = Buffer.from(JSON.stringify(response), 'utf8');
  if (mode === 'content-length') {
    const header = Buffer.from(`Content-Length: ${payload.byteLength}\r\n\r\n`, 'ascii');
    return Buffer.concat([header, payload]);
  }
  return Buffer.concat([payload, Buffer.from('\n', 'utf8')]);
}

export function startStdioMcpServer(
  input: Readable = process.stdin,
  output: Writable = process.stdout,
): void {
  let buffer = Buffer.alloc(0);
  const maxFrameBytes = 4 * 1024 * 1024;

  const writeResponse = (response: JsonRpcResponse, mode: FramingMode): void => {
    if (!output.destroyed && output.writable) {
      output.write(encodeFrame(response, mode));
    }
  };

  const tryExtractFrame = (): { mode: FramingMode; body: string } | null => {
    let offset = 0;
    while (offset < buffer.byteLength && (buffer[offset] === 0x0d || buffer[offset] === 0x0a)) {
      offset += 1;
    }
    if (offset > 0) {
      buffer = buffer.subarray(offset);
    }
    if (buffer.byteLength === 0) {
      return null;
    }

    const prefix = buffer.subarray(0, Math.min(32, buffer.byteLength)).toString('ascii');
    if (/^content-length\s*:/i.test(prefix)) {
      const sepCrlf = buffer.indexOf('\r\n\r\n');
      const sepLf = buffer.indexOf('\n\n');
      let headerEnd = -1;
      let sepLen = 0;
      if (sepCrlf >= 0 && (sepLf < 0 || sepCrlf < sepLf)) {
        headerEnd = sepCrlf;
        sepLen = 4;
      } else if (sepLf >= 0) {
        headerEnd = sepLf;
        sepLen = 2;
      } else {
        return null;
      }

      const headerBlock = buffer.subarray(0, headerEnd).toString('ascii');
      const match = /content-length\s*:\s*(\d+)/i.exec(headerBlock);
      if (!match?.[1]) {
        buffer = buffer.subarray(headerEnd + sepLen);
        writeResponse(
          {
            jsonrpc: '2.0',
            id: null,
            error: { code: JSON_RPC_ERRORS.PARSE_ERROR, message: 'Invalid Content-Length header.' },
          },
          'content-length',
        );
        return null;
      }

      const contentLen = Number(match[1]);
      if (!Number.isSafeInteger(contentLen) || contentLen < 0 || contentLen > maxFrameBytes) {
        buffer = Buffer.alloc(0);
        writeResponse(
          {
            jsonrpc: '2.0',
            id: null,
            error: { code: JSON_RPC_ERRORS.INVALID_REQUEST, message: 'Content-Length out of bounds.' },
          },
          'content-length',
        );
        return null;
      }

      const bodyStart = headerEnd + sepLen;
      if (buffer.byteLength < bodyStart + contentLen) {
        return null;
      }
      const body = buffer.subarray(bodyStart, bodyStart + contentLen).toString('utf8');
      buffer = buffer.subarray(bodyStart + contentLen);
      return { mode: 'content-length', body };
    }

    if (buffer.byteLength < 15 && 'content-length:'.startsWith(prefix.toLowerCase())) {
      return null;
    }

    const nlIdx = buffer.indexOf(0x0a);
    if (nlIdx < 0) {
      return null;
    }
    const line = buffer.subarray(0, nlIdx).toString('utf8').replace(/\r$/, '').trim();
    buffer = buffer.subarray(nlIdx + 1);
    if (!line) {
      return null;
    }
    return { mode: 'ndjson', body: line };
  };

  input.on('data', (chunk: Buffer | string) => {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
    if (buffer.byteLength + buf.byteLength > maxFrameBytes * 2) {
      buffer = Buffer.alloc(0);
      writeResponse(
        {
          jsonrpc: '2.0',
          id: null,
          error: { code: JSON_RPC_ERRORS.INVALID_REQUEST, message: 'Frame buffer limit exceeded.' },
        },
        'ndjson',
      );
      return;
    }
    buffer = Buffer.concat([buffer, buf]);

    while (buffer.byteLength > 0) {
      const frame = tryExtractFrame();
      if (!frame) {
        break;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(frame.body);
      } catch {
        writeResponse(
          {
            jsonrpc: '2.0',
            id: null,
            error: { code: JSON_RPC_ERRORS.PARSE_ERROR, message: 'Malformed JSON payload.' },
          },
          frame.mode,
        );
        continue;
      }
      const response = handleMcpMessage(parsed);
      if (response) {
        writeResponse(response, frame.mode);
      }
    }
  });

  input.resume();
}

const isDirectEntry =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  startStdioMcpServer();
}
