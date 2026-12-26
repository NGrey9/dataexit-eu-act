import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { PRESET_CONTRACTS } from '../src/core/data-act-engine.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const MCP_SERVER_PATH = path.join(ROOT, 'src', 'mcp-server.ts');

interface JsonRpcReply {
  jsonrpc: string;
  id: number | string | null;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

function encodeContentLength(msg: unknown): Buffer {
  const payload = Buffer.from(JSON.stringify(msg), 'utf8');
  return Buffer.concat([
    Buffer.from(`Content-Length: ${payload.byteLength}\r\n\r\n`, 'ascii'),
    payload,
  ]);
}

function runMcpSession(
  frames: Buffer[],
  expectedResponses: number,
  mode: 'ndjson' | 'content-length',
): Promise<{ responses: JsonRpcReply[]; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [MCP_SERVER_PATH], {
      cwd: ROOT,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdoutBuf = Buffer.alloc(0);
    let stderr = '';
    const responses: JsonRpcReply[] = [];

    const timer = setTimeout(() => {
      child.kill();
      reject(
        new Error(
          `MCP E2E timed out waiting for ${expectedResponses} responses (received ${responses.length}). stderr=${stderr}`,
        ),
      );
    }, 8000);

    const parseOutput = () => {
      if (mode === 'ndjson') {
        while (true) {
          const nl = stdoutBuf.indexOf(0x0a);
          if (nl < 0) break;
          const line = stdoutBuf.subarray(0, nl).toString('utf8').trim();
          stdoutBuf = stdoutBuf.subarray(nl + 1);
          if (line) {
            responses.push(JSON.parse(line) as JsonRpcReply);
          }
        }
      } else {
        while (true) {
          const sep = stdoutBuf.indexOf('\r\n\r\n');
          if (sep < 0) break;
          const header = stdoutBuf.subarray(0, sep).toString('ascii');
          const m = /content-length\s*:\s*(\d+)/i.exec(header);
          if (!m?.[1]) break;
          const len = Number(m[1]);
          if (stdoutBuf.byteLength < sep + 4 + len) break;
          const body = stdoutBuf.subarray(sep + 4, sep + 4 + len).toString('utf8');
          stdoutBuf = stdoutBuf.subarray(sep + 4 + len);
          responses.push(JSON.parse(body) as JsonRpcReply);
        }
      }

      if (responses.length >= expectedResponses) {
        clearTimeout(timer);
        child.stdin.end();
      }
    };

    child.stdout.on('data', (chunk: Buffer) => {
      stdoutBuf = Buffer.concat([stdoutBuf, chunk]);
      parseOutput();
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (err: Error) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', () => {
      clearTimeout(timer);
      resolve({ responses, stderr });
    });

    for (const f of frames) {
      child.stdin.write(f);
    }
  });
}

test('MCP Server E2E over stdio (NDJSON): initialize, tools/list, and all 3 DataExit tools', async () => {
  const requests = [
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-03-26', clientInfo: { name: 'test-client', version: '1.0' } },
    },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'dataexit_audit_contract',
        arguments: {
          contract: PRESET_CONTRACTS['legacy-hyperscaler-lockin'],
          auditDate: '2027-01-12',
        },
      },
    },
    {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'dataexit_calculate_egress_savings',
        arguments: {
          egressVolumeTb: '120',
          egressRatePerGb: '0.09',
          disclosedDirectCost: '1200.00',
          feeTransparencyPublished: true,
          currency: 'EUR',
          auditDate: '2027-01-11',
        },
      },
    },
    {
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'dataexit_generate_switching_notice',
        arguments: {
          contract: PRESET_CONTRACTS['legacy-hyperscaler-lockin'],
          auditDate: '2027-01-12',
          format: 'markdown',
          destinationProviderName: 'Sovereign OpenCloud EU',
        },
      },
    },
    {
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'nonexistent_tool', arguments: {} },
    },
  ];

  const frames = requests.map((r) => Buffer.from(`${JSON.stringify(r)}\n`, 'utf8'));
  // 6 responses (notification produces no response)
  const { responses, stderr } = await runMcpSession(frames, 6, 'ndjson');
  assert.equal(stderr, '', `Expected clean stderr, got: ${stderr}`);
  assert.equal(responses.length, 6);

  // 1. initialize
  assert.equal(responses[0]?.id, 1);
  const initRes = responses[0]?.result as { serverInfo: { name: string } };
  assert.equal(initRes.serverInfo.name, 'dataexit-eu-act');

  // 2. tools/list
  const listRes = responses[1]?.result as { tools: Array<{ name: string }> };
  assert.deepEqual(
    listRes.tools.map((t) => t.name),
    [
      'dataexit_audit_contract',
      'dataexit_calculate_egress_savings',
      'dataexit_generate_switching_notice',
    ],
  );

  // 3. dataexit_audit_contract
  const auditRes = responses[2]?.result as {
    isError: boolean;
    structuredContent: { status: string; financials: { reclaimableWaiverCents: string } };
  };
  assert.equal(auditRes.isError, false);
  assert.equal(auditRes.structuredContent.status, 'ART29_VIOLATION');
  assert.equal(auditRes.structuredContent.financials.reclaimableWaiverCents, '1080000');

  // 4. dataexit_calculate_egress_savings (on 2027-01-11 boundary)
  const savingsRes = responses[3]?.result as {
    isError: boolean;
    structuredContent: {
      regime: string;
      reclaimableOnAuditDateFormatted: string;
      post2027Jan12ZeroFeeWaiverFormatted: string;
    };
  };
  assert.equal(savingsRes.isError, false);
  assert.equal(savingsRes.structuredContent.regime, 'TRANSITIONAL_REDUCED_COST');
  assert.equal(savingsRes.structuredContent.reclaimableOnAuditDateFormatted, '€9,600.00');
  assert.equal(savingsRes.structuredContent.post2027Jan12ZeroFeeWaiverFormatted, '€10,800.00');

  // 5. dataexit_generate_switching_notice
  const noticeRes = responses[4]?.result as {
    isError: boolean;
    content: Array<{ text: string }>;
  };
  assert.equal(noticeRes.isError, false);
  assert.ok(noticeRes.content[0]?.text.includes('FORMAL SWITCHING NOTICE'));
  assert.ok(noticeRes.content[0]?.text.includes('Sovereign OpenCloud EU'));
  assert.ok(noticeRes.content[0]?.text.includes('€10,800.00'));

  // 6. unknown tool returns JSON-RPC -32602 error
  assert.equal(responses[5]?.error?.code, -32602);
});

test('MCP Server E2E over stdio supports Content-Length framing and handles malformed JSON cleanly', async () => {
  const frames = [
    encodeContentLength({ jsonrpc: '2.0', id: 'cl-1', method: 'ping' }),
    Buffer.from('Content-Length: 9\r\n\r\n{bad json', 'ascii'),
    encodeContentLength({
      jsonrpc: '2.0',
      id: 'cl-2',
      method: 'tools/call',
      params: {
        name: 'dataexit_audit_contract',
        arguments: {
          contract: PRESET_CONTRACTS['art29-compliant-zero-egress'],
          auditDate: '2027-01-12',
        },
      },
    }),
  ];

  const { responses } = await runMcpSession(frames, 3, 'content-length');
  assert.equal(responses.length, 3);
  assert.equal(responses[0]?.id, 'cl-1');
  assert.equal(responses[1]?.error?.code, -32700);
  const res2 = responses[2]?.result as { structuredContent: { complianceScore: number } };
  assert.equal(res2.structuredContent.complianceScore, 100);
});
