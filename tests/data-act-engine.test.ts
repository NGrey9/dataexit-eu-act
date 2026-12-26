import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ART29_BAN_DATE,
  PRESET_CONTRACTS,
  auditCloudContract,
  calculateEgressFeeCents,
  calculateEgressSavings,
  classifyDataActRegime,
  daysUntilArt29Ban,
  escapeHtml,
  formatCents,
  generateAuditMarkdownReport,
  generatePrintableHtmlReport,
  generateSwitchingNoticeJson,
  generateSwitchingNoticeMarkdown,
  parseCurrencyToCents,
  parseDecimalToScaledBigInt,
} from '../src/core/data-act-engine.ts';

test('BigInt cent-exact arithmetic avoids IEEE-754 drift and scales to petabyte egress', () => {
  // Classic IEEE-754 trap: 0.1 + 0.2 === 0.30000000000000004 in float
  const sum = parseCurrencyToCents('0.10', 'a') + parseCurrencyToCents('0.20', 'b');
  assert.equal(sum, 30n);
  assert.equal(formatCents(sum, 'EUR'), '€0.30');

  // Preset A exact calculation: 120 TB (120,000 GB) * €0.09/GB = €10,800.00 = 1,080,000 cents
  const presetAFee = calculateEgressFeeCents('120000', '0.09');
  assert.equal(presetAFee, 1_080_000n);
  assert.equal(formatCents(presetAFee, 'EUR'), '€10,800.00');
  assert.equal(formatCents(presetAFee, 'USD'), '$10,800.00');

  // Fractional half-away-from-zero rounding: 1 GB * 0.085 = 8.5 cents -> 9 cents
  assert.equal(calculateEgressFeeCents('1', '0.085'), 9n);
  // 333.333 GB * 0.0875/GB = 29.1666375 -> 2917 cents (€29.17)
  assert.equal(calculateEgressFeeCents('333.333', '0.0875'), 2917n);

  // Petabyte-scale precision (1,000,000 TB = 10^9 GB * €0.09/GB = €90,000,000.00)
  const petabyteFee = calculateEgressFeeCents('1000000000', '0.09');
  assert.equal(petabyteFee, 9_000_000_000n);
  assert.equal(formatCents(petabyteFee, 'EUR'), '€90,000,000.00');

  // Rejects malformed / negative / non-finite numbers
  assert.throws(() => parseDecimalToScaledBigInt('-10', 2, 'fee'), /negative/i);
  assert.throws(() => parseDecimalToScaledBigInt(Number.NaN, 2, 'fee'), /non-finite/i);
  assert.throws(() => parseDecimalToScaledBigInt('12.3.4', 2, 'fee'), /malformed/i);
});

test('Boundary date enforcement: 2027-01-11 transitional reduced-cost vs 2027-01-12 Art. 29(1) zero-fee ban', () => {
  assert.equal(classifyDataActRegime('2023-12-31'), 'PRE_DATA_ACT');
  assert.equal(classifyDataActRegime('2024-01-11'), 'TRANSITIONAL_REDUCED_COST');
  assert.equal(classifyDataActRegime('2027-01-11'), 'TRANSITIONAL_REDUCED_COST');
  assert.equal(classifyDataActRegime(ART29_BAN_DATE), 'POST_ART29_ZERO_FEE_BAN');
  assert.equal(classifyDataActRegime('2027-01-13'), 'POST_ART29_ZERO_FEE_BAN');

  assert.equal(daysUntilArt29Ban('2027-01-11'), 1);
  assert.equal(daysUntilArt29Ban('2027-01-12'), 0);
  assert.equal(daysUntilArt29Ban('2027-01-13'), -1);

  assert.throws(() => daysUntilArt29Ban('2027-02-30'), /Invalid calendar date/);
  assert.throws(() => daysUntilArt29Ban('12/01/2027'), /expected ISO YYYY-MM-DD/);

  // On 2027-01-11 with €1,200.00 disclosed direct cost vs €10,800.00 billed egress -> €1,200 allowed, €9,600 excess reclaimable
  const dayBefore = auditCloudContract(PRESET_CONTRACTS['legacy-hyperscaler-lockin'], {
    auditDate: '2027-01-11',
  });
  assert.equal(dayBefore.regime, 'TRANSITIONAL_REDUCED_COST');
  assert.equal(dayBefore.daysToArt29Ban, 1);
  assert.equal(dayBefore.financials.totalSwitchingChargesCents, '1080000');
  assert.equal(dayBefore.financials.allowedSwitchingFeeCents, '120000');
  assert.equal(dayBefore.financials.reclaimableWaiverCents, '960000');
  assert.equal(dayBefore.financials.reclaimableWaiverFormatted, '€9,600.00');
  assert.equal(dayBefore.financials.post2027Jan12WaiverFormatted, '€10,800.00');
  assert.ok(dayBefore.findings.some((f) => f.code === 'ART29_3_EXCESSIVE_TRANSITIONAL_FEE'));

  // On 2027-01-11 when billed fee <= direct cost & published -> Art. 29 transitional check PASSES
  const cappedDayBefore = auditCloudContract(
    {
      ...PRESET_CONTRACTS['art29-compliant-zero-egress'],
      egressVolumeTb: '10',
      egressRatePerGb: '0.05', // €500.00
      disclosedDirectCost: '500.00',
      feeTransparencyPublished: true,
    },
    { auditDate: '2027-01-11' },
  );
  assert.equal(cappedDayBefore.status, 'COMPLIANT');
  assert.equal(cappedDayBefore.exitCode, 0);
  assert.equal(cappedDayBefore.financials.allowedSwitchingFeeCents, '50000');
  assert.equal(cappedDayBefore.financials.reclaimableWaiverCents, '0');
  assert.equal(cappedDayBefore.financials.post2027Jan12WaiverCents, '50000');

  // Exact same contract 1 day later on 2027-01-12 -> CRITICAL Art. 29(1) ban violation!
  const dayOfBan = auditCloudContract(
    {
      ...PRESET_CONTRACTS['art29-compliant-zero-egress'],
      egressVolumeTb: '10',
      egressRatePerGb: '0.05', // €500.00
      disclosedDirectCost: '500.00',
      feeTransparencyPublished: true,
    },
    { auditDate: '2027-01-12' },
  );
  assert.equal(dayOfBan.status, 'ART29_VIOLATION');
  assert.equal(dayOfBan.exitCode, 2);
  assert.equal(dayOfBan.financials.allowedSwitchingFeeCents, '0');
  assert.equal(dayOfBan.financials.reclaimableWaiverCents, '50000');
  assert.equal(dayOfBan.financials.reclaimableWaiverFormatted, '€500.00');
  assert.ok(dayOfBan.findings.some((f) => f.code === 'ART29_1_ILLEGAL_SWITCHING_FEE'));
});

test('Three built-in presets produce exact expected compliance verdicts and BigInt totals', () => {
  // Preset (a): Legacy Hyperscaler Lock-In (120 TB @ €0.09/GB = €10,800.00, 90d notice)
  const reportA = auditCloudContract(PRESET_CONTRACTS['legacy-hyperscaler-lockin'], {
    auditDate: '2027-01-12',
  });
  assert.equal(reportA.status, 'ART29_VIOLATION');
  assert.equal(reportA.hasArt29Violation, true);
  assert.equal(reportA.exitCode, 2);
  assert.equal(reportA.complianceScore, 15);
  assert.equal(reportA.financials.reclaimableWaiverCents, '1080000');
  assert.equal(reportA.financials.reclaimableWaiverFormatted, '€10,800.00');
  assert.ok(reportA.findings.some((f) => f.code === 'ART29_1_ILLEGAL_SWITCHING_FEE'));
  assert.ok(reportA.findings.some((f) => f.code === 'ART25_2_D_EXCESSIVE_NOTICE_PERIOD'));
  assert.ok(reportA.findings.some((f) => f.code === 'ART25_2_A_TRANSITION_PERIOD_BREACH'));
  assert.ok(reportA.findings.some((f) => f.code === 'ART25_2_G_INSUFFICIENT_RETRIEVAL_PERIOD'));
  assert.ok(reportA.findings.some((f) => f.code === 'ART25_2_H_MISSING_ERASURE_GUARANTEE'));

  // Preset (b): EU B2B SaaS Vendor Audit (Missing Art. 30 Open Export + 60d transition + €2,450 fee)
  const reportB = auditCloudContract(PRESET_CONTRACTS['eu-b2b-saas-audit'], {
    auditDate: '2027-01-12',
  });
  assert.equal(reportB.status, 'ART29_VIOLATION');
  assert.equal(reportB.exitCode, 2);
  assert.equal(reportB.financials.egressFeeCents, '90000'); // 18 TB * €0.05/GB = €900.00
  assert.equal(reportB.financials.flatSwitchingFeeCents, '155000'); // €1,550.00
  assert.equal(reportB.financials.reclaimableWaiverCents, '245000'); // €2,450.00
  assert.equal(reportB.financials.reclaimableWaiverFormatted, '€2,450.00');
  assert.ok(reportB.findings.some((f) => f.code === 'ART30_MISSING_OPEN_EXPORT_AND_INTERFACES'));
  assert.ok(reportB.findings.some((f) => f.code === 'ART25_2_A_TRANSITION_PERIOD_BREACH'));
  assert.ok(reportB.findings.some((f) => f.code === 'ART26_28_MISSING_SWITCHING_REGISTER'));

  // Preset (c): Art. 29 Compliant Zero-Egress Switching Contract (100/100 PASS)
  const reportC = auditCloudContract(PRESET_CONTRACTS['art29-compliant-zero-egress'], {
    auditDate: '2027-01-12',
  });
  assert.equal(reportC.status, 'COMPLIANT');
  assert.equal(reportC.hasArt29Violation, false);
  assert.equal(reportC.exitCode, 0);
  assert.equal(reportC.complianceScore, 100);
  assert.equal(reportC.findings.length, 0);
  assert.equal(reportC.financials.reclaimableWaiverCents, '0');
  assert.equal(reportC.financials.reclaimableWaiverFormatted, '€0.00');
  assert.equal(reportC.portabilityManifest.manifestSha256.length, 64);
  assert.equal(reportC.auditSha256.length, 64);
});

test('Itemized cloud billing lines, early termination separation, and Art. 25(4) technical extension work cleanly', () => {
  const report = auditCloudContract(
    {
      contractId: 'AWS-EU-CUR-2027',
      customerName: 'Bavaria MedTech GmbH',
      providerName: 'Hyperscaler Cloud AWS-EU',
      currency: 'USD',
      noticePeriodDays: 60,
      transitionPeriodDays: 90,
      technicalExtensionJustified: true, // Allowed up to 210 days under Art. 25(4)
      dataRetrievalPeriodDays: 30,
      erasureGuarantee: true,
      openExportFormats: ['parquet', 'json-ld'],
      openInterfacesAvailable: true,
      hasOnlineSwitchingRegister: true,
      billingLineItems: [
        { description: 'S3 Internet Data Transfer Out', category: 'egress', volumeTb: '50', ratePerGb: '0.09' }, // $4,500.00
        { description: 'RDS Snapshot Bulk Export API', category: 'export_api', amount: '350.25' },
        { description: 'Account Switching Admin Charge', category: 'switching_admin', amount: '149.75' },
        { description: 'Monthly EC2 Compute (Non-Switching)', category: 'compute_storage', amount: '12000.00' },
        { description: 'Fixed-Term Early Termination Fee', category: 'early_termination_penalty', amount: '2500.00' },
      ],
    },
    { auditDate: '2027-01-12' },
  );

  // Switching total = $4,500.00 + $350.25 + $149.75 = $5,000.00 (excludes compute $12,000 and separate early-term $2,500)
  assert.equal(report.financials.egressFeeCents, '450000');
  assert.equal(report.financials.itemizedSwitchingFeesCents, '50000');
  assert.equal(report.financials.totalSwitchingChargesCents, '500000');
  assert.equal(report.financials.reclaimableWaiverFormatted, '$5,000.00');
  assert.equal(report.financials.nonSwitchingComputeFormatted, '$12,000.00');
  assert.equal(report.financials.earlyTerminationPenaltyFormatted, '$2,500.00');

  // Art. 25(4) justified extension <= 210 days passes transition check
  assert.ok(!report.findings.some((f) => f.code === 'ART25_2_A_TRANSITION_PERIOD_BREACH'));
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0]?.code, 'ART29_1_ILLEGAL_SWITCHING_FEE');
});

test('Switching Notice (Markdown/JSON), Egress Savings Calculator, and XSS-escaped Printable HTML', () => {
  const savings = calculateEgressSavings({
    egressVolumeTb: '120',
    egressRatePerGb: '0.09',
    disclosedDirectCost: '1500.00',
    feeTransparencyPublished: true,
    currency: 'EUR',
    auditDate: '2027-01-11',
  });
  assert.equal(savings.egressFeeCents, '1080000');
  assert.equal(savings.reclaimableOnAuditDateFormatted, '€9,300.00');
  assert.equal(savings.post2027Jan12ZeroFeeWaiverFormatted, '€10,800.00');
  assert.equal(savings.deltaFromTransitionalToPostBanFormatted, '€1,500.00');

  const xssPayload = '<script>window.__xss=1</script><img src=x onerror="window.__xss=2">';
  const report = auditCloudContract({
    ...PRESET_CONTRACTS['legacy-hyperscaler-lockin'],
    customerName: `Nordwerk ${xssPayload}`,
    notes: `Urgent audit ${xssPayload}`,
  });

  const noticeMd = generateSwitchingNoticeMarkdown(report, {
    destinationProviderName: 'Sovereign Cloud EU',
  });
  assert.ok(noticeMd.includes('FORMAL SWITCHING NOTICE'));
  assert.ok(noticeMd.includes('€10,800.00'));
  assert.ok(noticeMd.includes(report.portabilityManifest.manifestSha256));

  const noticeJson = generateSwitchingNoticeJson(report);
  assert.equal(noticeJson.documentType, 'EU_DATA_ACT_FORMAL_SWITCHING_NOTICE');
  assert.equal(noticeJson.statutoryDemands.article29FeeWaiverCents, '1080000');

  const mdReport = generateAuditMarkdownReport(report);
  assert.ok(mdReport.includes('DataExit Kit — EU Data Act Compliance & FinOps Audit Report'));

  const printableHtml = generatePrintableHtmlReport(report);
  assert.ok(!printableHtml.includes('<script>'), 'Printable HTML must never contain unescaped <script>');
  assert.ok(!printableHtml.includes('<img src=x'), 'Printable HTML must escape injected <img> tags');
  assert.ok(printableHtml.includes(escapeHtml(xssPayload)));
});
