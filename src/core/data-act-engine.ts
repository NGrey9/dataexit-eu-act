import { createHash } from 'node:crypto';

/**
 * EU Data Act — Regulation (EU) 2023/2854 Statutory Milestones & Bounds.
 */
export const REGULATION_ID = 'Regulation (EU) 2023/2854 (EU Data Act)' as const;
export const DATA_ACT_ENTRY_DATE = '2024-01-11' as const;
export const DATA_ACT_APPLICATION_DATE = '2025-09-12' as const;
export const ART29_BAN_DATE = '2027-01-12' as const;

export const MAX_NOTICE_DAYS = 60 as const; // Art. 25(2)(d): max 2 months
export const MAX_TRANSITION_DAYS = 30 as const; // Art. 25(2)(a): max 30 calendar days
export const MAX_TECHNICAL_EXTENSION_DAYS = 210 as const; // Art. 25(4): max 7 months if justified
export const MIN_RETRIEVAL_DAYS = 30 as const; // Art. 25(2)(g): min 30 calendar days

export const OPEN_EXPORT_FORMATS = [
  'json',
  'json-ld',
  'ndjson',
  'csv',
  'parquet',
  'sql',
  'avro',
  'orc',
  'xml',
  's3-compatible',
  'oci',
] as const;

export type SupportedCurrency = 'EUR' | 'USD';
export type ProviderType = 'IaaS' | 'PaaS' | 'SaaS';
export type BillingLineCategory =
  | 'egress'
  | 'switching_admin'
  | 'export_api'
  | 'direct_cost_reimbursement'
  | 'compute_storage'
  | 'early_termination_penalty';

export type ComplianceRegime =
  | 'POST_ART29_ZERO_FEE_BAN'
  | 'TRANSITIONAL_REDUCED_COST'
  | 'PRE_DATA_ACT';

export type AuditStatus = 'COMPLIANT' | 'ART29_VIOLATION' | 'NON_COMPLIANT';
export type FindingSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM';

export interface BillingLineItemInput {
  id?: string;
  description: string;
  category: BillingLineCategory;
  amount?: string | number;
  volumeGb?: string | number;
  volumeTb?: string | number;
  ratePerGb?: string | number;
}

export interface PortableDatasetInput {
  name: string;
  engine: string;
  estimatedGb: string | number;
  exportFormat: string;
  containsPersonalData?: boolean;
  schemaUri?: string;
}

export interface CloudContractInput {
  contractId: string;
  customerName: string;
  customerEntityCountry?: string;
  providerName: string;
  providerType?: ProviderType;
  serviceRegion?: string;
  currency?: SupportedCurrency;
  switchingDate?: string;
  egressVolumeTb?: string | number;
  egressVolumeGb?: string | number;
  egressRatePerGb?: string | number;
  flatSwitchingFee?: string | number;
  disclosedDirectCost?: string | number;
  feeTransparencyPublished?: boolean;
  earlyTerminationPenalty?: string | number;
  billingLineItems?: BillingLineItemInput[];
  noticePeriodDays?: number;
  noticePeriodMonths?: number;
  transitionPeriodDays?: number;
  technicalExtensionJustified?: boolean;
  dataRetrievalPeriodDays?: number;
  erasureGuarantee?: boolean;
  openExportFormats?: string[];
  openInterfacesAvailable?: boolean;
  hasOnlineSwitchingRegister?: boolean;
  onlineSwitchingRegisterUrl?: string;
  art31CustomExempt?: boolean;
  notes?: string;
  portableDatasets?: PortableDatasetInput[];
}

export interface AuditOptions {
  auditDate?: string;
}

export interface ComplianceFinding {
  code: string;
  article: string;
  severity: FindingSeverity;
  title: string;
  observed: string;
  statutoryRequirement: string;
  remediation: string;
  financialImpactCents: string;
  financialImpactFormatted: string;
}

export interface ControlCheckResult {
  id: string;
  article: string;
  label: string;
  passed: boolean;
  weight: number;
  earned: number;
  detail: string;
}

export interface FinancialBreakdown {
  currency: SupportedCurrency;
  egressVolumeGb: string;
  egressVolumeTb: string;
  egressRatePerGb: string;
  egressFeeCents: string;
  egressFeeFormatted: string;
  flatSwitchingFeeCents: string;
  flatSwitchingFeeFormatted: string;
  itemizedSwitchingFeesCents: string;
  itemizedSwitchingFeesFormatted: string;
  totalSwitchingChargesCents: string;
  totalSwitchingChargesFormatted: string;
  disclosedDirectCostCents: string | null;
  disclosedDirectCostFormatted: string | null;
  allowedSwitchingFeeCents: string;
  allowedSwitchingFeeFormatted: string;
  reclaimableWaiverCents: string;
  reclaimableWaiverFormatted: string;
  post2027Jan12WaiverCents: string;
  post2027Jan12WaiverFormatted: string;
  earlyTerminationPenaltyCents: string;
  earlyTerminationPenaltyFormatted: string;
  nonSwitchingComputeCents: string;
  nonSwitchingComputeFormatted: string;
}

export interface PortableDatasetEntry {
  name: string;
  engine: string;
  estimatedGb: string;
  exportFormat: string;
  openFormatCompliant: boolean;
  containsPersonalData: boolean;
  schemaUri: string | null;
  datasetDigestSha256: string;
}

export interface ErasureAttestationTemplate {
  articleBasis: 'Regulation (EU) 2023/2854 Art. 25(2)(h)';
  requiredAfterRetrievalDays: number;
  attestationStatus: 'CONTRACTUALLY_GUARANTEED' | 'MISSING_CONTRACTUAL_GUARANTEE';
  verificationMethod: 'SHA-256 Canonical Manifest + Signed Provider Deletion Certificate';
  erasureDeadlineDaysFromInitiation: number;
}

export interface DataPortabilityManifest {
  manifestVersion: '1.0.0';
  regulation: typeof REGULATION_ID;
  contractId: string;
  customerName: string;
  providerName: string;
  providerType: ProviderType;
  auditDate: string;
  openInterfacesAvailable: boolean;
  onlineSwitchingRegisterUrl: string | null;
  declaredExportFormats: string[];
  recognizedOpenFormats: string[];
  datasets: PortableDatasetEntry[];
  erasureAttestation: ErasureAttestationTemplate;
  manifestSha256: string;
}

export interface DataActAuditReport {
  schemaVersion: '1.0.0';
  engine: 'DataExit Kit';
  regulation: typeof REGULATION_ID;
  contractId: string;
  customerName: string;
  customerEntityCountry: string;
  providerName: string;
  providerType: ProviderType;
  serviceRegion: string;
  auditDate: string;
  regime: ComplianceRegime;
  daysToArt29Ban: number;
  art31CustomExempt: boolean;
  status: AuditStatus;
  hasArt29Violation: boolean;
  exitCode: 0 | 2;
  complianceScore: number;
  noticePeriodDays: number;
  transitionPeriodDays: number;
  dataRetrievalPeriodDays: number;
  erasureGuarantee: boolean;
  openInterfacesAvailable: boolean;
  hasOnlineSwitchingRegister: boolean;
  notes: string;
  financials: FinancialBreakdown;
  checks: ControlCheckResult[];
  findings: ComplianceFinding[];
  portabilityManifest: DataPortabilityManifest;
  auditSha256: string;
}

export interface EgressSavingsInput {
  egressVolumeTb?: string | number;
  egressVolumeGb?: string | number;
  egressRatePerGb: string | number;
  flatSwitchingFee?: string | number;
  disclosedDirectCost?: string | number;
  feeTransparencyPublished?: boolean;
  currency?: SupportedCurrency;
  auditDate?: string;
}

export interface EgressSavingsResult {
  currency: SupportedCurrency;
  auditDate: string;
  regime: ComplianceRegime;
  daysToArt29Ban: number;
  egressVolumeGb: string;
  egressVolumeTb: string;
  egressRatePerGb: string;
  egressFeeCents: string;
  egressFeeFormatted: string;
  flatSwitchingFeeCents: string;
  flatSwitchingFeeFormatted: string;
  totalSwitchingChargesCents: string;
  totalSwitchingChargesFormatted: string;
  allowedOnAuditDateCents: string;
  allowedOnAuditDateFormatted: string;
  reclaimableOnAuditDateCents: string;
  reclaimableOnAuditDateFormatted: string;
  transitionalDirectCostCents: string | null;
  post2027Jan12ZeroFeeWaiverCents: string;
  post2027Jan12ZeroFeeWaiverFormatted: string;
  deltaFromTransitionalToPostBanCents: string;
  deltaFromTransitionalToPostBanFormatted: string;
}

export interface NoticeOptions {
  targetProviderName?: string;
  destinationProviderName?: string;
  authorizedSignatory?: string;
  signatoryTitle?: string;
  contactEmail?: string;
  requestedSwitchingStartDate?: string;
}

export interface SwitchingNoticeDocument {
  documentType: 'EU_DATA_ACT_FORMAL_SWITCHING_NOTICE';
  schemaVersion: '1.0.0';
  regulation: typeof REGULATION_ID;
  referenceId: string;
  auditDate: string;
  regime: ComplianceRegime;
  contractId: string;
  customerName: string;
  customerEntityCountry: string;
  sourceProvider: string;
  destinationProvider: string;
  authorizedSignatory: string;
  signatoryTitle: string;
  contactEmail: string;
  statutoryDemands: {
    article29FeeWaiverCents: string;
    article29FeeWaiverFormatted: string;
    post2027Jan12FullWaiverCents: string;
    post2027Jan12FullWaiverFormatted: string;
    maxNoticeDays: number;
    maxTransitionDays: number;
    minRetrievalDays: number;
    requiredOpenFormats: string[];
    erasureAttestationRequired: boolean;
  };
  citedViolations: Array<{
    code: string;
    article: string;
    severity: FindingSeverity;
    financialImpactFormatted: string;
  }>;
  portabilityManifestSha256: string;
  auditSha256: string;
  markdownLetter: string;
}

const VOLUME_SCALE = 6; // 1 GB = 1,000,000 micro-GB
const RATE_SCALE = 6; // 1.000000 EUR/USD per GB
const CENT_SCALE = 2; // 1.00 = 100 cents
const PRODUCT_TO_CENT_DIVISOR = 10_000_000_000n; // 10^(6 + 6 - 2)

/**
 * Validates strict YYYY-MM-DD calendar dates and returns UTC epoch day count.
 */
export function parseIsoDateToUtcDay(dateStr: string, fieldName = 'auditDate'): number {
  if (typeof dateStr !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) {
    throw new Error(`Invalid ${fieldName}: expected ISO YYYY-MM-DD, received "${String(dateStr)}"`);
  }
  const [yStr, mStr, dStr] = dateStr.split('-');
  const year = Number(yStr);
  const month = Number(mStr);
  const day = Number(dStr);
  const utcMs = Date.UTC(year, month - 1, day);
  const check = new Date(utcMs);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() + 1 !== month ||
    check.getUTCDate() !== day
  ) {
    throw new Error(`Invalid calendar date for ${fieldName}: "${dateStr}"`);
  }
  return Math.floor(utcMs / 86_400_000);
}

/**
 * Returns signed calendar days from auditDate until 2027-01-12 (0 on 2027-01-12, +1 on 2027-01-11, -1 on 2027-01-13).
 */
export function daysUntilArt29Ban(auditDate: string): number {
  const auditDay = parseIsoDateToUtcDay(auditDate, 'auditDate');
  const banDay = parseIsoDateToUtcDay(ART29_BAN_DATE, 'ART29_BAN_DATE');
  return banDay - auditDay;
}

/**
 * Classifies the statutory EU Data Act Article 29 regime for a given ISO date.
 */
export function classifyDataActRegime(auditDate: string): ComplianceRegime {
  const day = parseIsoDateToUtcDay(auditDate, 'auditDate');
  const entryDay = parseIsoDateToUtcDay(DATA_ACT_ENTRY_DATE, 'DATA_ACT_ENTRY_DATE');
  const banDay = parseIsoDateToUtcDay(ART29_BAN_DATE, 'ART29_BAN_DATE');
  if (day >= banDay) {
    return 'POST_ART29_ZERO_FEE_BAN';
  }
  if (day >= entryDay) {
    return 'TRANSITIONAL_REDUCED_COST';
  }
  return 'PRE_DATA_ACT';
}

function expandScientificNumberString(raw: string): string {
  const trimmed = raw.trim();
  if (!/[eE]/.test(trimmed)) {
    return trimmed;
  }
  const match = /^([+-]?)(\d+)(?:\.(\d+))?[eE]([+-]?\d+)$/.exec(trimmed);
  if (!match) {
    return trimmed;
  }
  const sign = match[1] === '-' ? '-' : '';
  const intPart = match[2] ?? '0';
  const fracPart = match[3] ?? '';
  const exp = Number(match[4]);
  if (!Number.isInteger(exp) || Math.abs(exp) > 30) {
    throw new Error(`Exponent out of safe precision bounds: "${raw}"`);
  }
  const digits = `${intPart}${fracPart}`;
  const decimalPos = intPart.length + exp;
  if (decimalPos <= 0) {
    return `${sign}0.${'0'.repeat(-decimalPos)}${digits}`;
  }
  if (decimalPos >= digits.length) {
    return `${sign}${digits}${'0'.repeat(decimalPos - digits.length)}`;
  }
  return `${sign}${digits.slice(0, decimalPos)}.${digits.slice(decimalPos)}`;
}

/**
 * Parses a decimal string or finite number into an exact scaled BigInt
 * with deterministic round-half-away-from-zero when extra fractional digits exist.
 */
export function parseDecimalToScaledBigInt(
  value: string | number,
  scale: number,
  fieldName: string,
  allowNegative = false,
): bigint {
  let raw: string;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`Invalid ${fieldName}: non-finite number`);
    }
    raw = expandScientificNumberString(String(value));
  } else if (typeof value === 'string') {
    raw = expandScientificNumberString(value.trim());
  } else {
    throw new Error(`Invalid ${fieldName}: expected decimal string or number`);
  }

  if (raw.length === 0) {
    throw new Error(`Invalid ${fieldName}: empty numeric value`);
  }

  const match = /^([+-])?(\d+)(?:\.(\d+))?$/.exec(raw);
  if (!match) {
    throw new Error(`Invalid ${fieldName}: malformed decimal "${raw}"`);
  }

  const isNeg = match[1] === '-';
  if (isNeg && !allowNegative) {
    throw new Error(`Invalid ${fieldName}: negative value "${raw}" is not allowed`);
  }

  const intPart = match[2] ?? '0';
  const fracPart = match[3] ?? '';

  let scaledAbs: bigint;
  const factor = 10n ** BigInt(scale);
  if (fracPart.length <= scale) {
    const paddedFrac = fracPart.padEnd(scale, '0');
    scaledAbs = BigInt(intPart) * factor + (scale > 0 ? BigInt(paddedFrac) : 0n);
  } else {
    const keptFrac = fracPart.slice(0, scale);
    const nextDigit = Number(fracPart[scale]);
    scaledAbs = BigInt(intPart) * factor + (scale > 0 ? BigInt(keptFrac) : 0n);
    if (nextDigit >= 5) {
      scaledAbs += 1n;
    }
  }

  return isNeg && scaledAbs !== 0n ? -scaledAbs : scaledAbs;
}

export function parseCurrencyToCents(value: string | number, fieldName: string): bigint {
  return parseDecimalToScaledBigInt(value, CENT_SCALE, fieldName, false);
}

/**
 * Divides two non-negative BigInts with deterministic round-half-away-from-zero.
 */
export function divideRoundHalfUp(numerator: bigint, denominator: bigint): bigint {
  if (denominator <= 0n) {
    throw new Error('Denominator must be positive');
  }
  const sign = numerator < 0n ? -1n : 1n;
  const absNum = numerator < 0n ? -numerator : numerator;
  const quotient = (absNum + denominator / 2n) / denominator;
  return sign * quotient;
}

/**
 * Computes exact cent-precision egress fee using BigInt scaled arithmetic:
 * volumeGb (scale 10^6) * ratePerGb (scale 10^6) -> cents (scale 10^2).
 */
export function calculateEgressFeeCents(
  volumeGb: string | number,
  ratePerGb: string | number,
): bigint {
  const volScaled = parseDecimalToScaledBigInt(volumeGb, VOLUME_SCALE, 'egressVolumeGb');
  const rateScaled = parseDecimalToScaledBigInt(ratePerGb, RATE_SCALE, 'egressRatePerGb');
  return divideRoundHalfUp(volScaled * rateScaled, PRODUCT_TO_CENT_DIVISOR);
}

/**
 * Converts a scaled BigInt back into a canonical normalized decimal string.
 */
export function formatScaledBigInt(value: bigint, scale: number, trimTrailingZeros = true): string {
  const isNeg = value < 0n;
  const abs = isNeg ? -value : value;
  if (scale === 0) {
    return `${isNeg ? '-' : ''}${abs.toString()}`;
  }
  const factor = 10n ** BigInt(scale);
  const whole = abs / factor;
  const frac = (abs % factor).toString().padStart(scale, '0');
  if (!trimTrailingZeros) {
    return `${isNeg ? '-' : ''}${whole.toString()}.${frac}`;
  }
  const trimmed = frac.replace(/0+$/, '');
  return trimmed.length > 0
    ? `${isNeg ? '-' : ''}${whole.toString()}.${trimmed}`
    : `${isNeg ? '-' : ''}${whole.toString()}`;
}

/**
 * Formats integer BigInt cents into an exact currency string (e.g. €10,800.00 or $10,800.00).
 */
export function formatCents(cents: bigint, currency: SupportedCurrency = 'EUR'): string {
  const symbol = currency === 'USD' ? '$' : '€';
  const isNeg = cents < 0n;
  const abs = isNeg ? -cents : cents;
  const whole = abs / 100n;
  const frac = (abs % 100n).toString().padStart(2, '0');
  const wholeGrouped = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${isNeg ? '-' : ''}${symbol}${wholeGrouped}.${frac}`;
}

function stableCanonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableCanonicalJson(item)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${stableCanonicalJson(record[key])}`)
    .join(',')}}`;
}

export function sha256Canonical(value: unknown): string {
  return createHash('sha256').update(stableCanonicalJson(value), 'utf8').digest('hex');
}

function normalizeCurrency(currency?: string): SupportedCurrency {
  if (currency === undefined) {
    return 'EUR';
  }
  const upper = currency.trim().toUpperCase();
  if (upper === 'EUR' || upper === 'USD') {
    return upper;
  }
  throw new Error(`Unsupported currency "${currency}": expected "EUR" or "USD"`);
}

function normalizeProviderType(providerType?: string): ProviderType {
  if (providerType === undefined) {
    return 'IaaS';
  }
  if (providerType === 'IaaS' || providerType === 'PaaS' || providerType === 'SaaS') {
    return providerType;
  }
  throw new Error(`Unsupported providerType "${providerType}": expected IaaS, PaaS, or SaaS`);
}

function resolveVolumeGbScaled(
  volumeGb: string | number | undefined,
  volumeTb: string | number | undefined,
): bigint {
  if (volumeGb !== undefined && volumeTb !== undefined) {
    const gbScaled = parseDecimalToScaledBigInt(volumeGb, VOLUME_SCALE, 'egressVolumeGb');
    const tbAsGbScaled =
      parseDecimalToScaledBigInt(volumeTb, VOLUME_SCALE, 'egressVolumeTb') * 1000n;
    return gbScaled > 0n ? gbScaled : tbAsGbScaled;
  }
  if (volumeGb !== undefined) {
    return parseDecimalToScaledBigInt(volumeGb, VOLUME_SCALE, 'egressVolumeGb');
  }
  if (volumeTb !== undefined) {
    return parseDecimalToScaledBigInt(volumeTb, VOLUME_SCALE, 'egressVolumeTb') * 1000n;
  }
  return 0n;
}

function assertNonNegativeInteger(value: number, fieldName: string): number {
  if (!Number.isInteger(value) || value < 0 || value > 3650) {
    throw new Error(`Invalid ${fieldName}: expected integer between 0 and 3650, received ${String(value)}`);
  }
  return value;
}

function isRecognizedOpenFormat(format: string): boolean {
  const normalized = format.trim().toLowerCase();
  return (OPEN_EXPORT_FORMATS as readonly string[]).includes(normalized);
}

/**
 * Standalone BigInt cent-exact egress & switching savings calculator (used by MCP & UI).
 */
export function calculateEgressSavings(input: EgressSavingsInput): EgressSavingsResult {
  const currency = normalizeCurrency(input.currency);
  const auditDate = input.auditDate ?? ART29_BAN_DATE;
  const regime = classifyDataActRegime(auditDate);
  const daysToBan = daysUntilArt29Ban(auditDate);

  const volGbScaled = resolveVolumeGbScaled(input.egressVolumeGb, input.egressVolumeTb);
  const rateScaled = parseDecimalToScaledBigInt(
    input.egressRatePerGb ?? 0,
    RATE_SCALE,
    'egressRatePerGb',
  );
  const egressFeeCents = divideRoundHalfUp(volGbScaled * rateScaled, PRODUCT_TO_CENT_DIVISOR);
  const flatSwitchingFeeCents =
    input.flatSwitchingFee !== undefined
      ? parseCurrencyToCents(input.flatSwitchingFee, 'flatSwitchingFee')
      : 0n;

  const totalSwitchingChargesCents = egressFeeCents + flatSwitchingFeeCents;
  const disclosedDirectCostCents =
    input.disclosedDirectCost !== undefined
      ? parseCurrencyToCents(input.disclosedDirectCost, 'disclosedDirectCost')
      : null;

  const transparencyOk = input.feeTransparencyPublished ?? disclosedDirectCostCents !== null;

  let allowedOnAuditDateCents = 0n;
  if (regime === 'POST_ART29_ZERO_FEE_BAN') {
    allowedOnAuditDateCents = 0n;
  } else if (regime === 'TRANSITIONAL_REDUCED_COST') {
    if (disclosedDirectCostCents !== null && transparencyOk) {
      allowedOnAuditDateCents =
        totalSwitchingChargesCents < disclosedDirectCostCents
          ? totalSwitchingChargesCents
          : disclosedDirectCostCents;
    } else {
      allowedOnAuditDateCents = 0n;
    }
  } else {
    allowedOnAuditDateCents = totalSwitchingChargesCents;
  }

  const reclaimableOnAuditDateCents =
    totalSwitchingChargesCents > allowedOnAuditDateCents
      ? totalSwitchingChargesCents - allowedOnAuditDateCents
      : 0n;

  const post2027Jan12ZeroFeeWaiverCents = totalSwitchingChargesCents;
  const transitionalAllowed =
    disclosedDirectCostCents !== null && transparencyOk
      ? totalSwitchingChargesCents < disclosedDirectCostCents
        ? totalSwitchingChargesCents
        : disclosedDirectCostCents
      : 0n;
  const deltaFromTransitionalToPostBanCents = transitionalAllowed;

  return {
    currency,
    auditDate,
    regime,
    daysToArt29Ban: daysToBan,
    egressVolumeGb: formatScaledBigInt(volGbScaled, VOLUME_SCALE),
    egressVolumeTb: formatScaledBigInt(divideRoundHalfUp(volGbScaled, 1000n), VOLUME_SCALE),
    egressRatePerGb: formatScaledBigInt(rateScaled, RATE_SCALE, false).replace(/0{0,4}$/, ''),
    egressFeeCents: egressFeeCents.toString(),
    egressFeeFormatted: formatCents(egressFeeCents, currency),
    flatSwitchingFeeCents: flatSwitchingFeeCents.toString(),
    flatSwitchingFeeFormatted: formatCents(flatSwitchingFeeCents, currency),
    totalSwitchingChargesCents: totalSwitchingChargesCents.toString(),
    totalSwitchingChargesFormatted: formatCents(totalSwitchingChargesCents, currency),
    allowedOnAuditDateCents: allowedOnAuditDateCents.toString(),
    allowedOnAuditDateFormatted: formatCents(allowedOnAuditDateCents, currency),
    reclaimableOnAuditDateCents: reclaimableOnAuditDateCents.toString(),
    reclaimableOnAuditDateFormatted: formatCents(reclaimableOnAuditDateCents, currency),
    transitionalDirectCostCents: disclosedDirectCostCents?.toString() ?? null,
    post2027Jan12ZeroFeeWaiverCents: post2027Jan12ZeroFeeWaiverCents.toString(),
    post2027Jan12ZeroFeeWaiverFormatted: formatCents(post2027Jan12ZeroFeeWaiverCents, currency),
    deltaFromTransitionalToPostBanCents: deltaFromTransitionalToPostBanCents.toString(),
    deltaFromTransitionalToPostBanFormatted: formatCents(
      deltaFromTransitionalToPostBanCents,
      currency,
    ),
  };
}

/**
 * Builds a deterministic SHA-256 EU Data Act Data Portability & Erasure Manifest.
 */
export function buildPortabilityManifest(
  input: CloudContractInput,
  auditDate: string,
  resolved: {
    providerType: ProviderType;
    noticePeriodDays: number;
    transitionPeriodDays: number;
    dataRetrievalPeriodDays: number;
    erasureGuarantee: boolean;
    openExportFormats: string[];
    openInterfacesAvailable: boolean;
  },
): DataPortabilityManifest {
  const recognizedOpenFormats = resolved.openExportFormats.filter((fmt) =>
    isRecognizedOpenFormat(fmt),
  );
  const rawDatasets: PortableDatasetInput[] =
    input.portableDatasets && input.portableDatasets.length > 0
      ? input.portableDatasets
      : [
          {
            name: 'primary-tenant-datastore',
            engine: resolved.providerType === 'SaaS' ? 'PostgreSQL / Tenant Export' : 'Object Storage & Relational DB',
            estimatedGb: formatScaledBigInt(
              resolveVolumeGbScaled(input.egressVolumeGb, input.egressVolumeTb),
              VOLUME_SCALE,
            ),
            exportFormat: recognizedOpenFormats[0] ?? resolved.openExportFormats[0] ?? 'unstructured-proprietary',
            containsPersonalData: true,
          },
        ];

  const datasets: PortableDatasetEntry[] = rawDatasets.map((ds) => {
    const estGbScaled = parseDecimalToScaledBigInt(ds.estimatedGb ?? 0, VOLUME_SCALE, 'dataset.estimatedGb');
    const estGbStr = formatScaledBigInt(estGbScaled, VOLUME_SCALE);
    const fmt = String(ds.exportFormat || 'unknown').trim().toLowerCase();
    const baseEntry = {
      name: String(ds.name).trim(),
      engine: String(ds.engine || 'unspecified').trim(),
      estimatedGb: estGbStr,
      exportFormat: fmt,
      openFormatCompliant: isRecognizedOpenFormat(fmt),
      containsPersonalData: Boolean(ds.containsPersonalData ?? true),
      schemaUri: ds.schemaUri ? String(ds.schemaUri).trim() : null,
    };
    return {
      ...baseEntry,
      datasetDigestSha256: sha256Canonical(baseEntry),
    };
  });

  const erasureAttestation: ErasureAttestationTemplate = {
    articleBasis: 'Regulation (EU) 2023/2854 Art. 25(2)(h)',
    requiredAfterRetrievalDays: Math.max(resolved.dataRetrievalPeriodDays, MIN_RETRIEVAL_DAYS),
    attestationStatus: resolved.erasureGuarantee
      ? 'CONTRACTUALLY_GUARANTEED'
      : 'MISSING_CONTRACTUAL_GUARANTEE',
    verificationMethod: 'SHA-256 Canonical Manifest + Signed Provider Deletion Certificate',
    erasureDeadlineDaysFromInitiation:
      Math.min(resolved.noticePeriodDays, MAX_NOTICE_DAYS) +
      Math.min(resolved.transitionPeriodDays, MAX_TRANSITION_DAYS) +
      Math.max(resolved.dataRetrievalPeriodDays, MIN_RETRIEVAL_DAYS),
  };

  const payloadWithoutHash = {
    manifestVersion: '1.0.0' as const,
    regulation: REGULATION_ID,
    contractId: String(input.contractId).trim(),
    customerName: String(input.customerName).trim(),
    providerName: String(input.providerName).trim(),
    providerType: resolved.providerType,
    auditDate,
    openInterfacesAvailable: resolved.openInterfacesAvailable,
    onlineSwitchingRegisterUrl: input.onlineSwitchingRegisterUrl
      ? String(input.onlineSwitchingRegisterUrl).trim()
      : null,
    declaredExportFormats: resolved.openExportFormats,
    recognizedOpenFormats,
    datasets,
    erasureAttestation,
  };

  return {
    ...payloadWithoutHash,
    manifestSha256: sha256Canonical(payloadWithoutHash),
  };
}

/**
 * Audits a Cloud / SaaS contract & egress billing inventory against
 * EU Data Act (Regulation (EU) 2023/2854 — Art. 23, 25, 26, 28, 29, 30, 31).
 */
export function auditCloudContract(
  input: CloudContractInput,
  options: AuditOptions = {},
): DataActAuditReport {
  if (!input || typeof input !== 'object') {
    throw new Error('Contract input must be a JSON object');
  }
  const contractId = String(input.contractId ?? '').trim();
  const customerName = String(input.customerName ?? '').trim();
  const providerName = String(input.providerName ?? '').trim();
  if (!contractId) {
    throw new Error('Missing required field: contractId');
  }
  if (!customerName) {
    throw new Error('Missing required field: customerName');
  }
  if (!providerName) {
    throw new Error('Missing required field: providerName');
  }

  const auditDate = options.auditDate ?? input.switchingDate ?? ART29_BAN_DATE;
  const regime = classifyDataActRegime(auditDate);
  const daysToBan = daysUntilArt29Ban(auditDate);
  const currency = normalizeCurrency(input.currency);
  const providerType = normalizeProviderType(input.providerType);
  const customerEntityCountry = String(input.customerEntityCountry ?? 'EU').trim() || 'EU';
  const serviceRegion = String(input.serviceRegion ?? 'eu-central-1').trim() || 'eu-central-1';
  const art31CustomExempt = Boolean(input.art31CustomExempt ?? false);

  const noticePeriodDays =
    input.noticePeriodDays !== undefined
      ? assertNonNegativeInteger(input.noticePeriodDays, 'noticePeriodDays')
      : input.noticePeriodMonths !== undefined
        ? assertNonNegativeInteger(Math.round(input.noticePeriodMonths * 30), 'noticePeriodMonths')
        : 30;
  const transitionPeriodDays = assertNonNegativeInteger(
    input.transitionPeriodDays ?? 30,
    'transitionPeriodDays',
  );
  const dataRetrievalPeriodDays = assertNonNegativeInteger(
    input.dataRetrievalPeriodDays ?? 30,
    'dataRetrievalPeriodDays',
  );
  const technicalExtensionJustified = Boolean(input.technicalExtensionJustified ?? false);
  const erasureGuarantee = Boolean(input.erasureGuarantee ?? true);
  const openExportFormats = Array.isArray(input.openExportFormats)
    ? input.openExportFormats.map((f) => String(f).trim().toLowerCase()).filter(Boolean)
    : [];
  const openInterfacesAvailable = Boolean(input.openInterfacesAvailable ?? false);
  const hasOnlineSwitchingRegister = Boolean(
    input.hasOnlineSwitchingRegister ?? Boolean(input.onlineSwitchingRegisterUrl),
  );
  const notes = String(input.notes ?? '').trim();

  // Compute BigInt cent-exact primary egress & flat switching fees
  let totalEgressVolGbScaled = resolveVolumeGbScaled(input.egressVolumeGb, input.egressVolumeTb);
  const primaryRateScaled = parseDecimalToScaledBigInt(
    input.egressRatePerGb ?? 0,
    RATE_SCALE,
    'egressRatePerGb',
  );
  let egressFeeCents = divideRoundHalfUp(
    totalEgressVolGbScaled * primaryRateScaled,
    PRODUCT_TO_CENT_DIVISOR,
  );
  const flatSwitchingFeeCents =
    input.flatSwitchingFee !== undefined
      ? parseCurrencyToCents(input.flatSwitchingFee, 'flatSwitchingFee')
      : 0n;

  let itemizedSwitchingFeesCents = 0n;
  let earlyTerminationPenaltyCents =
    input.earlyTerminationPenalty !== undefined
      ? parseCurrencyToCents(input.earlyTerminationPenalty, 'earlyTerminationPenalty')
      : 0n;
  let nonSwitchingComputeCents = 0n;

  if (Array.isArray(input.billingLineItems)) {
    for (const [idx, item] of input.billingLineItems.entries()) {
      if (!item || typeof item !== 'object') {
        throw new Error(`Invalid billingLineItems[${idx}]: expected object`);
      }
      const lineVolGb = resolveVolumeGbScaled(item.volumeGb, item.volumeTb);
      let lineCents: bigint;
      if (item.amount !== undefined) {
        lineCents = parseCurrencyToCents(item.amount, `billingLineItems[${idx}].amount`);
      } else if (lineVolGb > 0n && item.ratePerGb !== undefined) {
        const lineRate = parseDecimalToScaledBigInt(
          item.ratePerGb,
          RATE_SCALE,
          `billingLineItems[${idx}].ratePerGb`,
        );
        lineCents = divideRoundHalfUp(lineVolGb * lineRate, PRODUCT_TO_CENT_DIVISOR);
      } else {
        lineCents = 0n;
      }

      if (item.category === 'egress') {
        totalEgressVolGbScaled += lineVolGb;
        egressFeeCents += lineCents;
      } else if (
        item.category === 'switching_admin' ||
        item.category === 'export_api' ||
        item.category === 'direct_cost_reimbursement'
      ) {
        itemizedSwitchingFeesCents += lineCents;
      } else if (item.category === 'early_termination_penalty') {
        earlyTerminationPenaltyCents += lineCents;
      } else if (item.category === 'compute_storage') {
        nonSwitchingComputeCents += lineCents;
      } else {
        throw new Error(`Unsupported billingLineItems[${idx}].category: "${String(item.category)}"`);
      }
    }
  }

  const totalSwitchingChargesCents =
    egressFeeCents + flatSwitchingFeeCents + itemizedSwitchingFeesCents;
  const disclosedDirectCostCents =
    input.disclosedDirectCost !== undefined
      ? parseCurrencyToCents(input.disclosedDirectCost, 'disclosedDirectCost')
      : null;
  const feeTransparencyPublished = Boolean(
    input.feeTransparencyPublished ?? disclosedDirectCostCents !== null,
  );

  // Determine legally allowed switching fee & reclaimable waiver under Art. 29
  let allowedSwitchingFeeCents = 0n;
  let art29Pass = true;
  let hasArt29Violation = false;
  const findings: ComplianceFinding[] = [];

  if (art31CustomExempt) {
    allowedSwitchingFeeCents = totalSwitchingChargesCents;
    art29Pass = true;
  } else if (regime === 'POST_ART29_ZERO_FEE_BAN') {
    allowedSwitchingFeeCents = 0n;
    if (totalSwitchingChargesCents > 0n) {
      art29Pass = false;
      hasArt29Violation = true;
      findings.push({
        code: 'ART29_1_ILLEGAL_SWITCHING_FEE',
        article: 'Art. 29(1) & Art. 23',
        severity: 'CRITICAL',
        title: 'Illegal Switching / Data Egress Fee Post-12 January 2027 Ban',
        observed: `Provider levies ${formatCents(totalSwitchingChargesCents, currency)} in switching/data egress charges on ${auditDate} (Egress: ${formatCents(egressFeeCents, currency)}, Flat/Itemized Switching: ${formatCents(flatSwitchingFeeCents + itemizedSwitchingFeesCents, currency)}).`,
        statutoryRequirement:
          'Effective 12 January 2027, Regulation (EU) 2023/2854 Art. 29(1) prohibits providers of data processing services from imposing any switching charges (0% / zero data egress fees) on customers.',
        remediation:
          `Issue a formal Art. 25/29 Switching & Fee-Waiver Notice demanding immediate 100% waiver/refund of ${formatCents(totalSwitchingChargesCents, currency)} and zero-rating of all export data transfer lines.`,
        financialImpactCents: totalSwitchingChargesCents.toString(),
        financialImpactFormatted: formatCents(totalSwitchingChargesCents, currency),
      });
    }
  } else if (regime === 'TRANSITIONAL_REDUCED_COST') {
    if (totalSwitchingChargesCents > 0n) {
      if (disclosedDirectCostCents === null || !feeTransparencyPublished) {
        allowedSwitchingFeeCents = 0n;
        art29Pass = false;
        hasArt29Violation = true;
        findings.push({
          code: 'ART29_4_UNSUBSTANTIATED_TRANSITIONAL_FEE',
          article: 'Art. 29(2)-(4)',
          severity: 'HIGH',
          title: 'Unsubstantiated Transitional Switching Charge (Missing Direct Cost Basis)',
          observed: `Provider charges ${formatCents(totalSwitchingChargesCents, currency)} on ${auditDate} (${daysToBan} day(s) before 2027-01-12 ban) without publishing or substantiating direct switching costs.`,
          statutoryRequirement:
            'Between 11 January 2024 and 11 January 2027, Art. 29(2)-(4) allows reduced switching charges ONLY if transparently disclosed and strictly capped at direct costs incurred directly linked to the switching process.',
          remediation:
            `Demand itemized direct-cost substantiation or schedule switching initiation on/after 2027-01-12 to obtain a statutory 100% waiver (${formatCents(totalSwitchingChargesCents, currency)}).`,
          financialImpactCents: totalSwitchingChargesCents.toString(),
          financialImpactFormatted: formatCents(totalSwitchingChargesCents, currency),
        });
      } else if (totalSwitchingChargesCents > disclosedDirectCostCents) {
        allowedSwitchingFeeCents = disclosedDirectCostCents;
        const excessCents = totalSwitchingChargesCents - disclosedDirectCostCents;
        art29Pass = false;
        hasArt29Violation = true;
        findings.push({
          code: 'ART29_3_EXCESSIVE_TRANSITIONAL_FEE',
          article: 'Art. 29(2)-(3)',
          severity: 'HIGH',
          title: 'Transitional Switching / Egress Fee Exceeds Provider Direct Cost Cap',
          observed: `Billed switching charges (${formatCents(totalSwitchingChargesCents, currency)}) exceed documented direct switching costs (${formatCents(disclosedDirectCostCents, currency)}) by ${formatCents(excessCents, currency)} on ${auditDate}.`,
          statutoryRequirement:
            'Under Art. 29(3), transitional reduced switching charges until 11 January 2027 shall not exceed costs incurred by the provider that are directly linked to the switching process concerned.',
          remediation:
            `Demand immediate reduction of ${formatCents(excessCents, currency)} now, or defer cutover to 2027-01-12 for full ${formatCents(totalSwitchingChargesCents, currency)} Art. 29(1) elimination.`,
          financialImpactCents: excessCents.toString(),
          financialImpactFormatted: formatCents(excessCents, currency),
        });
      } else {
        allowedSwitchingFeeCents = totalSwitchingChargesCents;
        art29Pass = true;
      }
    } else {
      allowedSwitchingFeeCents = 0n;
      art29Pass = true;
    }
  } else {
    allowedSwitchingFeeCents = totalSwitchingChargesCents;
    art29Pass = true;
  }

  const reclaimableWaiverCents =
    totalSwitchingChargesCents > allowedSwitchingFeeCents
      ? totalSwitchingChargesCents - allowedSwitchingFeeCents
      : 0n;
  const post2027Jan12WaiverCents = art31CustomExempt ? 0n : totalSwitchingChargesCents;

  // Art. 25(2)(d): Maximum notice period (2 months / 60 days)
  const noticePass = art31CustomExempt || noticePeriodDays <= MAX_NOTICE_DAYS;
  if (!noticePass) {
    findings.push({
      code: 'ART25_2_D_EXCESSIVE_NOTICE_PERIOD',
      article: 'Art. 25(2)(d)',
      severity: 'HIGH',
      title: 'Switching Initiation Notice Period Exceeds 2-Month Statutory Cap',
      observed: `Contract requires ${noticePeriodDays} calendar days termination/switching notice.`,
      statutoryRequirement:
        'Art. 25(2)(d) mandates a maximum notice period for initiation of the switching process not exceeding 2 months (60 calendar days).',
      remediation:
        'Invoke Art. 25(2)(d) to override the contractual lock-in notice clause to <= 60 calendar days (2 months maximum).',
      financialImpactCents: '0',
      financialImpactFormatted: formatCents(0n, currency),
    });
  }

  // Art. 25(2)(a) & Art. 25(4): Maximum mandatory transitional period (30 days, or up to 210 days if technically justified)
  const maxAllowedTransition = technicalExtensionJustified
    ? MAX_TECHNICAL_EXTENSION_DAYS
    : MAX_TRANSITION_DAYS;
  const transitionPass = art31CustomExempt || transitionPeriodDays <= maxAllowedTransition;
  if (!transitionPass) {
    findings.push({
      code: 'ART25_2_A_TRANSITION_PERIOD_BREACH',
      article: technicalExtensionJustified ? 'Art. 25(4)' : 'Art. 25(2)(a)',
      severity: 'HIGH',
      title: 'Mandatory Switching Transitional Period Exceeds Statutory Limit',
      observed: `Contract specifies a ${transitionPeriodDays}-day transitional period (technicalExtensionJustified=${String(technicalExtensionJustified)}).`,
      statutoryRequirement: technicalExtensionJustified
        ? 'Even with substantiated technical unfeasibility under Art. 25(4), the alternative transitional period must not exceed 7 months (210 days).'
        : 'Art. 25(2)(a) requires a mandatory transitional period of no more than 30 calendar days after expiry of the notice period.',
      remediation:
        'Amend SLA switching schedule to complete data export and cutover within <= 30 calendar days unless formal Art. 25(4) technical unfeasibility notice is delivered within 14 working days.',
      financialImpactCents: '0',
      financialImpactFormatted: formatCents(0n, currency),
    });
  }

  // Art. 25(2)(g): Minimum data retrieval period (>= 30 days)
  const retrievalPass = art31CustomExempt || dataRetrievalPeriodDays >= MIN_RETRIEVAL_DAYS;
  if (!retrievalPass) {
    findings.push({
      code: 'ART25_2_G_INSUFFICIENT_RETRIEVAL_PERIOD',
      article: 'Art. 25(2)(g)',
      severity: 'HIGH',
      title: 'Post-Transition Data Retrieval Window Below 30-Day Statutory Minimum',
      observed: `Contract grants only ${dataRetrievalPeriodDays} calendar days for data retrieval after transition.`,
      statutoryRequirement:
        'Art. 25(2)(g) guarantees a minimum period for data retrieval of at least 30 calendar days starting after the termination of the transitional period.',
      remediation:
        'Require written amendment guaranteeing >= 30 calendar days post-transition data retrieval access before decommissioning.',
      financialImpactCents: '0',
      financialImpactFormatted: formatCents(0n, currency),
    });
  }

  // Art. 25(2)(h): Full erasure guarantee after retrieval period
  const erasurePass = art31CustomExempt || erasureGuarantee;
  if (!erasurePass) {
    findings.push({
      code: 'ART25_2_H_MISSING_ERASURE_GUARANTEE',
      article: 'Art. 25(2)(h)',
      severity: 'MEDIUM',
      title: 'Missing Contractual Guarantee of Full Data Erasure Post-Retrieval',
      observed: 'Contract lacks an explicit full erasure guarantee & deletion attestation after the retrieval window.',
      statutoryRequirement:
        'Art. 25(2)(h) requires a guarantee of full erasure of all exportable data and digital assets generated directly by the customer after expiration of the retrieval period.',
      remediation:
        'Demand a binding Art. 25(2)(h) erasure clause and signed SHA-256 Deletion Attestation Receipt upon switching completion.',
      financialImpactCents: '0',
      financialImpactFormatted: formatCents(0n, currency),
    });
  }

  // Art. 30: Technical aspects — Open export formats & open interfaces
  const recognizedOpenFormats = openExportFormats.filter((fmt) => isRecognizedOpenFormat(fmt));
  const art30Pass =
    art31CustomExempt || (recognizedOpenFormats.length > 0 && openInterfacesAvailable);
  if (!art30Pass) {
    const reasons: string[] = [];
    if (recognizedOpenFormats.length === 0) {
      reasons.push(
        `no recognized open machine-readable export format declared (observed: ${
          openExportFormats.length > 0 ? openExportFormats.join(', ') : 'none'
        })`,
      );
    }
    if (!openInterfacesAvailable) {
      reasons.push('open interfaces for switching/export are not provided');
    }
    findings.push({
      code: 'ART30_MISSING_OPEN_EXPORT_AND_INTERFACES',
      article: 'Art. 30(1)-(3) & Art. 23',
      severity: 'HIGH',
      title: 'Missing Article 30 Open Machine-Readable Export Formats / Open Interfaces',
      observed: `Technical portability gap: ${reasons.join('; ')}.`,
      statutoryRequirement:
        'Art. 30 requires providers to make open interfaces publicly available to all customers to an equal extent and support structured, commonly used, machine-readable open export formats (e.g., JSON, JSON-LD, CSV, Parquet, SQL).',
      remediation:
        'Require provider to expose open export APIs/interfaces and deliver all tenant data in structured open formats (JSON-LD / Parquet / CSV / SQL) accompanied by a SHA-256 Data Portability Manifest.',
      financialImpactCents: '0',
      financialImpactFormatted: formatCents(0n, currency),
    });
  }

  // Art. 26 & Art. 28: Published online register of data structures, formats & interoperability specs
  const registerPass = art31CustomExempt || hasOnlineSwitchingRegister;
  if (!registerPass) {
    findings.push({
      code: 'ART26_28_MISSING_SWITCHING_REGISTER',
      article: 'Art. 26 & Art. 28',
      severity: 'MEDIUM',
      title: 'Missing Online Register of Exportable Data Structures & Open Specifications',
      observed: 'Provider has not published an up-to-date online switching & data format register.',
      statutoryRequirement:
        'Art. 26(b) and Art. 28 require providers to maintain an up-to-date online register with details of all data structures, data formats, relevant standards, and open interoperability specifications.',
      remediation:
        'Request the provider’s Art. 26/28 Switching Technical Register URL and schema catalog prior to initiating migration.',
      financialImpactCents: '0',
      financialImpactFormatted: formatCents(0n, currency),
    });
  }

  const checks: ControlCheckResult[] = [
    {
      id: 'ART_29_SWITCHING_FEES',
      article: regime === 'POST_ART29_ZERO_FEE_BAN' ? 'Art. 29(1)' : 'Art. 29(2)-(4)',
      label:
        regime === 'POST_ART29_ZERO_FEE_BAN'
          ? 'Zero Switching & Data Egress Fees (Post-12 Jan 2027)'
          : 'Transitional Direct-Cost Fee Cap & Transparency',
      passed: art29Pass,
      weight: 40,
      earned: art29Pass ? 40 : 0,
      detail: art29Pass
        ? `Compliant (${formatCents(totalSwitchingChargesCents, currency)} billed vs ${formatCents(allowedSwitchingFeeCents, currency)} allowed on ${auditDate}).`
        : `Violation: ${formatCents(reclaimableWaiverCents, currency)} unlawful switching/egress charge on ${auditDate}.`,
    },
    {
      id: 'ART_25_2_D_NOTICE_PERIOD',
      article: 'Art. 25(2)(d)',
      label: 'Switching Initiation Notice Period (<= 60 days / 2 months)',
      passed: noticePass,
      weight: 15,
      earned: noticePass ? 15 : 0,
      detail: `${noticePeriodDays} days configured (statutory max: ${MAX_NOTICE_DAYS} days).`,
    },
    {
      id: 'ART_25_2_A_TRANSITION_SLA',
      article: 'Art. 25(2)(a)',
      label: 'Mandatory Transitional Period (<= 30 days)',
      passed: transitionPass,
      weight: 15,
      earned: transitionPass ? 15 : 0,
      detail: `${transitionPeriodDays} days configured (statutory max: ${maxAllowedTransition} days).`,
    },
    {
      id: 'ART_25_2_G_RETRIEVAL_WINDOW',
      article: 'Art. 25(2)(g)',
      label: 'Post-Transition Data Retrieval Window (>= 30 days)',
      passed: retrievalPass,
      weight: 10,
      earned: retrievalPass ? 10 : 0,
      detail: `${dataRetrievalPeriodDays} days configured (statutory min: ${MIN_RETRIEVAL_DAYS} days).`,
    },
    {
      id: 'ART_25_2_H_ERASURE_GUARANTEE',
      article: 'Art. 25(2)(h)',
      label: 'Full Post-Retrieval Data Erasure Guarantee',
      passed: erasurePass,
      weight: 5,
      earned: erasurePass ? 5 : 0,
      detail: erasureGuarantee
        ? 'Contractual full erasure guarantee verified.'
        : 'Missing contractual erasure & deletion attestation clause.',
    },
    {
      id: 'ART_30_OPEN_PORTABILITY',
      article: 'Art. 30',
      label: 'Open Machine-Readable Export Formats & Open Interfaces',
      passed: art30Pass,
      weight: 10,
      earned: art30Pass ? 10 : 0,
      detail: art30Pass
        ? `Open formats [${recognizedOpenFormats.join(', ')}] + open interfaces verified.`
        : `Missing open formats (${recognizedOpenFormats.length}) or open interfaces (${String(openInterfacesAvailable)}).`,
    },
    {
      id: 'ART_26_28_SWITCHING_REGISTER',
      article: 'Art. 26 & Art. 28',
      label: 'Online Switching Technical Register & Schema Catalog',
      passed: registerPass,
      weight: 5,
      earned: registerPass ? 5 : 0,
      detail: hasOnlineSwitchingRegister
        ? input.onlineSwitchingRegisterUrl
          ? `Published register: ${input.onlineSwitchingRegisterUrl}`
          : 'Online technical register declared.'
        : 'Missing Art. 26/28 online switching register.',
    },
  ];

  const complianceScore = checks.reduce((sum, c) => sum + c.earned, 0);
  const status: AuditStatus =
    findings.length === 0
      ? 'COMPLIANT'
      : hasArt29Violation
        ? 'ART29_VIOLATION'
        : 'NON_COMPLIANT';
  const exitCode: 0 | 2 = findings.length === 0 ? 0 : 2;

  const financials: FinancialBreakdown = {
    currency,
    egressVolumeGb: formatScaledBigInt(totalEgressVolGbScaled, VOLUME_SCALE),
    egressVolumeTb: formatScaledBigInt(
      divideRoundHalfUp(totalEgressVolGbScaled, 1000n),
      VOLUME_SCALE,
    ),
    egressRatePerGb: formatScaledBigInt(primaryRateScaled, RATE_SCALE, false).replace(/0{0,4}$/, ''),
    egressFeeCents: egressFeeCents.toString(),
    egressFeeFormatted: formatCents(egressFeeCents, currency),
    flatSwitchingFeeCents: flatSwitchingFeeCents.toString(),
    flatSwitchingFeeFormatted: formatCents(flatSwitchingFeeCents, currency),
    itemizedSwitchingFeesCents: itemizedSwitchingFeesCents.toString(),
    itemizedSwitchingFeesFormatted: formatCents(itemizedSwitchingFeesCents, currency),
    totalSwitchingChargesCents: totalSwitchingChargesCents.toString(),
    totalSwitchingChargesFormatted: formatCents(totalSwitchingChargesCents, currency),
    disclosedDirectCostCents: disclosedDirectCostCents?.toString() ?? null,
    disclosedDirectCostFormatted:
      disclosedDirectCostCents !== null ? formatCents(disclosedDirectCostCents, currency) : null,
    allowedSwitchingFeeCents: allowedSwitchingFeeCents.toString(),
    allowedSwitchingFeeFormatted: formatCents(allowedSwitchingFeeCents, currency),
    reclaimableWaiverCents: reclaimableWaiverCents.toString(),
    reclaimableWaiverFormatted: formatCents(reclaimableWaiverCents, currency),
    post2027Jan12WaiverCents: post2027Jan12WaiverCents.toString(),
    post2027Jan12WaiverFormatted: formatCents(post2027Jan12WaiverCents, currency),
    earlyTerminationPenaltyCents: earlyTerminationPenaltyCents.toString(),
    earlyTerminationPenaltyFormatted: formatCents(earlyTerminationPenaltyCents, currency),
    nonSwitchingComputeCents: nonSwitchingComputeCents.toString(),
    nonSwitchingComputeFormatted: formatCents(nonSwitchingComputeCents, currency),
  };

  const portabilityManifest = buildPortabilityManifest(input, auditDate, {
    providerType,
    noticePeriodDays,
    transitionPeriodDays,
    dataRetrievalPeriodDays,
    erasureGuarantee,
    openExportFormats,
    openInterfacesAvailable,
  });

  const corePayload = {
    schemaVersion: '1.0.0' as const,
    engine: 'DataExit Kit' as const,
    regulation: REGULATION_ID,
    contractId,
    customerName,
    customerEntityCountry,
    providerName,
    providerType,
    serviceRegion,
    auditDate,
    regime,
    daysToArt29Ban: daysToBan,
    art31CustomExempt,
    status,
    hasArt29Violation,
    exitCode,
    complianceScore,
    noticePeriodDays,
    transitionPeriodDays,
    dataRetrievalPeriodDays,
    erasureGuarantee,
    openInterfacesAvailable,
    hasOnlineSwitchingRegister,
    notes,
    financials,
    checks,
    findings,
    portabilityManifest,
  };

  return {
    ...corePayload,
    auditSha256: sha256Canonical(corePayload),
  };
}

/**
 * Generates an EU Data Act Art. 25 & Art. 29 Formal Switching Notice & Fee-Waiver Letter (Markdown).
 */
export function generateSwitchingNoticeMarkdown(
  report: DataActAuditReport,
  options: NoticeOptions = {},
): string {
  const destinationProvider =
    options.destinationProviderName?.trim() || 'Designated EU-Compliant Destination Provider';
  const authorizedSignatory = options.authorizedSignatory?.trim() || 'Chief Technology Officer / General Counsel';
  const signatoryTitle = options.signatoryTitle?.trim() || 'Authorized Representative';
  const contactEmail = options.contactEmail?.trim() || 'legal-finops@customer-entity.eu';
  const switchingStartDate = options.requestedSwitchingStartDate?.trim() || report.auditDate;
  const referenceId = `DE-ART29-${report.contractId}-${report.auditSha256.slice(0, 8).toUpperCase()}`;

  const requiredOpenFormats =
    report.portabilityManifest.recognizedOpenFormats.length > 0
      ? report.portabilityManifest.recognizedOpenFormats
      : ['json-ld', 'parquet', 'csv'];

  const findingsBullets =
    report.findings.length > 0
      ? report.findings
          .map(
            (f, i) =>
              `${i + 1}. **[${f.severity}] ${f.article} — ${f.title}** (${f.code})\n` +
              `   - *Observed:* ${f.observed}\n` +
              `   - *Statutory Mandate:* ${f.statutoryRequirement}\n` +
              `   - *Required Action:* ${f.remediation}`,
          )
          .join('\n')
      : 'No statutory breaches detected. This notice serves as a formal Art. 25 switching initiation record and Art. 29(1) zero-fee confirmation.';

  const earlyTermSection =
    BigInt(report.financials.earlyTerminationPenaltyCents) > 0n
      ? `\n> **Note on Fixed-Term Early Termination Penalty (${report.financials.earlyTerminationPenaltyFormatted}):** Tracked separately under Art. 25(2)(c) & Art. 29(6). Any proportionate early-termination fee must remain strictly distinct from prohibited switching and data egress charges.\n`
      : '';

  const feeLegalBasis =
    report.regime === 'POST_ART29_ZERO_FEE_BAN'
      ? `Effective **12 January 2027**, **Article 29(1) of Regulation (EU) 2023/2854** imposes an absolute prohibition (**0% allowed**) on switching charges and data egress fees. Accordingly, **${report.customerName}** formally demands immediate 100% waiver/refund of **${report.financials.reclaimableWaiverFormatted}** (\`${report.financials.reclaimableWaiverCents}\` minor units, exact BigInt audit).`
      : `Under **Article 29(2)-(4) of Regulation (EU) 2023/2854** (Transitional Period prior to 12 January 2027), switching charges are strictly limited to documented direct switching costs. Based on this audit on **${report.auditDate}**, **${report.customerName}** demands an immediate adjustment/waiver of **${report.financials.reclaimableWaiverFormatted}**, and places **${report.providerName}** on formal notice that effective **12 January 2027** (**${report.daysToArt29Ban} day(s)** remaining), 100% of switching and egress fees (**${report.financials.post2027Jan12WaiverFormatted}**) are statutorily prohibited under Art. 29(1).`;

  const datasetLines = report.portabilityManifest.datasets
    .map(
      (ds) =>
        `| \`${ds.name}\` | ${ds.engine} | ${ds.estimatedGb} GB | \`${ds.exportFormat}\` | \`${ds.datasetDigestSha256.slice(0, 16)}\` |`,
    )
    .join('\n');

  return [
    `# FORMAL SWITCHING NOTICE & ARTICLE 29 FEE-WAIVER DEMAND`,
    `**Pursuant to Chapter VI (Articles 23, 25, 26, 28, 29 & 30) of Regulation (EU) 2023/2854 (EU Data Act)**`,
    ``,
    `| Field | Value |`,
    `| :--- | :--- |`,
    `| **Notice Reference** | \`${referenceId}\` |`,
    `| **Audit / Effective Date** | \`${report.auditDate}\` (\`${report.regime}\`) |`,
    `| **Contract / Account ID** | \`${report.contractId}\` |`,
    `| **Customer (EU Entity)** | ${report.customerName} (${report.customerEntityCountry}) |`,
    `| **Source Provider** | ${report.providerName} (${report.providerType} · ${report.serviceRegion}) |`,
    `| **Destination Provider** | ${destinationProvider} |`,
    `| **Requested Switching Start** | \`${switchingStartDate}\` |`,
    `| **Compliance Score** | \`${report.complianceScore}/100\` (\`${report.status}\`) |`,
    `| **Audit Evidence SHA-256** | \`${report.auditSha256}\` |`,
    ``,
    `---`,
    ``,
    `## 1. Formal Initiation of Cloud / SaaS Switching (Art. 25)`,
    ``,
    `To the Legal Department & Cloud Billing Operations of **${report.providerName}**,`,
    ``,
    `Please take formal notice that **${report.customerName}** hereby exercises its statutory right under **Articles 23 and 25 of Regulation (EU) 2023/2854 (EU Data Act)** to initiate switching of all exportable data and digital assets associated with Contract/Account \`${report.contractId}\` to **${destinationProvider}**.`,
    ``,
    `## 2. Article 29 Switching & Data Egress Fee Waiver Demand`,
    ``,
    feeLegalBasis,
    earlyTermSection,
    `| Financial Metric (BigInt Cent-Exact) | Amount (${report.financials.currency}) | Minor Units (Cents) |`,
    `| :--- | ---: | ---: |`,
    `| Audited Data Egress Volume | ${report.financials.egressVolumeTb} TB (${report.financials.egressVolumeGb} GB) | — |`,
    `| Data Egress Charges | ${report.financials.egressFeeFormatted} | \`${report.financials.egressFeeCents}\` |`,
    `| Flat & Itemized Switching Charges | ${formatCents(BigInt(report.financials.flatSwitchingFeeCents) + BigInt(report.financials.itemizedSwitchingFeesCents), report.financials.currency)} | \`${(BigInt(report.financials.flatSwitchingFeeCents) + BigInt(report.financials.itemizedSwitchingFeesCents)).toString()}\` |`,
    `| **Total Billed Switching / Egress Fees** | **${report.financials.totalSwitchingChargesFormatted}** | \`${report.financials.totalSwitchingChargesCents}\` |`,
    `| Statutory Allowed Switching Charge (${report.auditDate}) | ${report.financials.allowedSwitchingFeeFormatted} | \`${report.financials.allowedSwitchingFeeCents}\` |`,
    `| **Immediate Reclaimable Waiver / Refund** | **${report.financials.reclaimableWaiverFormatted}** | \`${report.financials.reclaimableWaiverCents}\` |`,
    `| **Post-12 Jan 2027 Statutory 100% Waiver** | **${report.financials.post2027Jan12WaiverFormatted}** | \`${report.financials.post2027Jan12WaiverCents}\` |`,
    ``,
    `## 3. Mandatory Statutory Timelines & Technical Portability Requirements`,
    ``,
    `1. **Notice Period Cap — Art. 25(2)(d):** Maximum **60 calendar days (2 months)** from receipt of this notice (observed contract term: \`${report.noticePeriodDays}\` days).`,
    `2. **Mandatory Transitional Period — Art. 25(2)(a):** Completion of switching within **<= 30 calendar days** following notice expiry (observed contract term: \`${report.transitionPeriodDays}\` days). Any claim of technical unfeasibility under Art. 25(4) must be notified within 14 working days with full written engineering justification.`,
    `3. **Minimum Data Retrieval Window — Art. 25(2)(g):** Continuous retrieval access for at least **30 calendar days** post-transition (observed contract term: \`${report.dataRetrievalPeriodDays}\` days).`,
    `4. **Open Export Formats & Interfaces — Art. 30:** Deliver all exportable data and digital assets via open interfaces in structured, commonly used, machine-readable formats: **${requiredOpenFormats.join(', ')}**.`,
    `5. **Full Erasure & Deletion Attestation — Art. 25(2)(h):** Following expiry of the retrieval period and written confirmation of successful switching, permanently erase all customer exportable data and issue a signed **SHA-256 Deletion Attestation Receipt** referencing Manifest \`${report.portabilityManifest.manifestSha256}\`.`,
    ``,
    `## 4. Specific Non-Compliance Findings Identified`,
    ``,
    findingsBullets,
    ``,
    `## 5. Standardized Data Portability Manifest (SHA-256: \`${report.portabilityManifest.manifestSha256}\`)`,
    ``,
    `| Dataset | Engine | Est. Volume | Export Format | Digest Prefix |`,
    `| :--- | :--- | ---: | :--- | :--- |`,
    datasetLines,
    ``,
    `---`,
    ``,
    `**Issued by:** ${authorizedSignatory} (${signatoryTitle})  `,
    `**Entity:** ${report.customerName} (${report.customerEntityCountry})  `,
    `**Contact:** ${contactEmail}  `,
    `**Generated by:** DataExit Kit (EU Data Act Art. 23–31 Compliance Engine · Non-legal software template — review with qualified EU legal counsel before formal service).`,
    ``,
  ].join('\n');
}

/**
 * Generates a machine-readable JSON Switching Notice & Fee-Waiver Document.
 */
export function generateSwitchingNoticeJson(
  report: DataActAuditReport,
  options: NoticeOptions = {},
): SwitchingNoticeDocument {
  const markdownLetter = generateSwitchingNoticeMarkdown(report, options);
  const referenceId = `DE-ART29-${report.contractId}-${report.auditSha256.slice(0, 8).toUpperCase()}`;
  const requiredOpenFormats =
    report.portabilityManifest.recognizedOpenFormats.length > 0
      ? report.portabilityManifest.recognizedOpenFormats
      : ['json-ld', 'parquet', 'csv'];

  return {
    documentType: 'EU_DATA_ACT_FORMAL_SWITCHING_NOTICE',
    schemaVersion: '1.0.0',
    regulation: REGULATION_ID,
    referenceId,
    auditDate: report.auditDate,
    regime: report.regime,
    contractId: report.contractId,
    customerName: report.customerName,
    customerEntityCountry: report.customerEntityCountry,
    sourceProvider: report.providerName,
    destinationProvider:
      options.destinationProviderName?.trim() || 'Designated EU-Compliant Destination Provider',
    authorizedSignatory:
      options.authorizedSignatory?.trim() || 'Chief Technology Officer / General Counsel',
    signatoryTitle: options.signatoryTitle?.trim() || 'Authorized Representative',
    contactEmail: options.contactEmail?.trim() || 'legal-finops@customer-entity.eu',
    statutoryDemands: {
      article29FeeWaiverCents: report.financials.reclaimableWaiverCents,
      article29FeeWaiverFormatted: report.financials.reclaimableWaiverFormatted,
      post2027Jan12FullWaiverCents: report.financials.post2027Jan12WaiverCents,
      post2027Jan12FullWaiverFormatted: report.financials.post2027Jan12WaiverFormatted,
      maxNoticeDays: MAX_NOTICE_DAYS,
      maxTransitionDays: MAX_TRANSITION_DAYS,
      minRetrievalDays: MIN_RETRIEVAL_DAYS,
      requiredOpenFormats,
      erasureAttestationRequired: true,
    },
    citedViolations: report.findings.map((f) => ({
      code: f.code,
      article: f.article,
      severity: f.severity,
      financialImpactFormatted: f.financialImpactFormatted,
    })),
    portabilityManifestSha256: report.portabilityManifest.manifestSha256,
    auditSha256: report.auditSha256,
    markdownLetter,
  };
}

/**
 * Generates an Executive Markdown FinOps & Compliance Audit Report.
 */
export function generateAuditMarkdownReport(report: DataActAuditReport): string {
  const checkRows = report.checks
    .map(
      (c) =>
        `| ${c.passed ? 'PASS' : 'FAIL'} | ${c.article} | ${c.label} | ${c.earned}/${c.weight} | ${c.detail} |`,
    )
    .join('\n');

  const findingSection =
    report.findings.length === 0
      ? '_Zero violations detected. Contract satisfies EU Data Act Chapter VI (Articles 23, 25, 26, 28, 29 & 30)._'
      : report.findings
          .map(
            (f) =>
              `### [${f.severity}] ${f.code} — ${f.title}\n` +
              `- **Article:** ${f.article}\n` +
              `- **Observed:** ${f.observed}\n` +
              `- **Statutory Requirement:** ${f.statutoryRequirement}\n` +
              `- **Financial Impact:** ${f.financialImpactFormatted} (\`${f.financialImpactCents}\` cents)\n` +
              `- **Remediation:** ${f.remediation}`,
          )
          .join('\n\n');

  return [
    `# DataExit Kit — EU Data Act Compliance & FinOps Audit Report`,
    ``,
    `- **Contract:** \`${report.contractId}\` (${report.customerName} ↔ ${report.providerName} · ${report.providerType})`,
    `- **Audit Date:** \`${report.auditDate}\` | **Regime:** \`${report.regime}\` | **Days to 2027-01-12 Ban:** \`${report.daysToArt29Ban}\``,
    `- **Status:** **\`${report.status}\`** | **Score:** **\`${report.complianceScore}/100\`** | **CLI Exit Code:** \`${report.exitCode}\``,
    `- **Reclaimable Art. 29 Fee Waiver:** **${report.financials.reclaimableWaiverFormatted}** (Post-12 Jan 2027 Waiver: **${report.financials.post2027Jan12WaiverFormatted}**)`,
    `- **Audit SHA-256:** \`${report.auditSha256}\``,
    `- **Portability Manifest SHA-256:** \`${report.portabilityManifest.manifestSha256}\``,
    ``,
    `## Chapter VI Control Matrix`,
    ``,
    `| Result | Article | Control | Score | Detail |`,
    `| :---: | :--- | :--- | :---: | :--- |`,
    checkRows,
    ``,
    `## Findings & Financial Impact`,
    ``,
    findingSection,
    ``,
  ].join('\n');
}

/**
 * Escapes untrusted strings for safe HTML embedding (100% XSS-proof).
 */
export function escapeHtml(raw: unknown): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/\//g, '&#x2F;');
}

/**
 * Generates a standalone, zero-script, 100% XSS-escaped Printable HTML Executive FinOps Report.
 */
export function generatePrintableHtmlReport(report: DataActAuditReport): string {
  const statusClass =
    report.status === 'COMPLIANT' ? 'badge-pass' : 'badge-fail';

  const checkRows = report.checks
    .map(
      (c) =>
        `<tr>` +
        `<td><span class="badge ${c.passed ? 'badge-pass' : 'badge-fail'}">${c.passed ? 'PASS' : 'FAIL'}</span></td>` +
        `<td>${escapeHtml(c.article)}</td>` +
        `<td>${escapeHtml(c.label)}</td>` +
        `<td class="num">${escapeHtml(c.earned)}/${escapeHtml(c.weight)}</td>` +
        `<td>${escapeHtml(c.detail)}</td>` +
        `</tr>`,
    )
    .join('\n');

  const findingsHtml =
    report.findings.length === 0
      ? `<p class="clean-pass">Zero Chapter VI violations detected on ${escapeHtml(report.auditDate)}. All switching fee, SLA, and open portability controls passed.</p>`
      : report.findings
          .map(
            (f) =>
              `<article class="finding-card">` +
              `<div class="finding-head"><span class="badge badge-fail">${escapeHtml(f.severity)}</span> <strong>${escapeHtml(f.article)} — ${escapeHtml(f.title)}</strong> <code>${escapeHtml(f.code)}</code></div>` +
              `<p><strong>Observed:</strong> ${escapeHtml(f.observed)}</p>` +
              `<p><strong>Statutory Requirement:</strong> ${escapeHtml(f.statutoryRequirement)}</p>` +
              `<p><strong>Financial Impact:</strong> ${escapeHtml(f.financialImpactFormatted)} (<code>${escapeHtml(f.financialImpactCents)}</code> cents)</p>` +
              `<p><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</p>` +
              `</article>`,
          )
          .join('\n');

  return [
    `<!DOCTYPE html>`,
    `<html lang="en">`,
    `<head>`,
    `  <meta charset="UTF-8">`,
    `  <meta name="viewport" content="width=device-width, initial-scale=1.0">`,
    `  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; object-src 'none';">`,
    `  <title>DataExit Kit Executive FinOps Audit — ${escapeHtml(report.contractId)}</title>`,
    `  <style>`,
    `    :root { --ink:#0f172a; --muted:#475569; --line:#cbd5e1; --bg:#ffffff; --panel:#f8fafc; --pass:#047857; --pass-bg:#ecfdf5; --fail:#b91c1c; --fail-bg:#fef2f2; }`,
    `    * { box-sizing:border-box; }`,
    `    body { margin:0; padding:32px; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; color:var(--ink); background:var(--bg); line-height:1.55; }`,
    `    .wrap { max-width:960px; margin:0 auto; }`,
    `    header { border-bottom:2px solid var(--ink); padding-bottom:16px; margin-bottom:24px; display:flex; justify-content:space-between; flex-wrap:wrap; gap:12px; }`,
    `    h1 { margin:0; font-size:24px; }`,
    `    h2 { margin:28px 0 12px; font-size:18px; border-bottom:1px solid var(--line); padding-bottom:6px; }`,
    `    .meta { color:var(--muted); font-size:13px; }`,
    `    .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; margin:20px 0; }`,
    `    .kpi { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:14px; }`,
    `    .kpi-label { font-size:12px; text-transform:uppercase; color:var(--muted); letter-spacing:.04em; }`,
    `    .kpi-val { font-size:22px; font-weight:700; margin-top:4px; font-variant-numeric:tabular-nums; }`,
    `    .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:700; }`,
    `    .badge-pass { background:var(--pass-bg); color:var(--pass); border:1px solid #a7f3d0; }`,
    `    .badge-fail { background:var(--fail-bg); color:var(--fail); border:1px solid #fecaca; }`,
    `    table { width:100%; border-collapse:collapse; font-size:13px; }`,
    `    th, td { border:1px solid var(--line); padding:8px 10px; text-align:left; vertical-align:top; }`,
    `    th { background:var(--panel); }`,
    `    td.num { text-align:right; font-variant-numeric:tabular-nums; }`,
    `    .finding-card { border:1px solid #fecaca; background:#fffafa; border-radius:8px; padding:14px; margin-bottom:12px; }`,
    `    .finding-head { margin-bottom:8px; }`,
    `    .clean-pass { padding:14px; background:var(--pass-bg); color:var(--pass); border:1px solid #a7f3d0; border-radius:8px; font-weight:600; }`,
    `    code { font-family:ui-monospace,Consolas,monospace; font-size:12px; background:#f1f5f9; padding:1px 5px; border-radius:4px; word-break:break-all; }`,
    `    footer { margin-top:32px; padding-top:12px; border-top:1px solid var(--line); font-size:12px; color:var(--muted); }`,
    `    @media print { body { padding:0; } .finding-card, .kpi { break-inside:avoid; } }`,
    `  </style>`,
    `</head>`,
    `<body>`,
    `  <div class="wrap">`,
    `    <header>`,
    `      <div>`,
    `        <h1>EU Data Act Art. 29 Executive FinOps Audit Report</h1>`,
    `        <div class="meta">${escapeHtml(report.regulation)} · Contract <code>${escapeHtml(report.contractId)}</code></div>`,
    `        <div class="meta">${escapeHtml(report.customerName)} (${escapeHtml(report.customerEntityCountry)}) ↔ ${escapeHtml(report.providerName)} (${escapeHtml(report.providerType)} · ${escapeHtml(report.serviceRegion)})</div>`,
    `      </div>`,
    `      <div>`,
    `        <span class="badge ${statusClass}">${escapeHtml(report.status)}</span>`,
    `        <div class="meta">Audit Date: ${escapeHtml(report.auditDate)}</div>`,
    `        <div class="meta">Regime: ${escapeHtml(report.regime)}</div>`,
    `      </div>`,
    `    </header>`,
    `    <section class="kpis">`,
    `      <div class="kpi"><div class="kpi-label">Compliance Score</div><div class="kpi-val">${escapeHtml(report.complianceScore)} / 100</div></div>`,
    `      <div class="kpi"><div class="kpi-label">Reclaimable Waiver</div><div class="kpi-val">${escapeHtml(report.financials.reclaimableWaiverFormatted)}</div></div>`,
    `      <div class="kpi"><div class="kpi-label">Post-12 Jan 2027 Waiver</div><div class="kpi-val">${escapeHtml(report.financials.post2027Jan12WaiverFormatted)}</div></div>`,
    `      <div class="kpi"><div class="kpi-label">Audited Egress Volume</div><div class="kpi-val">${escapeHtml(report.financials.egressVolumeTb)} TB</div></div>`,
    `    </section>`,
    `    <h2>Chapter VI Compliance Matrix (Art. 23, 25, 26, 28, 29, 30)</h2>`,
    `    <table>`,
    `      <thead><tr><th>Status</th><th>Article</th><th>Control</th><th>Score</th><th>Observation</th></tr></thead>`,
    `      <tbody>${checkRows}</tbody>`,
    `    </table>`,
    `    <h2>Violations &amp; Remediation Plan</h2>`,
    `    ${findingsHtml}`,
    `    <h2>Cryptographic Audit &amp; Portability Integrity</h2>`,
    `    <p><strong>Audit SHA-256:</strong> <code>${escapeHtml(report.auditSha256)}</code></p>`,
    `    <p><strong>Data Portability Manifest SHA-256:</strong> <code>${escapeHtml(report.portabilityManifest.manifestSha256)}</code></p>`,
    `    ${report.notes ? `<p><strong>Auditor Notes:</strong> ${escapeHtml(report.notes)}</p>` : ''}`,
    `    <footer>Generated locally by DataExit Kit (VeriStack Studio · https://ngrey9.github.io/veristack-studio/#services). Technical compliance automation output; verify with qualified EU counsel prior to legal notice service.</footer>`,
    `  </div>`,
    `</body>`,
    `</html>`,
  ].join('\n');
}

/**
 * Three production-grade realistic presets aligned with EU Data Act Art. 29 enforcement.
 */
export const PRESET_CONTRACTS: Record<string, CloudContractInput> = {
  'legacy-hyperscaler-lockin': {
    contractId: 'EU-HYPERSCALER-2027-001',
    customerName: 'Nordwerk Industrial Analytics GmbH',
    customerEntityCountry: 'DE',
    providerName: 'Legacy Hyperscaler Cloud EU (IaaS)',
    providerType: 'IaaS',
    serviceRegion: 'eu-central-1',
    currency: 'EUR',
    switchingDate: '2027-01-12',
    egressVolumeTb: '120',
    egressRatePerGb: '0.09',
    flatSwitchingFee: '0.00',
    disclosedDirectCost: '1200.00',
    feeTransparencyPublished: true,
    noticePeriodDays: 90,
    transitionPeriodDays: 45,
    dataRetrievalPeriodDays: 14,
    erasureGuarantee: false,
    openExportFormats: ['csv'],
    openInterfacesAvailable: true,
    hasOnlineSwitchingRegister: true,
    onlineSwitchingRegisterUrl: 'https://cloud.provider-register.eu/switching-docs',
    notes: '120 TB object + analytics egress billed at €0.09/GB with 90-day contractual lock-in notice.',
    portableDatasets: [
      {
        name: 'telemetry-lake-s3',
        engine: 'Object Storage (S3)',
        estimatedGb: '95000',
        exportFormat: 'parquet',
        containsPersonalData: false,
      },
      {
        name: 'erp-postgres-cluster',
        engine: 'PostgreSQL 16',
        estimatedGb: '25000',
        exportFormat: 'csv',
        containsPersonalData: true,
      },
    ],
  },
  'eu-b2b-saas-audit': {
    contractId: 'EU-SAAS-VENDOR-2027-042',
    customerName: 'Aurelia Logistics SAS',
    customerEntityCountry: 'FR',
    providerName: 'Proprietary FleetCRM SaaS EU',
    providerType: 'SaaS',
    serviceRegion: 'eu-west-3',
    currency: 'EUR',
    switchingDate: '2027-01-12',
    egressVolumeTb: '18',
    egressRatePerGb: '0.05',
    flatSwitchingFee: '1550.00',
    feeTransparencyPublished: false,
    noticePeriodDays: 45,
    transitionPeriodDays: 60,
    dataRetrievalPeriodDays: 14,
    erasureGuarantee: false,
    openExportFormats: ['proprietary-pdf'],
    openInterfacesAvailable: false,
    hasOnlineSwitchingRegister: false,
    notes: 'Vendor blocks bulk open export (PDF-only), enforces 60-day transition SLA, and adds €1,550 admin export fee.',
    portableDatasets: [
      {
        name: 'crm-tenant-records',
        engine: 'Multi-Tenant SaaS DB',
        estimatedGb: '18000',
        exportFormat: 'proprietary-pdf',
        containsPersonalData: true,
      },
    ],
  },
  'art29-compliant-zero-egress': {
    contractId: 'EU-COMPLIANT-ZERO-2027-100',
    customerName: 'Helvetia CleanGrid AG (EU Ops)',
    customerEntityCountry: 'NL',
    providerName: 'Sovereign OpenCloud EU',
    providerType: 'PaaS',
    serviceRegion: 'eu-west-1',
    currency: 'EUR',
    switchingDate: '2027-01-12',
    egressVolumeTb: '120',
    egressRatePerGb: '0.00',
    flatSwitchingFee: '0.00',
    disclosedDirectCost: '0.00',
    feeTransparencyPublished: true,
    noticePeriodDays: 30,
    transitionPeriodDays: 15,
    dataRetrievalPeriodDays: 45,
    erasureGuarantee: true,
    openExportFormats: ['json-ld', 'parquet', 'csv', 'sql'],
    openInterfacesAvailable: true,
    hasOnlineSwitchingRegister: true,
    onlineSwitchingRegisterUrl: 'https://sovereign-opencloud.eu/data-act-register',
    notes: 'Art. 29(1) zero-egress switching addendum verified with open JSON-LD/Parquet export and SHA-256 deletion receipt.',
    portableDatasets: [
      {
        name: 'grid-timeseries-parquet',
        engine: 'S3-Compatible Object Store',
        estimatedGb: '100000',
        exportFormat: 'parquet',
        containsPersonalData: false,
      },
      {
        name: 'billing-tenant-jsonld',
        engine: 'PostgreSQL 17',
        estimatedGb: '20000',
        exportFormat: 'json-ld',
        containsPersonalData: true,
      },
    ],
  },
};
