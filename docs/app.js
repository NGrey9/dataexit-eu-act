/* ==========================================================================
   DataExit Kit — Zero-Install Client-Side EU Data Act Art. 29 Workbench
   - 100% BigInt cent-exact math (zero floating-point money drift)
   - Pure JS SHA-256 (FIPS 180-4) matching Node crypto bit-for-bit
   - Strict CSP compliant: safe DOM createElement + textContent rendering only
   ========================================================================== */

(function initDataExit(globalScope) {
  'use strict';

  const REGULATION_ID = 'Regulation (EU) 2023/2854 (EU Data Act)';
  const DATA_ACT_ENTRY_DATE = '2024-01-11';
  const ART29_BAN_DATE = '2027-01-12';
  const MAX_NOTICE_DAYS = 60;
  const MAX_TRANSITION_DAYS = 30;
  const MIN_RETRIEVAL_DAYS = 30;
  const VOLUME_SCALE = 6;
  const RATE_SCALE = 6;
  const PRODUCT_TO_CENT_DIVISOR = 10000000000n;

  const OPEN_EXPORT_FORMATS = [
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
  ];

  // Pure JS FIPS 180-4 SHA-256 over UTF-8 strings (works synchronously in any browser/Node context)
  const SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  function utf8ToBytes(str) {
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(str);
    }
    const bytes = [];
    for (let i = 0; i < str.length; i += 1) {
      let cp = str.charCodeAt(i);
      if (cp < 0x80) {
        bytes.push(cp);
      } else if (cp < 0x800) {
        bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
      } else if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < str.length) {
        const next = str.charCodeAt(i + 1);
        cp = 0x10000 + (((cp & 0x3ff) << 10) | (next & 0x3ff));
        i += 1;
        bytes.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f),
        );
      } else {
        bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      }
    }
    return new Uint8Array(bytes);
  }

  function sha256Hex(message) {
    const bytes = utf8ToBytes(message);
    const bitLen = bytes.length * 8;
    const totalLen = Math.ceil((bytes.length + 9) / 64) * 64;
    const padded = new Uint8Array(totalLen);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(totalLen - 4, bitLen >>> 0, false);

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let offset = 0; offset < totalLen; offset += 64) {
      for (let i = 0; i < 16; i += 1) {
        w[i] = view.getUint32(offset + i * 4, false);
      }
      for (let i = 16; i < 64; i += 1) {
        const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
        const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }

      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      let f = h5;
      let g = h6;
      let h = h7;

      for (let i = 0; i < 64; i += 1) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }

    return [h0, h1, h2, h3, h4, h5, h6, h7]
      .map((n) => n.toString(16).padStart(8, '0'))
      .join('');
  }

  function stableCanonicalJson(value) {
    if (value === null || typeof value !== 'object') {
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
      return '[' + value.map((item) => stableCanonicalJson(item)).join(',') + ']';
    }
    const keys = Object.keys(value).sort();
    return (
      '{' +
      keys.map((k) => JSON.stringify(k) + ':' + stableCanonicalJson(value[k])).join(',') +
      '}'
    );
  }

  function sha256Canonical(value) {
    return sha256Hex(stableCanonicalJson(value));
  }

  function parseIsoDateToUtcDay(dateStr, fieldName) {
    if (typeof dateStr !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) {
      throw new Error('Invalid ' + (fieldName || 'date') + ': expected YYYY-MM-DD');
    }
    const parts = dateStr.split('-');
    const year = Number(parts[0]);
    const month = Number(parts[1]);
    const day = Number(parts[2]);
    const utcMs = Date.UTC(year, month - 1, day);
    const check = new Date(utcMs);
    if (
      check.getUTCFullYear() !== year ||
      check.getUTCMonth() + 1 !== month ||
      check.getUTCDate() !== day
    ) {
      throw new Error('Invalid calendar date: ' + dateStr);
    }
    return Math.floor(utcMs / 86400000);
  }

  function classifyRegime(auditDate) {
    const day = parseIsoDateToUtcDay(auditDate, 'auditDate');
    const entryDay = parseIsoDateToUtcDay(DATA_ACT_ENTRY_DATE, 'entry');
    const banDay = parseIsoDateToUtcDay(ART29_BAN_DATE, 'ban');
    if (day >= banDay) return 'POST_ART29_ZERO_FEE_BAN';
    if (day >= entryDay) return 'TRANSITIONAL_REDUCED_COST';
    return 'PRE_DATA_ACT';
  }

  function daysUntilBan(auditDate) {
    return parseIsoDateToUtcDay(ART29_BAN_DATE, 'ban') - parseIsoDateToUtcDay(auditDate, 'auditDate');
  }

  function parseDecimalToScaledBigInt(value, scale, fieldName) {
    const raw = String(value === undefined || value === null ? '0' : value).trim();
    if (!raw) return 0n;
    const match = /^([+-])?(\d+)(?:\.(\d+))?$/.exec(raw);
    if (!match) {
      throw new Error('Invalid ' + fieldName + ': "' + raw + '"');
    }
    if (match[1] === '-') {
      throw new Error('Negative value not allowed for ' + fieldName);
    }
    const factor = 10n ** BigInt(scale);
    const intPart = BigInt(match[2]);
    const fracPart = match[3] || '';
    if (fracPart.length <= scale) {
      return intPart * factor + (scale > 0 ? BigInt(fracPart.padEnd(scale, '0')) : 0n);
    }
    let out = intPart * factor + (scale > 0 ? BigInt(fracPart.slice(0, scale)) : 0n);
    if (Number(fracPart[scale]) >= 5) {
      out += 1n;
    }
    return out;
  }

  function divideRoundHalfUp(numerator, denominator) {
    return (numerator + denominator / 2n) / denominator;
  }

  function formatScaledBigInt(value, scale, trimZeros) {
    const factor = 10n ** BigInt(scale);
    const whole = value / factor;
    const frac = (value % factor).toString().padStart(scale, '0');
    if (trimZeros === false) return whole.toString() + '.' + frac;
    const trimmed = frac.replace(/0+$/, '');
    return trimmed ? whole.toString() + '.' + trimmed : whole.toString();
  }

  function formatCents(cents, currency) {
    const sym = currency === 'USD' ? '$' : '€';
    const isNeg = cents < 0n;
    const abs = isNeg ? -cents : cents;
    const whole = (abs / 100n).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    const frac = (abs % 100n).toString().padStart(2, '0');
    return (isNeg ? '-' : '') + sym + whole + '.' + frac;
  }

  function escapeHtml(raw) {
    return String(raw === undefined || raw === null ? '' : raw)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;')
      .replace(/\//g, '&#x2F;');
  }

  function sanitizeFilenameSegment(raw) {
    const cleaned = String(raw || 'contract')
      .replace(/[^A-Za-z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 64);
    return cleaned || 'contract';
  }

  const PRESETS = {
    'legacy-hyperscaler-lockin': {
      contractId: 'EU-HYPERSCALER-2027-001',
      customerName: 'Nordwerk Industrial Analytics GmbH',
      customerEntityCountry: 'DE',
      providerName: 'Legacy Hyperscaler Cloud EU (IaaS)',
      providerType: 'IaaS',
      serviceRegion: 'eu-central-1',
      currency: 'EUR',
      auditDate: '2027-01-12',
      egressVolumeTb: '120',
      egressRatePerGb: '0.09',
      flatSwitchingFee: '0.00',
      disclosedDirectCost: '1200.00',
      earlyTerminationPenalty: '0.00',
      feeTransparencyPublished: true,
      noticePeriodDays: 90,
      transitionPeriodDays: 45,
      dataRetrievalPeriodDays: 14,
      erasureGuarantee: false,
      openExportFormats: 'csv',
      openInterfacesAvailable: true,
      hasOnlineSwitchingRegister: true,
      destinationProviderName: 'Sovereign OpenCloud EU',
      authorizedSignatory: 'Dr. Lukas Weber — CTO',
      notes: '120 TB object + analytics egress billed at €0.09/GB with 90-day contractual lock-in notice.',
    },
    'eu-b2b-saas-audit': {
      contractId: 'EU-SAAS-VENDOR-2027-042',
      customerName: 'Aurelia Logistics SAS',
      customerEntityCountry: 'FR',
      providerName: 'Proprietary FleetCRM SaaS EU',
      providerType: 'SaaS',
      serviceRegion: 'eu-west-3',
      currency: 'EUR',
      auditDate: '2027-01-12',
      egressVolumeTb: '18',
      egressRatePerGb: '0.05',
      flatSwitchingFee: '1550.00',
      disclosedDirectCost: '',
      earlyTerminationPenalty: '0.00',
      feeTransparencyPublished: false,
      noticePeriodDays: 45,
      transitionPeriodDays: 60,
      dataRetrievalPeriodDays: 14,
      erasureGuarantee: false,
      openExportFormats: 'proprietary-pdf',
      openInterfacesAvailable: false,
      hasOnlineSwitchingRegister: false,
      destinationProviderName: 'OpenERP Sovereign EU',
      authorizedSignatory: 'Camille Moreau — General Counsel',
      notes: 'Vendor blocks bulk open export (PDF-only), enforces 60-day transition SLA, and adds €1,550 admin export fee.',
    },
    'art29-compliant-zero-egress': {
      contractId: 'EU-COMPLIANT-ZERO-2027-100',
      customerName: 'Helvetia CleanGrid AG (EU Ops)',
      customerEntityCountry: 'NL',
      providerName: 'Sovereign OpenCloud EU',
      providerType: 'PaaS',
      serviceRegion: 'eu-west-1',
      currency: 'EUR',
      auditDate: '2027-01-12',
      egressVolumeTb: '120',
      egressRatePerGb: '0.00',
      flatSwitchingFee: '0.00',
      disclosedDirectCost: '0.00',
      earlyTerminationPenalty: '0.00',
      feeTransparencyPublished: true,
      noticePeriodDays: 30,
      transitionPeriodDays: 15,
      dataRetrievalPeriodDays: 45,
      erasureGuarantee: true,
      openExportFormats: 'json-ld, parquet, csv, sql',
      openInterfacesAvailable: true,
      hasOnlineSwitchingRegister: true,
      destinationProviderName: 'EuroGrid Sovereign Mesh',
      authorizedSignatory: 'Sanne de Vries — VP Infrastructure',
      notes: 'Art. 29(1) zero-egress switching addendum verified with open JSON-LD/Parquet export and SHA-256 deletion receipt.',
    },
  };

  function auditContractBrowser(input) {
    const contractId = String(input.contractId || '').trim();
    const customerName = String(input.customerName || '').trim();
    const providerName = String(input.providerName || '').trim();
    if (!contractId || !customerName || !providerName) {
      throw new Error('Contract ID, Customer Name, and Provider Name are required.');
    }

    const currency = String(input.currency || 'EUR').toUpperCase() === 'USD' ? 'USD' : 'EUR';
    const providerType = ['IaaS', 'PaaS', 'SaaS'].includes(input.providerType)
      ? input.providerType
      : 'IaaS';
    const auditDate = String(input.auditDate || ART29_BAN_DATE).trim();
    const regime = classifyRegime(auditDate);
    const daysToArt29Ban = daysUntilBan(auditDate);

    const volGbScaled =
      input.egressVolumeGb !== undefined && String(input.egressVolumeGb).trim() !== ''
        ? parseDecimalToScaledBigInt(input.egressVolumeGb, VOLUME_SCALE, 'Egress Volume (GB)')
        : parseDecimalToScaledBigInt(input.egressVolumeTb || '0', VOLUME_SCALE, 'Egress Volume (TB)') * 1000n;
    const rateScaled = parseDecimalToScaledBigInt(
      input.egressRatePerGb || '0',
      RATE_SCALE,
      'Egress Rate per GB',
    );
    const egressFeeCents = divideRoundHalfUp(volGbScaled * rateScaled, PRODUCT_TO_CENT_DIVISOR);
    const flatSwitchingFeeCents = parseDecimalToScaledBigInt(
      input.flatSwitchingFee || '0',
      2,
      'Flat Switching Fee',
    );
    const earlyTerminationPenaltyCents = parseDecimalToScaledBigInt(
      input.earlyTerminationPenalty || '0',
      2,
      'Early Termination Penalty',
    );
    const totalSwitchingChargesCents = egressFeeCents + flatSwitchingFeeCents;
    const hasDisclosedDirect =
      input.disclosedDirectCost !== undefined && String(input.disclosedDirectCost).trim() !== '';
    const disclosedDirectCostCents = hasDisclosedDirect
      ? parseDecimalToScaledBigInt(input.disclosedDirectCost, 2, 'Disclosed Direct Cost')
      : null;
    const feeTransparencyPublished = Boolean(input.feeTransparencyPublished);

    const noticePeriodDays = Number(input.noticePeriodDays);
    const transitionPeriodDays = Number(input.transitionPeriodDays);
    const dataRetrievalPeriodDays = Number(input.dataRetrievalPeriodDays);
    if (
      !Number.isInteger(noticePeriodDays) ||
      noticePeriodDays < 0 ||
      !Number.isInteger(transitionPeriodDays) ||
      transitionPeriodDays < 0 ||
      !Number.isInteger(dataRetrievalPeriodDays) ||
      dataRetrievalPeriodDays < 0
    ) {
      throw new Error('Notice, Transition, and Retrieval periods must be non-negative integers.');
    }

    const erasureGuarantee = Boolean(input.erasureGuarantee);
    const openInterfacesAvailable = Boolean(input.openInterfacesAvailable);
    const hasOnlineSwitchingRegister = Boolean(input.hasOnlineSwitchingRegister);
    const rawFormats = Array.isArray(input.openExportFormats)
      ? input.openExportFormats
      : String(input.openExportFormats || '')
          .split(',')
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean);
    const recognizedOpenFormats = rawFormats.filter((fmt) => OPEN_EXPORT_FORMATS.includes(fmt));

    let allowedSwitchingFeeCents = 0n;
    let art29Pass = true;
    let hasArt29Violation = false;
    const findings = [];

    if (regime === 'POST_ART29_ZERO_FEE_BAN') {
      allowedSwitchingFeeCents = 0n;
      if (totalSwitchingChargesCents > 0n) {
        art29Pass = false;
        hasArt29Violation = true;
        findings.push({
          code: 'ART29_1_ILLEGAL_SWITCHING_FEE',
          article: 'Art. 29(1) & Art. 23',
          severity: 'CRITICAL',
          title: 'Illegal Switching / Data Egress Fee Post-12 January 2027 Ban',
          observed:
            'Provider levies ' +
            formatCents(totalSwitchingChargesCents, currency) +
            ' in switching/egress charges on ' +
            auditDate +
            '.',
          statutoryRequirement:
            'Effective 12 January 2027, Regulation (EU) 2023/2854 Art. 29(1) bans all switching charges & data egress fees (0% allowed).',
          remediation:
            'Serve Art. 25/29 Formal Switching & Fee-Waiver Notice demanding 100% waiver/refund of ' +
            formatCents(totalSwitchingChargesCents, currency) +
            '.',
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
            title: 'Unsubstantiated Transitional Switching Fee (Missing Direct Cost Basis)',
            observed:
              'Provider bills ' +
              formatCents(totalSwitchingChargesCents, currency) +
              ' on ' +
              auditDate +
              ' without substantiating direct switching cost.',
            statutoryRequirement:
              'Until 11 January 2027, reduced switching charges are permitted only up to transparently disclosed direct switching costs.',
            remediation:
              'Demand direct-cost proof now or schedule switching on/after 2027-01-12 for 100% Art. 29(1) elimination.',
            financialImpactCents: totalSwitchingChargesCents.toString(),
            financialImpactFormatted: formatCents(totalSwitchingChargesCents, currency),
          });
        } else if (totalSwitchingChargesCents > disclosedDirectCostCents) {
          allowedSwitchingFeeCents = disclosedDirectCostCents;
          const excess = totalSwitchingChargesCents - disclosedDirectCostCents;
          art29Pass = false;
          hasArt29Violation = true;
          findings.push({
            code: 'ART29_3_EXCESSIVE_TRANSITIONAL_FEE',
            article: 'Art. 29(2)-(3)',
            severity: 'HIGH',
            title: 'Transitional Switching / Egress Fee Exceeds Direct Cost Cap',
            observed:
              'Billed switching fee (' +
              formatCents(totalSwitchingChargesCents, currency) +
              ') exceeds direct cost (' +
              formatCents(disclosedDirectCostCents, currency) +
              ') by ' +
              formatCents(excess, currency) +
              '.',
            statutoryRequirement:
              'Art. 29(3) caps transitional reduced switching fees at direct costs incurred directly linked to switching.',
            remediation:
              'Demand reduction of ' +
              formatCents(excess, currency) +
              ' immediately or cut over on 2027-01-12 for full ' +
              formatCents(totalSwitchingChargesCents, currency) +
              ' waiver.',
            financialImpactCents: excess.toString(),
            financialImpactFormatted: formatCents(excess, currency),
          });
        } else {
          allowedSwitchingFeeCents = totalSwitchingChargesCents;
        }
      }
    } else {
      allowedSwitchingFeeCents = totalSwitchingChargesCents;
    }

    const reclaimableWaiverCents =
      totalSwitchingChargesCents > allowedSwitchingFeeCents
        ? totalSwitchingChargesCents - allowedSwitchingFeeCents
        : 0n;

    const noticePass = noticePeriodDays <= MAX_NOTICE_DAYS;
    if (!noticePass) {
      findings.push({
        code: 'ART25_2_D_EXCESSIVE_NOTICE_PERIOD',
        article: 'Art. 25(2)(d)',
        severity: 'HIGH',
        title: 'Switching Notice Period Exceeds 2-Month Statutory Cap',
        observed: 'Contract requires ' + noticePeriodDays + ' calendar days notice.',
        statutoryRequirement: 'Art. 25(2)(d) caps switching initiation notice at 2 months (60 calendar days).',
        remediation: 'Invoke Art. 25(2)(d) to cap notice period at <= 60 days.',
        financialImpactCents: '0',
        financialImpactFormatted: formatCents(0n, currency),
      });
    }

    const transitionPass = transitionPeriodDays <= MAX_TRANSITION_DAYS;
    if (!transitionPass) {
      findings.push({
        code: 'ART25_2_A_TRANSITION_PERIOD_BREACH',
        article: 'Art. 25(2)(a)',
        severity: 'HIGH',
        title: 'Mandatory Transitional Period Exceeds 30-Day Statutory Limit',
        observed: 'Contract specifies a ' + transitionPeriodDays + '-day transitional period.',
        statutoryRequirement: 'Art. 25(2)(a) mandates completion of switching within <= 30 calendar days.',
        remediation: 'Enforce <= 30-day switching transition SLA unless justified under Art. 25(4).',
        financialImpactCents: '0',
        financialImpactFormatted: formatCents(0n, currency),
      });
    }

    const retrievalPass = dataRetrievalPeriodDays >= MIN_RETRIEVAL_DAYS;
    if (!retrievalPass) {
      findings.push({
        code: 'ART25_2_G_INSUFFICIENT_RETRIEVAL_PERIOD',
        article: 'Art. 25(2)(g)',
        severity: 'HIGH',
        title: 'Data Retrieval Window Below 30-Day Statutory Minimum',
        observed: 'Contract grants only ' + dataRetrievalPeriodDays + ' days post-transition retrieval.',
        statutoryRequirement: 'Art. 25(2)(g) requires >= 30 calendar days post-transition data retrieval.',
        remediation: 'Amend switching addendum to guarantee >= 30 days retrieval access.',
        financialImpactCents: '0',
        financialImpactFormatted: formatCents(0n, currency),
      });
    }

    const erasurePass = erasureGuarantee;
    if (!erasurePass) {
      findings.push({
        code: 'ART25_2_H_MISSING_ERASURE_GUARANTEE',
        article: 'Art. 25(2)(h)',
        severity: 'MEDIUM',
        title: 'Missing Full Post-Retrieval Data Erasure Guarantee',
        observed: 'Contract omits explicit Art. 25(2)(h) full erasure guarantee & attestation.',
        statutoryRequirement: 'Art. 25(2)(h) mandates full erasure of all exportable data after retrieval window.',
        remediation: 'Require binding full erasure clause + signed SHA-256 Deletion Attestation Receipt.',
        financialImpactCents: '0',
        financialImpactFormatted: formatCents(0n, currency),
      });
    }

    const art30Pass = recognizedOpenFormats.length > 0 && openInterfacesAvailable;
    if (!art30Pass) {
      findings.push({
        code: 'ART30_MISSING_OPEN_EXPORT_AND_INTERFACES',
        article: 'Art. 30(1)-(3) & Art. 23',
        severity: 'HIGH',
        title: 'Missing Article 30 Open Export Formats / Open Interfaces',
        observed:
          'Recognized open formats: [' +
          (recognizedOpenFormats.join(', ') || 'none') +
          ']; openInterfacesAvailable=' +
          String(openInterfacesAvailable) +
          '.',
        statutoryRequirement:
          'Art. 30 requires publicly available open interfaces and machine-readable open export formats (JSON-LD, Parquet, CSV, SQL).',
        remediation: 'Demand open API export interfaces and structured open-format dumps with SHA-256 manifest.',
        financialImpactCents: '0',
        financialImpactFormatted: formatCents(0n, currency),
      });
    }

    const registerPass = hasOnlineSwitchingRegister;
    if (!registerPass) {
      findings.push({
        code: 'ART26_28_MISSING_SWITCHING_REGISTER',
        article: 'Art. 26 & Art. 28',
        severity: 'MEDIUM',
        title: 'Missing Online Switching Technical Register',
        observed: 'Provider has not published an Art. 26/28 online data structure & format register.',
        statutoryRequirement: 'Art. 26 & 28 require an up-to-date online register of exportable schemas and open specs.',
        remediation: 'Request provider Switching Technical Register URL before initiating migration.',
        financialImpactCents: '0',
        financialImpactFormatted: formatCents(0n, currency),
      });
    }

    const checks = [
      {
        id: 'ART_29_SWITCHING_FEES',
        article: regime === 'POST_ART29_ZERO_FEE_BAN' ? 'Art. 29(1)' : 'Art. 29(2)-(4)',
        label:
          regime === 'POST_ART29_ZERO_FEE_BAN'
            ? 'Zero Switching & Data Egress Fees'
            : 'Transitional Direct-Cost Cap',
        passed: art29Pass,
        weight: 40,
        earned: art29Pass ? 40 : 0,
        detail: art29Pass
          ? 'Compliant (' + formatCents(totalSwitchingChargesCents, currency) + ' billed vs ' + formatCents(allowedSwitchingFeeCents, currency) + ' allowed).'
          : 'Violation: ' + formatCents(reclaimableWaiverCents, currency) + ' unlawful switching/egress charge.',
      },
      {
        id: 'ART_25_2_D_NOTICE_PERIOD',
        article: 'Art. 25(2)(d)',
        label: 'Notice Period (<= 60 days)',
        passed: noticePass,
        weight: 15,
        earned: noticePass ? 15 : 0,
        detail: noticePeriodDays + ' days configured (statutory max: 60 days).',
      },
      {
        id: 'ART_25_2_A_TRANSITION_SLA',
        article: 'Art. 25(2)(a)',
        label: 'Transitional Period (<= 30 days)',
        passed: transitionPass,
        weight: 15,
        earned: transitionPass ? 15 : 0,
        detail: transitionPeriodDays + ' days configured (statutory max: 30 days).',
      },
      {
        id: 'ART_25_2_G_RETRIEVAL_WINDOW',
        article: 'Art. 25(2)(g)',
        label: 'Data Retrieval Window (>= 30 days)',
        passed: retrievalPass,
        weight: 10,
        earned: retrievalPass ? 10 : 0,
        detail: dataRetrievalPeriodDays + ' days configured (statutory min: 30 days).',
      },
      {
        id: 'ART_25_2_H_ERASURE_GUARANTEE',
        article: 'Art. 25(2)(h)',
        label: 'Full Post-Retrieval Erasure Guarantee',
        passed: erasurePass,
        weight: 5,
        earned: erasurePass ? 5 : 0,
        detail: erasureGuarantee ? 'Verified contractual guarantee.' : 'Missing erasure guarantee.',
      },
      {
        id: 'ART_30_OPEN_PORTABILITY',
        article: 'Art. 30',
        label: 'Open Export Formats & Interfaces',
        passed: art30Pass,
        weight: 10,
        earned: art30Pass ? 10 : 0,
        detail: art30Pass
          ? 'Open formats [' + recognizedOpenFormats.join(', ') + '] + open interfaces.'
          : 'Missing open formats or open switching interfaces.',
      },
      {
        id: 'ART_26_28_SWITCHING_REGISTER',
        article: 'Art. 26 & 28',
        label: 'Online Switching Technical Register',
        passed: registerPass,
        weight: 5,
        earned: registerPass ? 5 : 0,
        detail: registerPass ? 'Online technical register declared.' : 'Missing online technical register.',
      },
    ];

    const complianceScore = checks.reduce((sum, c) => sum + c.earned, 0);
    const status =
      findings.length === 0 ? 'COMPLIANT' : hasArt29Violation ? 'ART29_VIOLATION' : 'NON_COMPLIANT';

    const financials = {
      currency,
      egressVolumeGb: formatScaledBigInt(volGbScaled, VOLUME_SCALE, true),
      egressVolumeTb: formatScaledBigInt(divideRoundHalfUp(volGbScaled, 1000n), VOLUME_SCALE, true),
      egressRatePerGb: formatScaledBigInt(rateScaled, RATE_SCALE, false).replace(/0{0,4}$/, ''),
      egressFeeCents: egressFeeCents.toString(),
      egressFeeFormatted: formatCents(egressFeeCents, currency),
      flatSwitchingFeeCents: flatSwitchingFeeCents.toString(),
      flatSwitchingFeeFormatted: formatCents(flatSwitchingFeeCents, currency),
      totalSwitchingChargesCents: totalSwitchingChargesCents.toString(),
      totalSwitchingChargesFormatted: formatCents(totalSwitchingChargesCents, currency),
      disclosedDirectCostCents: disclosedDirectCostCents === null ? null : disclosedDirectCostCents.toString(),
      allowedSwitchingFeeCents: allowedSwitchingFeeCents.toString(),
      allowedSwitchingFeeFormatted: formatCents(allowedSwitchingFeeCents, currency),
      reclaimableWaiverCents: reclaimableWaiverCents.toString(),
      reclaimableWaiverFormatted: formatCents(reclaimableWaiverCents, currency),
      post2027Jan12WaiverCents: totalSwitchingChargesCents.toString(),
      post2027Jan12WaiverFormatted: formatCents(totalSwitchingChargesCents, currency),
      earlyTerminationPenaltyCents: earlyTerminationPenaltyCents.toString(),
      earlyTerminationPenaltyFormatted: formatCents(earlyTerminationPenaltyCents, currency),
    };

    const manifestPayload = {
      manifestVersion: '1.0.0',
      regulation: REGULATION_ID,
      contractId,
      customerName,
      providerName,
      providerType,
      auditDate,
      openInterfacesAvailable,
      declaredExportFormats: rawFormats,
      recognizedOpenFormats,
      estimatedTotalGb: financials.egressVolumeGb,
      erasureAttestation: {
        articleBasis: 'Regulation (EU) 2023/2854 Art. 25(2)(h)',
        requiredAfterRetrievalDays: Math.max(dataRetrievalPeriodDays, MIN_RETRIEVAL_DAYS),
        attestationStatus: erasureGuarantee
          ? 'CONTRACTUALLY_GUARANTEED'
          : 'MISSING_CONTRACTUAL_GUARANTEE',
      },
    };
    const portabilityManifest = Object.assign({}, manifestPayload, {
      manifestSha256: sha256Canonical(manifestPayload),
    });

    const coreReport = {
      schemaVersion: '1.0.0',
      engine: 'DataExit Kit',
      regulation: REGULATION_ID,
      contractId,
      customerName,
      customerEntityCountry: String(input.customerEntityCountry || 'EU').trim() || 'EU',
      providerName,
      providerType,
      serviceRegion: String(input.serviceRegion || 'eu-central-1').trim() || 'eu-central-1',
      auditDate,
      regime,
      daysToArt29Ban,
      status,
      hasArt29Violation,
      exitCode: findings.length === 0 ? 0 : 2,
      complianceScore,
      noticePeriodDays,
      transitionPeriodDays,
      dataRetrievalPeriodDays,
      erasureGuarantee,
      openInterfacesAvailable,
      hasOnlineSwitchingRegister,
      destinationProviderName:
        String(input.destinationProviderName || 'Designated EU-Compliant Destination Provider').trim(),
      authorizedSignatory:
        String(input.authorizedSignatory || 'Chief Technology Officer / General Counsel').trim(),
      notes: String(input.notes || '').trim(),
      financials,
      checks,
      findings,
      portabilityManifest,
    };

    return Object.assign({}, coreReport, {
      auditSha256: sha256Canonical(coreReport),
    });
  }

  function buildSwitchingNoticeMarkdown(report) {
    const refId = 'DE-ART29-' + report.contractId + '-' + report.auditSha256.slice(0, 8).toUpperCase();
    const requiredFormats =
      report.portabilityManifest.recognizedOpenFormats.length > 0
        ? report.portabilityManifest.recognizedOpenFormats.join(', ')
        : 'json-ld, parquet, csv';

    const findingsSection =
      report.findings.length === 0
        ? 'No statutory violations detected. This letter serves as formal Art. 25 switching initiation & Art. 29(1) zero-fee confirmation.'
        : report.findings
            .map(
              (f, idx) =>
                String(idx + 1) +
                '. **[' +
                f.severity +
                '] ' +
                f.article +
                ' — ' +
                f.title +
                '** (`' +
                f.code +
                '`)\n' +
                '   - Observed: ' +
                f.observed +
                '\n' +
                '   - Statutory Requirement: ' +
                f.statutoryRequirement +
                '\n' +
                '   - Required Action: ' +
                f.remediation,
            )
            .join('\n');

    return [
      '# FORMAL SWITCHING NOTICE & EU DATA ACT ARTICLE 29 FEE-WAIVER DEMAND',
      '**Regulation (EU) 2023/2854 — Articles 23, 25, 26, 28, 29 & 30**',
      '',
      '- **Reference:** `' + refId + '`',
      '- **Audit / Effective Date:** `' + report.auditDate + '` (`' + report.regime + '`)',
      '- **Contract ID:** `' + report.contractId + '`',
      '- **Customer:** ' + report.customerName + ' (' + report.customerEntityCountry + ')',
      '- **Source Provider:** ' + report.providerName + ' (' + report.providerType + ' · ' + report.serviceRegion + ')',
      '- **Destination Provider:** ' + report.destinationProviderName,
      '- **Compliance Score:** `' + report.complianceScore + '/100` (`' + report.status + '`)',
      '- **Audit Evidence SHA-256:** `' + report.auditSha256 + '`',
      '- **Portability Manifest SHA-256:** `' + report.portabilityManifest.manifestSha256 + '`',
      '',
      '## 1. Article 29 Switching & Data Egress Fee Waiver Demand (BigInt Cent-Exact)',
      '',
      '- **Audited Egress Volume:** ' + report.financials.egressVolumeTb + ' TB (' + report.financials.egressVolumeGb + ' GB)',
      '- **Billed Egress Fee:** ' + report.financials.egressFeeFormatted + ' (`' + report.financials.egressFeeCents + '` cents)',
      '- **Flat Switching Fee:** ' + report.financials.flatSwitchingFeeFormatted + ' (`' + report.financials.flatSwitchingFeeCents + '` cents)',
      '- **Total Switching / Egress Fees:** ' + report.financials.totalSwitchingChargesFormatted + ' (`' + report.financials.totalSwitchingChargesCents + '` cents)',
      '- **Immediate Reclaimable Waiver (' + report.auditDate + '):** **' + report.financials.reclaimableWaiverFormatted + '** (`' + report.financials.reclaimableWaiverCents + '` cents)',
      '- **Post-12 January 2027 Statutory 100% Waiver:** **' + report.financials.post2027Jan12WaiverFormatted + '** (`' + report.financials.post2027Jan12WaiverCents + '` cents)',
      '',
      '## 2. Mandatory Statutory Switching SLA & Portability Terms',
      '',
      '1. **Notice Period (Art. 25(2)(d)):** <= 60 calendar days (2 months maximum).',
      '2. **Mandatory Transitional Period (Art. 25(2)(a)):** <= 30 calendar days.',
      '3. **Post-Transition Data Retrieval (Art. 25(2)(g)):** >= 30 calendar days.',
      '4. **Open Export Formats & Interfaces (Art. 30):** Structured open export in `' + requiredFormats + '`.',
      '5. **Full Data Erasure Attestation (Art. 25(2)(h)):** Signed deletion certificate referencing Manifest `' + report.portabilityManifest.manifestSha256 + '`.',
      '',
      '## 3. Identified Statutory Findings',
      '',
      findingsSection,
      '',
      '---',
      '**Authorized Signatory:** ' + report.authorizedSignatory,
      report.notes ? '**Notes:** ' + report.notes : '',
      '_Generated locally by DataExit Kit (VeriStack Studio — https://ngrey9.github.io/veristack-studio/#services). Review with qualified EU legal counsel prior to formal service._',
      '',
    ]
      .filter((line) => line !== null)
      .join('\n');
  }

  function buildPrintableHtmlReport(report) {
    const badgeClass = report.status === 'COMPLIANT' ? 'pass' : 'fail';
    const checkRows = report.checks
      .map(
        (c) =>
          '<tr>' +
          '<td><span class="badge ' +
          (c.passed ? 'pass' : 'fail') +
          '">' +
          (c.passed ? 'PASS' : 'FAIL') +
          '</span></td>' +
          '<td>' +
          escapeHtml(c.article) +
          '</td>' +
          '<td>' +
          escapeHtml(c.label) +
          '</td>' +
          '<td class="num">' +
          escapeHtml(c.earned) +
          '/' +
          escapeHtml(c.weight) +
          '</td>' +
          '<td>' +
          escapeHtml(c.detail) +
          '</td>' +
          '</tr>',
      )
      .join('\n');

    const findingsMarkup =
      report.findings.length === 0
        ? '<p class="clean">Zero EU Data Act Chapter VI violations detected on ' +
          escapeHtml(report.auditDate) +
          '.</p>'
        : report.findings
            .map(
              (f) =>
                '<article class="finding">' +
                '<h3>[' +
                escapeHtml(f.severity) +
                '] ' +
                escapeHtml(f.article) +
                ' — ' +
                escapeHtml(f.title) +
                '</h3>' +
                '<p><strong>Code:</strong> <code>' +
                escapeHtml(f.code) +
                '</code> · <strong>Financial Impact:</strong> ' +
                escapeHtml(f.financialImpactFormatted) +
                '</p>' +
                '<p><strong>Observed:</strong> ' +
                escapeHtml(f.observed) +
                '</p>' +
                '<p><strong>Requirement:</strong> ' +
                escapeHtml(f.statutoryRequirement) +
                '</p>' +
                '<p><strong>Remediation:</strong> ' +
                escapeHtml(f.remediation) +
                '</p>' +
                '</article>',
            )
            .join('\n');

    return [
      '<!DOCTYPE html>',
      '<html lang="en">',
      '<head>',
      '  <meta charset="UTF-8">',
      '  <meta name="viewport" content="width=device-width, initial-scale=1.0">',
      '  <meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'; object-src \'none\';">',
      '  <title>DataExit Kit Executive FinOps Report — ' + escapeHtml(report.contractId) + '</title>',
      '  <style>',
      '    body { margin:0; padding:32px; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; color:#0f172a; background:#ffffff; line-height:1.55; }',
      '    .wrap { max-width:940px; margin:0 auto; }',
      '    header { border-bottom:2px solid #0f172a; padding-bottom:14px; margin-bottom:20px; }',
      '    h1 { margin:0 0 6px; font-size:24px; }',
      '    h2 { margin:24px 0 10px; font-size:17px; border-bottom:1px solid #cbd5e1; padding-bottom:4px; }',
      '    .meta { font-size:13px; color:#475569; }',
      '    .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; margin:16px 0; }',
      '    .kpi { border:1px solid #cbd5e1; border-radius:8px; padding:12px; background:#f8fafc; }',
      '    .kpi-lbl { font-size:11px; text-transform:uppercase; color:#475569; }',
      '    .kpi-val { font-size:21px; font-weight:700; margin-top:4px; }',
      '    .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:700; }',
      '    .pass { background:#ecfdf5; color:#047857; border:1px solid #a7f3d0; }',
      '    .fail { background:#fef2f2; color:#b91c1c; border:1px solid #fecaca; }',
      '    table { width:100%; border-collapse:collapse; font-size:13px; }',
      '    th, td { border:1px solid #cbd5e1; padding:8px; text-align:left; vertical-align:top; }',
      '    th { background:#f8fafc; }',
      '    td.num { text-align:right; }',
      '    .finding { border:1px solid #fecaca; background:#fffafa; border-radius:8px; padding:12px; margin-bottom:10px; }',
      '    .finding h3 { margin:0 0 6px; font-size:14px; }',
      '    .clean { padding:12px; border-radius:8px; background:#ecfdf5; color:#047857; font-weight:600; }',
      '    code { font-family:ui-monospace,Consolas,monospace; font-size:12px; background:#f1f5f9; padding:1px 4px; border-radius:4px; word-break:break-all; }',
      '    footer { margin-top:28px; padding-top:10px; border-top:1px solid #cbd5e1; font-size:12px; color:#475569; }',
      '  </style>',
      '</head>',
      '<body>',
      '  <div class="wrap">',
      '    <header>',
      '      <h1>DataExit Kit — EU Data Act Art. 29 Executive FinOps Report</h1>',
      '      <div class="meta">Contract <code>' + escapeHtml(report.contractId) + '</code> · ' + escapeHtml(report.customerName) + ' (' + escapeHtml(report.customerEntityCountry) + ') ↔ ' + escapeHtml(report.providerName) + ' (' + escapeHtml(report.providerType) + ')</div>',
      '      <div class="meta">Audit Date: ' + escapeHtml(report.auditDate) + ' · Regime: ' + escapeHtml(report.regime) + ' · Status: <span class="badge ' + badgeClass + '">' + escapeHtml(report.status) + '</span></div>',
      '    </header>',
      '    <section class="kpis">',
      '      <div class="kpi"><div class="kpi-lbl">Compliance Score</div><div class="kpi-val">' + escapeHtml(report.complianceScore) + ' / 100</div></div>',
      '      <div class="kpi"><div class="kpi-lbl">Reclaimable Waiver</div><div class="kpi-val">' + escapeHtml(report.financials.reclaimableWaiverFormatted) + '</div></div>',
      '      <div class="kpi"><div class="kpi-lbl">Post-12 Jan 2027 Waiver</div><div class="kpi-val">' + escapeHtml(report.financials.post2027Jan12WaiverFormatted) + '</div></div>',
      '      <div class="kpi"><div class="kpi-lbl">Egress Volume</div><div class="kpi-val">' + escapeHtml(report.financials.egressVolumeTb) + ' TB</div></div>',
      '    </section>',
      '    <h2>Chapter VI Control Matrix</h2>',
      '    <table><thead><tr><th>Result</th><th>Article</th><th>Control</th><th>Score</th><th>Detail</th></tr></thead><tbody>',
      checkRows,
      '    </tbody></table>',
      '    <h2>Findings &amp; Remediation</h2>',
      findingsMarkup,
      '    <h2>Integrity &amp; Notes</h2>',
      '    <p><strong>Audit SHA-256:</strong> <code>' + escapeHtml(report.auditSha256) + '</code></p>',
      '    <p><strong>Portability Manifest SHA-256:</strong> <code>' + escapeHtml(report.portabilityManifest.manifestSha256) + '</code></p>',
      '    <p><strong>Authorized Signatory:</strong> ' + escapeHtml(report.authorizedSignatory) + '</p>',
      report.notes ? '    <p><strong>Notes:</strong> ' + escapeHtml(report.notes) + '</p>' : '',
      '    <footer>Generated 100% locally by DataExit Kit (VeriStack Studio — https://ngrey9.github.io/veristack-studio/#services).</footer>',
      '  </div>',
      '</body>',
      '</html>',
    ].join('\n');
  }

  function clearChildren(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function triggerDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(function revokeLater() {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  function initBrowserApp() {
    if (typeof document === 'undefined') return;

    const navToggle = document.getElementById('nav-toggle');
    const primaryNav = document.getElementById('primary-nav');
    if (navToggle && primaryNav) {
      navToggle.addEventListener('click', function onToggleNav() {
        const isOpen = primaryNav.classList.toggle('is-open');
        navToggle.setAttribute('aria-expanded', String(isOpen));
      });
    }

    const form = document.getElementById('audit-form');
    if (!form) return;

    let activePresetKey = 'legacy-hyperscaler-lockin';
    let activePreviewTab = 'notice';
    let latestReport = null;

    const fieldMap = {
      contractId: document.getElementById('f-contract-id'),
      customerName: document.getElementById('f-customer-name'),
      customerEntityCountry: document.getElementById('f-customer-country'),
      providerName: document.getElementById('f-provider-name'),
      providerType: document.getElementById('f-provider-type'),
      serviceRegion: document.getElementById('f-service-region'),
      currency: document.getElementById('f-currency'),
      auditDate: document.getElementById('f-audit-date'),
      egressVolumeTb: document.getElementById('f-egress-tb'),
      egressRatePerGb: document.getElementById('f-egress-rate'),
      flatSwitchingFee: document.getElementById('f-flat-fee'),
      disclosedDirectCost: document.getElementById('f-direct-cost'),
      earlyTerminationPenalty: document.getElementById('f-early-term'),
      noticePeriodDays: document.getElementById('f-notice-days'),
      transitionPeriodDays: document.getElementById('f-transition-days'),
      dataRetrievalPeriodDays: document.getElementById('f-retrieval-days'),
      openExportFormats: document.getElementById('f-open-formats'),
      destinationProviderName: document.getElementById('f-destination'),
      authorizedSignatory: document.getElementById('f-signatory'),
      notes: document.getElementById('f-notes'),
      openInterfacesAvailable: document.getElementById('f-open-interfaces'),
      erasureGuarantee: document.getElementById('f-erasure-guarantee'),
      hasOnlineSwitchingRegister: document.getElementById('f-switching-register'),
      feeTransparencyPublished: document.getElementById('f-fee-transparency'),
    };

    const errorBanner = document.getElementById('form-error');
    const statusBanner = document.getElementById('status-banner');
    const statusPill = document.getElementById('status-pill');
    const statusRegimeText = document.getElementById('status-regime-text');
    const kpiScore = document.getElementById('kpi-score');
    const kpiScoreSub = document.getElementById('kpi-score-sub');
    const kpiReclaim = document.getElementById('kpi-reclaim');
    const kpiReclaimSub = document.getElementById('kpi-reclaim-sub');
    const kpiPostBan = document.getElementById('kpi-post-ban');
    const kpiPostBanSub = document.getElementById('kpi-post-ban-sub');
    const kpiVolume = document.getElementById('kpi-volume');
    const kpiVolumeSub = document.getElementById('kpi-volume-sub');
    const checksBody = document.getElementById('checks-tbody');
    const findingsContainer = document.getElementById('findings-container');
    const previewBox = document.getElementById('preview-box');
    const shaBadge = document.getElementById('audit-sha-display');

    function loadPresetIntoForm(key) {
      const preset = PRESETS[key];
      if (!preset) return;
      activePresetKey = key;
      Object.keys(fieldMap).forEach(function setField(name) {
        const inputEl = fieldMap[name];
        if (!inputEl) return;
        if (inputEl.type === 'checkbox') {
          inputEl.checked = Boolean(preset[name]);
        } else {
          inputEl.value = preset[name] !== undefined && preset[name] !== null ? String(preset[name]) : '';
        }
      });
      document.querySelectorAll('[data-preset]').forEach(function updateActive(btn) {
        btn.classList.toggle('is-active', btn.getAttribute('data-preset') === key);
      });
    }

    function readFormPayload() {
      return {
        contractId: fieldMap.contractId.value,
        customerName: fieldMap.customerName.value,
        customerEntityCountry: fieldMap.customerEntityCountry.value,
        providerName: fieldMap.providerName.value,
        providerType: fieldMap.providerType.value,
        serviceRegion: fieldMap.serviceRegion.value,
        currency: fieldMap.currency.value,
        auditDate: fieldMap.auditDate.value,
        egressVolumeTb: fieldMap.egressVolumeTb.value,
        egressRatePerGb: fieldMap.egressRatePerGb.value,
        flatSwitchingFee: fieldMap.flatSwitchingFee.value,
        disclosedDirectCost: fieldMap.disclosedDirectCost.value,
        earlyTerminationPenalty: fieldMap.earlyTerminationPenalty.value,
        noticePeriodDays: Number(fieldMap.noticePeriodDays.value),
        transitionPeriodDays: Number(fieldMap.transitionPeriodDays.value),
        dataRetrievalPeriodDays: Number(fieldMap.dataRetrievalPeriodDays.value),
        openExportFormats: fieldMap.openExportFormats.value,
        destinationProviderName: fieldMap.destinationProviderName.value,
        authorizedSignatory: fieldMap.authorizedSignatory.value,
        notes: fieldMap.notes.value,
        openInterfacesAvailable: fieldMap.openInterfacesAvailable.checked,
        erasureGuarantee: fieldMap.erasureGuarantee.checked,
        hasOnlineSwitchingRegister: fieldMap.hasOnlineSwitchingRegister.checked,
        feeTransparencyPublished: fieldMap.feeTransparencyPublished.checked,
      };
    }

    function renderPreview(report) {
      if (!previewBox || !report) return;
      if (activePreviewTab === 'notice') {
        previewBox.textContent = buildSwitchingNoticeMarkdown(report);
      } else if (activePreviewTab === 'manifest') {
        previewBox.textContent = JSON.stringify(report.portabilityManifest, null, 2);
      } else {
        previewBox.textContent = JSON.stringify(report, null, 2);
      }
    }

    function renderReport(report) {
      latestReport = report;
      const isPass = report.status === 'COMPLIANT';
      statusBanner.classList.toggle('status-pass', isPass);
      statusBanner.classList.toggle('status-fail', !isPass);
      statusPill.className = 'status-pill ' + (isPass ? 'pill-pass' : 'pill-fail');
      statusPill.textContent = report.status;
      statusRegimeText.textContent =
        report.auditDate +
        ' · ' +
        report.regime +
        (report.daysToArt29Ban > 0
          ? ' (' + report.daysToArt29Ban + 'd to Art. 29 ban)'
          : ' (Art. 29 zero-fee ban active)');

      kpiScore.textContent = String(report.complianceScore) + ' / 100';
      kpiScoreSub.textContent =
        report.findings.length === 0
          ? '7/7 Chapter VI controls PASS'
          : String(report.findings.length) + ' statutory finding(s) flagged';

      kpiReclaim.textContent = report.financials.reclaimableWaiverFormatted;
      kpiReclaimSub.textContent =
        report.financials.reclaimableWaiverCents + ' minor units (BigInt exact)';

      kpiPostBan.textContent = report.financials.post2027Jan12WaiverFormatted;
      kpiPostBanSub.textContent = '100% Art. 29(1) ban from 2027-01-12';

      kpiVolume.textContent = report.financials.egressVolumeTb + ' TB';
      kpiVolumeSub.textContent =
        report.financials.egressVolumeGb +
        ' GB @ ' +
        (report.financials.currency === 'USD' ? '$' : '€') +
        report.financials.egressRatePerGb +
        '/GB';

      if (shaBadge) {
        shaBadge.textContent = 'Audit SHA-256: ' + report.auditSha256.slice(0, 24) + '…';
      }

      clearChildren(checksBody);
      report.checks.forEach(function appendCheck(c) {
        const tr = document.createElement('tr');
        const tdState = document.createElement('td');
        tdState.appendChild(
          el('span', 'status-pill ' + (c.passed ? 'pill-pass' : 'pill-fail'), c.passed ? 'PASS' : 'FAIL'),
        );
        tr.appendChild(tdState);
        tr.appendChild(el('td', 'mono', c.article));
        tr.appendChild(el('td', '', c.label));
        tr.appendChild(el('td', 'mono tabular', String(c.earned) + '/' + String(c.weight)));
        tr.appendChild(el('td', '', c.detail));
        checksBody.appendChild(tr);
      });

      clearChildren(findingsContainer);
      if (report.findings.length === 0) {
        const cleanCard = el('article', 'finding-card finding-clean');
        cleanCard.appendChild(
          el('div', 'finding-title', '100/100 PASS — Zero EU Data Act Chapter VI Violations'),
        );
        cleanCard.appendChild(
          el(
            'p',
            'finding-detail',
            'This contract satisfies Art. 29 zero switching/egress fees, Art. 25 notice/transition/retrieval/erasure SLAs, Art. 30 open export formats, and Art. 26/28 register transparency.',
          ),
        );
        findingsContainer.appendChild(cleanCard);
      } else {
        report.findings.forEach(function appendFinding(f) {
          const card = el('article', 'finding-card');
          card.appendChild(
            el('div', 'finding-title', '[' + f.severity + '] ' + f.article + ' — ' + f.title),
          );
          card.appendChild(el('p', 'finding-detail', 'Observed: ' + f.observed));
          card.appendChild(el('p', 'finding-detail', 'Mandate: ' + f.statutoryRequirement));
          card.appendChild(el('p', 'finding-detail', 'Action: ' + f.remediation));
          findingsContainer.appendChild(card);
        });
      }

      renderPreview(report);
    }

    function runAuditFromForm() {
      try {
        errorBanner.classList.add('is-hidden');
        errorBanner.textContent = '';
        const report = auditContractBrowser(readFormPayload());
        renderReport(report);
      } catch (err) {
        errorBanner.classList.remove('is-hidden');
        errorBanner.textContent = err instanceof Error ? err.message : String(err);
      }
    }

    document.querySelectorAll('[data-preset]').forEach(function bindPreset(btn) {
      btn.addEventListener('click', function onPresetClick() {
        const key = btn.getAttribute('data-preset');
        loadPresetIntoForm(key);
        runAuditFromForm();
      });
    });

    document.querySelectorAll('[data-preview-tab]').forEach(function bindTab(btn) {
      btn.addEventListener('click', function onTabClick() {
        activePreviewTab = btn.getAttribute('data-preview-tab') || 'notice';
        document.querySelectorAll('[data-preview-tab]').forEach(function toggleTab(other) {
          other.classList.toggle('is-active', other === btn);
        });
        renderPreview(latestReport);
      });
    });

    form.addEventListener('submit', function onSubmit(evt) {
      evt.preventDefault();
      runAuditFromForm();
    });

    const resetBtn = document.getElementById('btn-reset-preset');
    if (resetBtn) {
      resetBtn.addEventListener('click', function onReset() {
        loadPresetIntoForm(activePresetKey);
        runAuditFromForm();
      });
    }

    const dlNoticeBtn = document.getElementById('btn-download-notice');
    if (dlNoticeBtn) {
      dlNoticeBtn.addEventListener('click', function onDlNotice() {
        runAuditFromForm();
        if (!latestReport) return;
        const slug = sanitizeFilenameSegment(latestReport.contractId);
        triggerDownload(
          'dataexit-switching-notice-' + slug + '.md',
          buildSwitchingNoticeMarkdown(latestReport),
          'text/markdown;charset=utf-8',
        );
      });
    }

    const dlJsonBtn = document.getElementById('btn-download-json');
    if (dlJsonBtn) {
      dlJsonBtn.addEventListener('click', function onDlJson() {
        runAuditFromForm();
        if (!latestReport) return;
        const slug = sanitizeFilenameSegment(latestReport.contractId);
        triggerDownload(
          'dataexit-audit-report-' + slug + '.json',
          JSON.stringify(latestReport, null, 2),
          'application/json;charset=utf-8',
        );
      });
    }

    const dlHtmlBtn = document.getElementById('btn-download-html');
    if (dlHtmlBtn) {
      dlHtmlBtn.addEventListener('click', function onDlHtml() {
        runAuditFromForm();
        if (!latestReport) return;
        const slug = sanitizeFilenameSegment(latestReport.contractId);
        triggerDownload(
          'dataexit-executive-report-' + slug + '.html',
          buildPrintableHtmlReport(latestReport),
          'text/html;charset=utf-8',
        );
      });
    }

    loadPresetIntoForm('legacy-hyperscaler-lockin');
    runAuditFromForm();
  }

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', initBrowserApp);
    } else {
      initBrowserApp();
    }
  }

  const exportedApi = {
    ART29_BAN_DATE,
    PRESETS,
    sha256Hex,
    sha256Canonical,
    escapeHtml,
    formatCents,
    auditContractBrowser,
    buildSwitchingNoticeMarkdown,
    buildPrintableHtmlReport,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exportedApi;
  } else if (globalScope) {
    globalScope.DataExitWorkbench = exportedApi;
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
