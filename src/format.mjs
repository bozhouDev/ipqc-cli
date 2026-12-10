import { CLI_VERSION } from './probes.mjs';

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk',
  'ne.jp', 'or.jp', 'co.jp', 'gr.jp', 'ed.jp', 'go.jp', 'ac.jp',
  'com.sg', 'net.sg', 'org.sg', 'edu.sg', 'gov.sg',
  'com.cn', 'net.cn', 'org.cn', 'edu.cn', 'gov.cn',
  'com.tw', 'net.tw', 'org.tw', 'edu.tw', 'idv.tw',
  'com.hk', 'net.hk', 'org.hk', 'edu.hk',
  'com.au', 'net.au', 'org.au', 'edu.au',
  'co.kr', 'ne.kr', 'or.kr',
  'com.br', 'net.br', 'com.mx', 'co.nz', 'net.nz',
  'co.za', 'co.in', 'net.in', 'com.tr', 'com.my', 'net.my',
  'com.ph', 'com.vn', 'co.id', 'net.id', 'co.th',
]);

const IP_FRAGMENT_LABEL_RE = /^(?:[a-z]{0,6}-)?\d{1,3}(?:[-.]\d{1,3}){2,3}$/i;

export function maskIp(ip) {
  if (!ip || typeof ip !== 'string') return 'unknown';
  const trimmed = ip.trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(trimmed)) {
    const parts = trimmed.split('.');
    return `${parts[0]}.${parts[1]}.x.x`;
  }
  if (trimmed.includes(':')) {
    const segments = trimmed.split(':').filter((s, i) => !(i > 1 && s === ''));
    const prefix = segments.slice(0, 2).join(':') || '::';
    return `${prefix}::xxxx`;
  }
  return trimmed;
}

export function maskPtrHostname(hostname, mask = true) {
  if (!hostname || typeof hostname !== 'string') return '';
  const trimmed = hostname.trim();
  if (!trimmed) return '';
  if (!mask) return trimmed;

  const clean = trimmed.replace(/\.+$/, '');
  if (!clean || /^\d{1,3}(\.\d{1,3}){3}$/.test(clean) || clean.includes(':')) {
    return '***';
  }

  const labels = clean.split('.').filter(Boolean);
  if (labels.length <= 1) return '***';

  if (labels.length === 2) {
    const joined = `${labels[0]}.${labels[1]}`.toLowerCase();
    if (
      MULTI_PART_PUBLIC_SUFFIXES.has(joined) ||
      joined === 'in-addr.arpa' ||
      joined === 'ip6.arpa' ||
      /^\d+$/.test(labels[1])
    ) {
      return '***';
    }
    return `***.${labels[1]}`;
  }

  const last2 = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`.toLowerCase();
  if (last2 === 'in-addr.arpa' || last2 === 'ip6.arpa') {
    return `***.${last2}`;
  }

  if (MULTI_PART_PUBLIC_SUFFIXES.has(last2)) {
    if (labels.length === 3) return `***.${last2}`;
    const regLabel = labels[labels.length - 3];
    if (IP_FRAGMENT_LABEL_RE.test(regLabel)) return `***.${last2}`;
    return `***.${labels.slice(-3).join('.')}`;
  }

  const regLabel = labels[labels.length - 2];
  if (IP_FRAGMENT_LABEL_RE.test(regLabel)) {
    return `***.${labels[labels.length - 1]}`;
  }
  return `***.${labels.slice(-2).join('.')}`;
}

function sanitizeIpsInText(text, mask) {
  if (!text || typeof text !== 'string' || !mask) return text || '';
  let out = text.replace(/\b(\d{1,3}(?:\.\d{1,3}){3})(\/\d{1,2})?\b/g, (_, addr, prefix) => {
    const masked = maskIp(addr);
    return prefix ? `${masked}${prefix}` : masked;
  });
  out = out.replace(
    /(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(\/\d{1,3})?(?![0-9a-fA-F:])/g,
    (match, prefix) => {
      const bare = prefix ? match.slice(0, -prefix.length) : match;
      const masked = maskIp(bare);
      return prefix ? `${masked}${prefix}` : masked;
    }
  );
  return out;
}

function escapeMdCell(text) {
  return String(text ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}

function maybeMask(ip, mask, lang = 'zh') {
  if (!ip) return lang === 'en' ? 'unknown' : '未知';
  return mask ? maskIp(ip) : ip;
}

function useAnsiColor(options = {}) {
  if (options.color === false) return false;
  if (options.color === true) return true;
  if (process.env.NO_COLOR) return false;
  return Boolean(process.stdout && process.stdout.isTTY);
}

function paint(text, code, enableColor) {
  if (!enableColor) return text;
  return `\x1b[${code}m${text}\x1b[0m`;
}

function resolveLang(options = {}) {
  return options.lang === 'en' ? 'en' : 'zh';
}

export function formatScoreValue(value, label = null, options = {}) {
  const lang = resolveLang(options);
  const bold = Boolean(options.bold);

  if (typeof value === 'number' && Number.isFinite(value)) {
    if (lang === 'en') {
      const scorePart = bold ? `**${value}/100**` : `${value}/100`;
      return `${scorePart}${label ? ` (${label})` : ''}`;
    }
    const scorePart = bold ? `**${value} / 100**` : `${value}/100`;
    return `${scorePart}${label ? `（${label}）` : ''}`;
  }

  const insufficient = lang === 'en' ? 'N/A (insufficient evidence)' : '—（证据不足）';
  return bold ? `**${insufficient}**` : insufficient;
}

export function formatScoreText(report, options = {}) {
  const lang = resolveLang(options);
  if (!report?.score) {
    return lang === 'en' ? 'N/A' : '—';
  }
  const { value, label } = report.score;
  return formatScoreValue(value, label, options);
}

function formatAsnText(report, lang = 'zh') {
  if (!report?.asn?.asn) return lang === 'en' ? 'Unknown' : '未知';
  const org = report.asn.org ? ` ${report.asn.org}` : '';
  return `AS${report.asn.asn}${org}`;
}

function formatGeoText(report, lang = 'zh') {
  const primary = report?.geo?.primary;
  if (!primary) return lang === 'en' ? 'Unknown' : '未知';
  const parts =
    lang === 'en'
      ? [primary.countryCode, primary.countryName, primary.city].filter(Boolean)
      : [primary.countryName || primary.countryCode, primary.city].filter(Boolean);
  if (parts.length === 0) return lang === 'en' ? 'Unknown' : '未知';
  return parts.join(' · ');
}

function formatIpTypeText(report, lang = 'zh') {
  if (!report) return lang === 'en' ? 'Unknown' : '未知类型';
  const base = report.ipTypeLabel || report.ipType || (lang === 'en' ? 'Unknown' : '未知类型');
  if (report.flags?.cloudProvider && !base.includes(report.flags.cloudProvider)) {
    return lang === 'en' ? `${base} (${report.flags.cloudProvider})` : `${base}（${report.flags.cloudProvider}）`;
  }
  return base;
}

export function formatPtrText(ptr, options = {}) {
  const mask = Boolean(options.mask);
  const lang = resolveLang(options);

  if (!ptr || ptr.status === 'not_queried') {
    return lang === 'en' ? 'Not queried' : '未查询 PTR';
  }
  if (ptr.status === 'nxdomain') {
    return lang === 'en' ? 'No PTR record (NXDOMAIN)' : '无 PTR 记录';
  }
  if (ptr.status === 'error') {
    return lang === 'en' ? 'PTR lookup timed out / failed' : 'PTR 查询超时/失败';
  }

  const host = ptr.hostname
    ? maskPtrHostname(ptr.hostname, mask)
    : lang === 'en'
      ? 'PTR present'
      : '有 PTR 记录';

  if (lang === 'en') {
    let note;
    if (ptr.ownershipVerified && ptr.forwardConfirmed) {
      note = 'FCrDNS verified, ISP ownership confirmed';
    } else if (ptr.ownershipVerified) {
      note = 'ISP ownership confirmed';
    } else if (ptr.forwardConfirmed) {
      note = 'FCrDNS verified';
    } else {
      note = 'FCrDNS not confirmed';
    }
    return `${host} (${note})`;
  }

  let note;
  if (ptr.ownershipVerified && ptr.forwardConfirmed) {
    note = 'FCrDNS 正向回验通过 · 已核验运营商归属';
  } else if (ptr.ownershipVerified) {
    note = '已核验运营商归属';
  } else if (ptr.forwardConfirmed) {
    note = 'FCrDNS 正向回验通过';
  } else {
    note = '未通过正向回验';
  }
  return `${host}（${note}）`;
}

function formatNativeText(report, lang = 'zh') {
  const nc = report?.nativeCheck;
  if (!nc?.label) return lang === 'en' ? 'N/A' : '无法判定';
  if (nc.registeredCountry && nc.locatedCountry) {
    return lang === 'en'
      ? `${nc.label} (RIR ${nc.registeredCountry} / Geo ${nc.locatedCountry})`
      : `${nc.label}（登记 ${nc.registeredCountry} / 定位 ${nc.locatedCountry}）`;
  }
  return nc.label;
}

function isBackboneTransit(report) {
  if (!report) return false;
  return (
    report.ipType === 'backbone_transit' ||
    report.ipTypeReasonCode === 'backbone_transit' ||
    report.networkType === 'backbone_transit' ||
    (Array.isArray(report.score?.breakdown) &&
      report.score.breakdown.some((b) => b?.id === 'backbone_transit'))
  );
}

function isIspUnverified(report) {
  if (!report) return false;
  return (
    report.ipType === 'isp_unverified' ||
    report.ipTypeReasonCode === 'isp_unverified' ||
    report.networkType === 'isp_unverified'
  );
}

function collectActiveFlags(report, lang = 'en') {
  const f = report?.flags;
  if (!f) return [];
  const active = [];
  if (lang === 'zh') {
    if (f.isTor) active.push('Tor 出口');
    if (f.inSpamhausDrop) active.push('Spamhaus DROP');
    if (f.inAsnDrop) active.push('Spamhaus ASN-DROP');
    if (f.inBitwire) active.push('Bitwire 恶意名单');
    if (f.isBotProxy) active.push('代理 Bot 网段');
    if (f.isVpn) active.push(`商业 VPN${f.vpnProvider ? `（${f.vpnProvider}）` : ''}`);
    if (f.isProxy) active.push('代理节点');
    if (f.isRelay) active.push('Apple 私密转发');
    if (f.isAbuser) active.push('滥用记录');
    if (f.isDatacenter) active.push(`数据中心/机房${f.cloudProvider ? `（${f.cloudProvider}）` : ''}`);
    if (isBackboneTransit(report)) active.push('骨干转接网络');
    if (isIspUnverified(report)) active.push('运营商未确认家宽');
    if (Array.isArray(f.effectiveDnsblHits) && f.effectiveDnsblHits.length > 0) {
      active.push(`DNSBL（${f.effectiveDnsblHits.join(' / ')}）`);
    }
    if (typeof f.ipsumHits === 'number' && f.ipsumHits > 0) {
      active.push(`IPsum 命中 ${f.ipsumHits} 源`);
    }
    return active;
  }

  if (f.isTor) active.push('Tor');
  if (f.inSpamhausDrop) active.push('Spamhaus-DROP');
  if (f.inAsnDrop) active.push('ASN-DROP');
  if (f.inBitwire) active.push('Bitwire');
  if (f.isBotProxy) active.push('BotProxy');
  if (f.isVpn) active.push(`VPN${f.vpnProvider ? `(${f.vpnProvider})` : ''}`);
  if (f.isProxy) active.push('Proxy');
  if (f.isRelay) active.push('Relay');
  if (f.isAbuser) active.push('Abuser');
  if (f.isDatacenter) active.push(`Datacenter${f.cloudProvider ? `(${f.cloudProvider})` : ''}`);
  if (isBackboneTransit(report)) active.push('BackboneTransit');
  if (isIspUnverified(report)) active.push('IspUnverified');
  if (Array.isArray(f.effectiveDnsblHits) && f.effectiveDnsblHits.length > 0) {
    active.push(`DNSBL(${f.effectiveDnsblHits.join(',')})`);
  }
  if (typeof f.ipsumHits === 'number' && f.ipsumHits > 0) {
    active.push(`IPsum(${f.ipsumHits})`);
  }
  return active;
}

export function reportPageUrl(scan) {
  if (scan?.mode === 'claude' || scan?.mode === 'hook') {
    return 'https://ipqc.cc/claude';
  }
  if (scan?.mode === 'link') {
    return 'https://ipqc.cc/cli';
  }
  return 'https://ipqc.cc/';
}

function formatProbeZh(probe) {
  if (!probe) return '—';
  if (probe.verdict === 'reachable') return `可达（HTTP ${probe.status}）`;
  if (probe.verdict === 'blocked_403') return `被拒绝（HTTP 403）`;
  if (probe.verdict === 'rate_limited') return `触发限频（HTTP 429）`;
  if (probe.verdict === 'unreachable') {
    return `不可达${probe.error ? `（${probe.error}）` : ''}`;
  }
  return `${probe.verdict}（HTTP ${probe.status}）`;
}

function formatGuardLevelZh(level) {
  switch (level) {
    case 'pass':
      return '通过（PASS）';
    case 'warn':
      return '谨慎提示（WARN）';
    case 'risk':
      return '高危告警（RISK）';
    case 'block':
      return '已阻断（BLOCK）';
    default:
      return String(level || 'PASS').toUpperCase();
  }
}

function localizeGuardMessageZh(msg) {
  if (!msg) return '';
  if (msg === 'api.anthropic.com returned HTTP 403') return 'api.anthropic.com 返回 HTTP 403（本次请求被拒绝）';
  if (msg === 'Egress IP is flagged as a Tor exit node') return '出口 IP 命中 Tor 匿名出口节点';
  if (msg === 'Egress IP matches Spamhaus DROP list') return '出口 IP 命中 Spamhaus DROP 黑名单';
  if (msg === 'Egress ASN matches Spamhaus ASN-DROP list') return '所属 ASN 命中 Spamhaus ASN-DROP 恶意自治系统名单';
  if (msg === 'Datacenter / cloud ASN detected') return '检测到数据中心 / 云厂商机房 ASN';
  if (msg === 'Backbone / transit ASN detected (non-residential wholesale network)') {
    return '检测到纯骨干转接 / 批发网络 ASN（非家庭宽带接入段）';
  }
  if (msg === 'ISP network without verified residential access evidence (isp_unverified)') {
    return '运营商网络但缺少家宽归属核验证据（isp_unverified）';
  }
  if (msg === 'Proxy / VPN / Relay signal present') return '检测到代理 / VPN / 中继信号';
  if (msg === 'Split routing detected: default egress IP differs from claude.ai egress IP') {
    return '检测到出口分流：默认出口 IP 与 claude.ai 出口 IP 不一致';
  }
  if (msg === 'Private or reserved IP address; public purity score is not applicable') {
    return '内网或保留地址，不适用公网纯净度评分';
  }
  if (msg === 'Purity score unavailable (insufficient evidence); treat egress cautiously') {
    return '有效信号源不足暂不出分，请谨慎评估当前出口';
  }
  return msg;
}

export function formatHookLine(scan, guard, options = {}) {
  const mask = Boolean(options.mask);
  const lang = resolveLang(options);
  const report = scan?.claudeReport || scan?.report;
  const displayIp = maybeMask(
    scan?.splitRouting?.detected ? scan.splitRouting.claudeIp : scan?.targetIp || report?.ip,
    mask,
    'en'
  );
  const asnShort = report?.asn?.asn ? `AS${report.asn.asn}` : 'AS?';
  const country = report?.geo?.primary?.countryCode || '??';
  const score =
    typeof report?.score?.value === 'number' && Number.isFinite(report.score.value)
      ? `${report.score.value}/100`
      : report?.score
        ? lang === 'en'
          ? 'N/A (insufficient evidence)'
          : '—（证据不足）'
        : 'N/A';

  const claudeTrace = scan?.traces?.claude;
  const claudePart = claudeTrace?.ok
    ? `claude.ai OK${claudeTrace.colo ? `(${claudeTrace.colo})` : ''}`
    : 'claude.ai ERR';

  const anthropic = scan?.probes?.anthropic;
  const apiPart = anthropic
    ? anthropic.status
      ? `anthropic HTTP ${anthropic.status}`
      : 'anthropic ERR'
    : 'anthropic -';

  const splitPart = scan?.splitRouting?.detected ? ' | SPLIT-ROUTING' : '';
  const cachePart = scan?.cacheHit ? ' [cached]' : '';
  const verdict = guard ? guard.level.toUpperCase() : 'PASS';
  const primaryLine = `[ipqc] ${displayIp} (${asnShort}, ${country}) | score ${score} | ${claudePart} | ${apiPart}${splitPart} | guard: ${verdict}${cachePart} | ${reportPageUrl(scan)}`;

  const details = [...(guard?.reasons || []), ...(guard?.warnings || [])].map((d) =>
    sanitizeIpsInText(d, mask)
  );
  if (guard?.blocked && details.length > 0) {
    return `${primaryLine}\n[ipqc-guard] ${details.join('; ')}`;
  }
  return primaryLine;
}

export function formatTextReport(scan, guard, options = {}) {
  const mask = Boolean(options.mask);
  const lang = resolveLang(options);
  const color = useAnsiColor(options);
  const report = scan?.report;
  const claudeReport = scan?.claudeReport;
  const activeReport = claudeReport || report;

  const lines = [];
  const headerTag = scan?.cacheHit ? ' (cached)' : '';
  lines.push(paint(`ipqc-cli v${CLI_VERSION} — ${scan?.mode || 'check'}${headerTag}`, '1;36', color));
  lines.push('');

  if (scan?.targetIp || report?.ip) {
    lines.push(`  Target IP   : ${maybeMask(scan.targetIp || report?.ip, mask, 'en')}`);
  }
  if (report) {
    lines.push(`  Purity Score: ${formatScoreText(report, { lang })}`);
    lines.push(`  IP Type     : ${formatIpTypeText(report, lang)}`);
    if (report.ipTypeEvidence) {
      lines.push(`  Type Basis  : ${sanitizeIpsInText(report.ipTypeEvidence, mask)}`);
    }
    if (report.ptr) {
      lines.push(`  PTR (rDNS)  : ${formatPtrText(report.ptr, { mask, lang })}`);
    }
    lines.push(`  ASN         : ${formatAsnText(report, 'en')}`);
    lines.push(`  Geo         : ${formatGeoText(report, 'en')}`);
    if (report.nativeCheck?.label) {
      lines.push(`  Native Check: ${formatNativeText(report, lang)}`);
    }
    if (report.neighbor?.summary) {
      lines.push(`  Neighbors   : ${sanitizeIpsInText(report.neighbor.summary, mask)}`);
    }
    if (Array.isArray(report.score?.breakdown) && report.score.breakdown.length > 0) {
      lines.push('');
      lines.push(paint('  Score Breakdown', '1', color));
      for (const item of report.score.breakdown) {
        const deltaStr = item.delta === 0 ? '  0' : String(item.delta).padStart(3);
        const capStr = typeof item.cap === 'number' ? ` [cap <= ${item.cap}]` : '';
        const srcStr = item.source ? ` (${item.source})` : '';
        lines.push(`    ${deltaStr}  ${sanitizeIpsInText(item.label, mask)}${capStr}${srcStr}`);
      }
    }
  } else if (scan?.reportError) {
    lines.push(`  ipqc.cc API : unavailable (${scan.reportError})`);
  }

  if (scan?.splitRouting?.detected) {
    lines.push('');
    lines.push(paint('  [!] Split-Routing Detected', '1;33', color));
    lines.push(`      Default Egress : ${maybeMask(scan.splitRouting.defaultIp, mask, 'en')}`);
    lines.push(`      claude.ai Edge : ${maybeMask(scan.splitRouting.claudeIp, mask, 'en')}`);
    if (claudeReport) {
      lines.push(
        `      Claude IP Score: ${formatScoreText(claudeReport, { lang })} (${formatAsnText(claudeReport, 'en')})`
      );
    }
  }

  const activeFlags = collectActiveFlags(activeReport, 'en');
  lines.push('');
  lines.push(`  Risk Flags  : ${activeFlags.length > 0 ? activeFlags.join(', ') : 'None'}`);

  const traceEntries = Object.entries(scan?.traces || {});
  const probeEntries = Object.entries(scan?.probes || {});
  if (traceEntries.length > 0 || probeEntries.length > 0) {
    lines.push('');
    lines.push(paint('  AI Edge & API Probes', '1', color));
    if (scan.traces?.claude) {
      const t = scan.traces.claude;
      lines.push(
        `    claude.ai trace   : ${t.ok ? `OK (${maybeMask(t.ip, mask, 'en')}, ${t.loc || '?'} / ${t.colo || '?'})` : `FAIL (${t.error})`}`
      );
    }
    if (scan.probes?.anthropic) {
      const p = scan.probes.anthropic;
      lines.push(`    api.anthropic.com : ${p.verdict} (HTTP ${p.status})`);
    }
    if (scan.traces?.chatgpt) {
      const t = scan.traces.chatgpt;
      lines.push(
        `    chatgpt.com trace : ${t.ok ? `OK (${maybeMask(t.ip, mask, 'en')}, ${t.loc || '?'} / ${t.colo || '?'})` : `FAIL (${t.error})`}`
      );
    }
    if (scan.probes?.openai) {
      const p = scan.probes.openai;
      lines.push(`    api.openai.com    : ${p.verdict} (HTTP ${p.status})`);
    }
    if (scan.probes?.gemini) {
      const p = scan.probes.gemini;
      lines.push(`    gemini API        : ${p.verdict} (HTTP ${p.status})`);
    }
  }

  if (guard) {
    lines.push('');
    const colorCode = guard.level === 'block' ? '1;31' : guard.level === 'pass' ? '1;32' : '1;33';
    lines.push(`  Guard       : ${paint(guard.level.toUpperCase(), colorCode, color)}`);
    for (const r of guard.reasons) {
      lines.push(`    - [BLOCK] ${sanitizeIpsInText(r, mask)}`);
    }
    for (const w of guard.warnings) {
      lines.push(`    - [WARN]  ${sanitizeIpsInText(w, mask)}`);
    }
  }

  lines.push('');
  lines.push(`  More details: ${reportPageUrl(scan)}`);
  lines.push('  Note: Network/IP signals only; account history and billing are separate.');
  return lines.join('\n');
}

export function formatMarkdownReport(scan, guard, options = {}) {
  const mask = Boolean(options.mask);
  const lang = resolveLang(options);
  const report = scan?.claudeReport || scan?.report;
  const displayIp = maybeMask(
    scan?.splitRouting?.detected ? scan.splitRouting.claudeIp : scan?.targetIp || report?.ip,
    mask,
    lang
  );
  const canonicalUrl = reportPageUrl(scan);
  const isClaudeMode = scan?.mode === 'claude' || scan?.mode === 'hook';

  if (lang === 'en') {
    const flags = collectActiveFlags(report, 'en');
    const rows = [
      '| Dimension | Result |',
      '| :--- | :--- |',
      `| **${scan?.mode === 'ip' ? 'Target IP' : 'Egress IP'}** | \`${displayIp}\` |`,
      `| **Purity Score** | ${escapeMdCell(formatScoreText(report, { lang: 'en', bold: true }))} |`,
      `| **IP Type** | ${escapeMdCell(formatIpTypeText(report, 'en'))} |`,
      ...(report?.ipTypeEvidence
        ? [`| **Type Basis** | ${escapeMdCell(sanitizeIpsInText(report.ipTypeEvidence, mask))} |`]
        : []),
      `| **PTR (rDNS)** | ${escapeMdCell(formatPtrText(report?.ptr, { mask, lang: 'en' }))} |`,
      `| **ASN** | ${escapeMdCell(formatAsnText(report, 'en'))} |`,
      `| **Geo (Primary)** | ${escapeMdCell(formatGeoText(report, 'en'))} |`,
      `| **Native Check** | ${escapeMdCell(formatNativeText(report, 'en'))} |`,
      ...(report?.neighbor?.summary
        ? [`| **Neighbors (/24)** | ${escapeMdCell(sanitizeIpsInText(report.neighbor.summary, mask))} |`]
        : []),
      `| **Risk Flags** | ${escapeMdCell(flags.length > 0 ? flags.join(', ') : 'None')} |`,
    ];

    if (scan?.splitRouting?.detected) {
      rows.push(
        `| **Split Routing** | Detected (default \`${maybeMask(scan.splitRouting.defaultIp, mask, 'en')}\` vs claude \`${maybeMask(scan.splitRouting.claudeIp, mask, 'en')}\`) |`
      );
    }
    if (scan?.traces?.claude) {
      const t = scan.traces.claude;
      rows.push(
        `| **claude.ai Trace** | ${escapeMdCell(t.ok ? `OK (${t.loc || '?'} / ${t.colo || '?'})` : `FAIL (${t.error})`)} |`
      );
    }
    if (scan?.probes?.anthropic) {
      rows.push(
        `| **api.anthropic.com** | ${escapeMdCell(`${scan.probes.anthropic.verdict} (HTTP ${scan.probes.anthropic.status})`)} |`
      );
    }
    if (scan?.probes?.openai) {
      rows.push(
        `| **api.openai.com** | ${escapeMdCell(`${scan.probes.openai.verdict} (HTTP ${scan.probes.openai.status})`)} |`
      );
    }
    if (scan?.probes?.gemini) {
      rows.push(
        `| **Gemini API** | ${escapeMdCell(`${scan.probes.gemini.verdict} (HTTP ${scan.probes.gemini.status})`)} |`
      );
    }
    if (guard) {
      rows.push(`| **Guard Verdict** | **${guard.level.toUpperCase()}** |`);
    }

    const sections = [`### IP Purity & Egress Report (\`${displayIp}\`)`, '', ...rows];

    if (Array.isArray(report?.score?.breakdown) && report.score.breakdown.length > 0) {
      sections.push('', '#### Score Breakdown');
      for (const item of report.score.breakdown) {
        const deltaStr = item.delta === 0 ? '0' : String(item.delta);
        const capStr = typeof item.cap === 'number' ? ` [cap <= ${item.cap}]` : '';
        const srcStr = item.source ? ` (${item.source})` : '';
        sections.push(`- \`${deltaStr}\` ${sanitizeIpsInText(item.label, mask)}${capStr}${srcStr}`);
      }
    }

    const guardNotes = [
      ...(guard?.reasons || []).map((r) => `- **[BLOCK]** ${sanitizeIpsInText(r, mask)}`),
      ...(guard?.warnings || []).map((w) => `- **[WARN]** ${sanitizeIpsInText(w, mask)}`),
    ];
    if (guardNotes.length > 0) {
      sections.push('', '#### Guard Signals', ...guardNotes);
    }

    const linkLabel = isClaudeMode
      ? `[Claude IP & 9-Dimension Risk Check · ipqc.cc/claude](${canonicalUrl})`
      : `[IP Purity Inspector · ipqc.cc](${canonicalUrl})`;

    sections.push(
      '',
      `> Generated by [ipqc-cli](https://github.com/bozhouDev/ipqc-cli) · ${linkLabel} · Network-layer signals only (account & billing state are separate).`
    );
    return sections.join('\n');
  }

  // Default: unified Chinese Markdown card (NodeSeek / linux.do / GitHub Issues friendly)
  const flagsZh = collectActiveFlags(report, 'zh');
  const title = isClaudeMode
    ? `### IPQC 终端出口与 Claude IP 诊断卡（\`${displayIp}\`）`
    : scan?.mode === 'ip'
      ? `### IPQC IP 纯净度评测卡（\`${displayIp}\`）`
      : `### IPQC 终端出口与 IP 纯净度评测卡（\`${displayIp}\`）`;

  const rows = [
    '| 检测维度 | 结果 |',
    '| :--- | :--- |',
    `| **${scan?.mode === 'ip' ? '目标 IP' : '出口 IP'}** | \`${displayIp}\` |`,
    `| **纯净度评分** | ${escapeMdCell(formatScoreText(report, { lang: 'zh', bold: true }))} |`,
    `| **网络类型** | ${escapeMdCell(formatIpTypeText(report, 'zh'))} |`,
    ...(report?.ipTypeEvidence
      ? [`| **判定依据** | ${escapeMdCell(sanitizeIpsInText(report.ipTypeEvidence, mask))} |`]
      : []),
    `| **PTR 反向解析** | ${escapeMdCell(formatPtrText(report?.ptr, { mask, lang: 'zh' }))} |`,
    `| **ASN / 机构** | ${escapeMdCell(formatAsnText(report, 'zh'))} |`,
    `| **归属地** | ${escapeMdCell(formatGeoText(report, 'zh'))} |`,
    `| **原生 / 广播** | ${escapeMdCell(formatNativeText(report, 'zh'))} |`,
    ...(report?.neighbor?.summary
      ? [`| **同网段邻居** | ${escapeMdCell(sanitizeIpsInText(report.neighbor.summary, mask))} |`]
      : []),
    `| **风险信号** | ${escapeMdCell(flagsZh.length > 0 ? flagsZh.join(' · ') : report?.flags?.blacklistSummary || '本次查询名单未见命中')} |`,
  ];

  if (scan?.splitRouting?.detected) {
    rows.push(
      `| **出口分流** | 检测到分流（默认出口 \`${maybeMask(scan.splitRouting.defaultIp, mask, 'zh')}\` ≠ claude.ai 出口 \`${maybeMask(scan.splitRouting.claudeIp, mask, 'zh')}\`） |`
    );
  }
  if (scan?.traces?.claude) {
    const t = scan.traces.claude;
    rows.push(
      `| **claude.ai 边缘** | ${escapeMdCell(t.ok ? `可达（${t.loc || '?'} / ${t.colo || '?'}）` : `异常（${t.error}）`)} |`
    );
  }
  if (scan?.probes?.anthropic) {
    rows.push(`| **api.anthropic.com** | ${escapeMdCell(formatProbeZh(scan.probes.anthropic))} |`);
  }
  if (scan?.probes?.openai) {
    rows.push(`| **api.openai.com** | ${escapeMdCell(formatProbeZh(scan.probes.openai))} |`);
  }
  if (scan?.probes?.gemini) {
    rows.push(`| **Gemini API** | ${escapeMdCell(formatProbeZh(scan.probes.gemini))} |`);
  }
  if (guard) {
    rows.push(`| **守卫结论** | **${formatGuardLevelZh(guard.level)}** |`);
  }

  const sections = [title, '', ...rows];

  if (Array.isArray(report?.score?.breakdown) && report.score.breakdown.length > 0) {
    sections.push('', '#### 扣分与证据明细');
    for (const item of report.score.breakdown) {
      const deltaStr = item.delta === 0 ? '0' : String(item.delta);
      const capStr = typeof item.cap === 'number' ? `（上限 ≤ ${item.cap}）` : '';
      const srcStr = item.source ? ` · ${item.source}` : '';
      sections.push(`- \`${deltaStr}\` ${sanitizeIpsInText(item.label, mask)}${capStr}${srcStr}`);
    }
  }

  const guardNotes = [
    ...(guard?.reasons || []).map((r) => `- **[高危/阻断]** ${sanitizeIpsInText(localizeGuardMessageZh(r), mask)}`),
    ...(guard?.warnings || []).map((w) => `- **[提示]** ${sanitizeIpsInText(localizeGuardMessageZh(w), mask)}`),
  ];
  if (guardNotes.length > 0) {
    sections.push('', '#### 守卫告警明细', ...guardNotes);
  }

  const linkLabel = isClaudeMode
    ? `[Claude IP 检测与 9 维环境排查 · ipqc.cc/claude](${canonicalUrl})`
    : `[IP 纯净度检测 · ipqc.cc](${canonicalUrl})`;

  sections.push(
    '',
    `> 由 [ipqc-cli](https://github.com/bozhouDev/ipqc-cli) 生成 · ${linkLabel} · 仅反映网络与公开 IP 信号（账号历史、支付资料与使用行为另算）`
  );
  return sections.join('\n');
}

export function formatLinkTextReport(result, options = {}) {
  const mask = Boolean(options.mask);
  const lang = resolveLang(options);
  const color = useAnsiColor(options);

  if (!result?.ok) {
    if (lang === 'en') {
      return [
        paint(`ipqc-cli v${CLI_VERSION} — link`, '1;36', color),
        '',
        `  Status : ${paint('FAILED', '1;31', color)}`,
        `  Token  : ${result?.token || '(missing)'}`,
        `  Reason : ${result?.error || 'Unable to pair terminal egress session'}`,
        '',
        '  Refresh token at: https://ipqc.cc/cli',
      ].join('\n');
    }
    return [
      paint(`ipqc-cli v${CLI_VERSION} — 网页 ↔ 终端出口联动`, '1;36', color),
      '',
      `  状态   : ${paint('联动失败', '1;31', color)}`,
      `  令牌   : ${result?.token || '（缺失）'}`,
      `  原因   : ${result?.error || '无法完成终端出口联动对比'}`,
      '',
      '  重新生成令牌: https://ipqc.cc/cli',
    ].join('\n');
  }

  const s = result.session || {};
  const browserIp = maybeMask(s.browserIp, mask, lang);
  const cliIp = maybeMask(s.cliIp, mask, lang);
  const scoreDisplay = formatScoreValue(s.cliScore, null, { lang });

  if (lang === 'en') {
    const verdictText =
      result.sameEgress === true
        ? paint('MATCHED (browser and terminal share the same egress IP)', '1;32', color)
        : result.sameEgress === false
          ? paint('MISMATCH (browser and terminal use different egress IPs)', '1;33', color)
          : paint('LINKED (check web page for live comparison)', '1;36', color);

    return [
      paint(`ipqc-cli v${CLI_VERSION} — link`, '1;36', color),
      '',
      `  Token          : ${result.token}`,
      `  Browser Egress : ${browserIp}${s.browserCountry ? ` (${s.browserCountry})` : ''}`,
      `  Terminal Egress: ${cliIp}${s.cliCountry ? ` (${s.cliCountry})` : ''}`,
      ...(s.cliIpType ? [`  Terminal Type  : ${s.cliIpType}`] : []),
      ...(s.cliAsn ? [`  Terminal ASN   : ${s.cliAsn}`] : []),
      `  Terminal Score : ${scoreDisplay}`,
      `  Comparison     : ${verdictText}`,
      '',
      '  Web comparison : https://ipqc.cc/cli',
      '  Claude check   : https://ipqc.cc/claude',
      '  Note: Compares egress IPs seen by ipqc.cc only; per-domain routing may differ.',
    ].join('\n');
  }

  const verdictText =
    result.sameEgress === true
      ? paint('✓ 出口一致（浏览器与终端访问 ipqc.cc 使用同一个出口 IP）', '1;32', color)
      : result.sameEgress === false
        ? paint('⚠ 两边出口不同（网页与终端访问 ipqc.cc 走了不同出口，请核查终端网络环境变量）', '1;33', color)
        : paint('✓ 已回写终端出口，请切回网页查看实时对比结果', '1;36', color);

  return [
    paint(`ipqc-cli v${CLI_VERSION} — 网页 ↔ 终端出口联动`, '1;36', color),
    '',
    `  联动令牌   : ${result.token}`,
    `  网页出口   : ${browserIp}${s.browserCountry ? `（${s.browserCountry}）` : ''}`,
    `  终端出口   : ${cliIp}${s.cliCountry ? `（${s.cliCountry}）` : ''}`,
    ...(s.cliIpType ? [`  终端类型   : ${s.cliIpType}`] : []),
    ...(s.cliAsn ? [`  终端 ASN   : ${s.cliAsn}`] : []),
    `  终端纯净度 : ${scoreDisplay}`,
    `  对比结论   : ${verdictText}`,
    '',
    '  网页对比页 : https://ipqc.cc/cli',
    '  Claude 专页: https://ipqc.cc/claude',
    '  说明: 本次对比的是浏览器与终端访问 ipqc.cc 时的出口 IP；仅反映网络层信号。',
  ].join('\n');
}

export function formatLinkMarkdownReport(result, options = {}) {
  const mask = Boolean(options.mask);
  const lang = resolveLang(options);
  const s = result?.session || {};
  const browserIp = maybeMask(s.browserIp, mask, lang);
  const cliIp = maybeMask(s.cliIp, mask, lang);
  const scoreDisplay = formatScoreValue(s.cliScore, null, { lang, bold: true });

  if (lang === 'en') {
    const verdict =
      result?.sameEgress === true
        ? '**Matched** (same egress IP)'
        : result?.sameEgress === false
          ? '**Mismatch** (different egress IPs)'
          : result?.ok
            ? '**Linked**'
            : `**Failed** (${result?.error || 'unknown error'})`;

    return [
      '### IPQC Web vs. Terminal Egress Comparison',
      '',
      '| Dimension | Result |',
      '| :--- | :--- |',
      `| **Browser Egress** | \`${browserIp}\`${s.browserCountry ? ` (${escapeMdCell(s.browserCountry)})` : ''} |`,
      `| **Terminal Egress** | \`${cliIp}\`${s.cliCountry ? ` (${escapeMdCell(s.cliCountry)})` : ''} |`,
      ...(s.cliIpType ? [`| **Terminal Type** | ${escapeMdCell(s.cliIpType)} |`] : []),
      ...(s.cliAsn ? [`| **Terminal ASN** | ${escapeMdCell(s.cliAsn)} |`] : []),
      `| **Terminal Score** | ${escapeMdCell(scoreDisplay)} |`,
      `| **Comparison** | ${verdict} |`,
      '',
      '> Generated by [ipqc-cli](https://github.com/bozhouDev/ipqc-cli) · [Web vs. Terminal Egress Check · ipqc.cc/cli](https://ipqc.cc/cli) · [IP Purity Inspector · ipqc.cc](https://ipqc.cc/)',
    ].join('\n');
  }

  const verdict =
    result?.sameEgress === true
      ? '**出口一致**（网页与终端使用同一出口 IP）'
      : result?.sameEgress === false
        ? '**两边 IP 不同**（网页与终端存在出口差异）'
        : result?.ok
          ? '**已回写终端出口**'
          : `**联动失败**（${escapeMdCell(result?.error || '未知错误')}）`;

  return [
    '### IPQC 网页 vs 终端出口联动对比卡',
    '',
    '| 对比维度 | 结果 |',
    '| :--- | :--- |',
    `| **网页出口** | \`${browserIp}\`${s.browserCountry ? `（${escapeMdCell(s.browserCountry)}）` : ''} |`,
    `| **终端出口** | \`${cliIp}\`${s.cliCountry ? `（${escapeMdCell(s.cliCountry)}）` : ''} |`,
    ...(s.cliIpType ? [`| **终端网络类型** | ${escapeMdCell(s.cliIpType)} |`] : []),
    ...(s.cliAsn ? [`| **终端 ASN** | ${escapeMdCell(s.cliAsn)} |`] : []),
    `| **终端纯净度评分** | ${escapeMdCell(scoreDisplay)} |`,
    `| **对比结论** | ${verdict} |`,
    '',
    '> 由 [ipqc-cli](https://github.com/bozhouDev/ipqc-cli) 生成 · [网页 vs 终端出口对比 · ipqc.cc/cli](https://ipqc.cc/cli) · [IP 纯净度检测 · ipqc.cc](https://ipqc.cc/)',
  ].join('\n');
}

export function formatLinkJsonReport(result, options = {}) {
  const mask = Boolean(options.mask);
  const clone = structuredClone(result);
  if (mask && clone?.session) {
    if (clone.session.browserIp) clone.session.browserIp = maskIp(clone.session.browserIp);
    if (clone.session.cliIp) clone.session.cliIp = maskIp(clone.session.cliIp);
  }
  return JSON.stringify(clone, null, 2);
}

function maskReportObject(report) {
  if (!report || typeof report !== 'object') return;
  if (report.ip) report.ip = maskIp(report.ip);
  if (report.ptr?.hostname) {
    report.ptr.hostname = maskPtrHostname(report.ptr.hostname, true);
  }
  if (report.neighbor?.cidr24) {
    report.neighbor.cidr24 = sanitizeIpsInText(report.neighbor.cidr24, true);
  }
  if (report.neighbor?.summary) {
    report.neighbor.summary = sanitizeIpsInText(report.neighbor.summary, true);
  }
}

export function formatJsonReport(scan, guard, options = {}) {
  const mask = Boolean(options.mask);
  const clone = structuredClone(scan);

  if (mask) {
    if (clone.targetIp) clone.targetIp = maskIp(clone.targetIp);
    if (clone.whoami?.ip) clone.whoami.ip = maskIp(clone.whoami.ip);
    maskReportObject(clone.report);
    maskReportObject(clone.claudeReport);
    if (clone.splitRouting) {
      if (clone.splitRouting.defaultIp) clone.splitRouting.defaultIp = maskIp(clone.splitRouting.defaultIp);
      if (clone.splitRouting.claudeIp) clone.splitRouting.claudeIp = maskIp(clone.splitRouting.claudeIp);
    }
    for (const trace of Object.values(clone.traces || {})) {
      if (trace?.ip) trace.ip = maskIp(trace.ip);
      if (trace?.fields?.ip) trace.fields.ip = maskIp(trace.fields.ip);
    }
  }

  return JSON.stringify({ ...clone, guard }, null, 2);
}
