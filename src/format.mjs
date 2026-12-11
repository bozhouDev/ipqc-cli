import net from 'node:net';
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
const CJK_RE = /[\u4e00-\u9fff]/;

const DOCTOR_GROUPS = [
  {
    key: 'exit',
    titleZh: 'A. 出口与深层证据',
    titleEn: 'A. Exit & Deep Evidence',
  },
  {
    key: 'routing',
    titleZh: 'B. 终端分流与双栈路由',
    titleEn: 'B. Terminal Routing & Dual-Stack',
  },
  {
    key: 'env',
    titleZh: 'C. 本地环境变量与时钟',
    titleEn: 'C. Local Environment & Clock',
  },
  {
    key: 'service',
    titleZh: 'D. 接口连通、状态与网页联动',
    titleEn: 'D. API, Service Status & Web Pairing',
  },
];

let enRegionDisplayNames;

function hasCjk(text) {
  return typeof text === 'string' && CJK_RE.test(text);
}

function countryCodeToEnName(code) {
  if (!code || typeof code !== 'string') return null;
  const upper = code.trim().toUpperCase();
  if (!upper || upper === 'XX' || upper === 'ZZ' || upper === 'T1') return null;
  if (upper === 'UK') return 'United Kingdom';
  if (upper === 'EU') return 'European Union';
  if (/^[A-Z]{2}$/.test(upper)) {
    if (enRegionDisplayNames === undefined) {
      try {
        enRegionDisplayNames = new Intl.DisplayNames(['en'], { type: 'region' });
      } catch {
        enRegionDisplayNames = null;
      }
    }
    if (enRegionDisplayNames) {
      try {
        const resolved = enRegionDisplayNames.of(upper);
        if (resolved && resolved.toUpperCase() !== upper && !hasCjk(resolved)) {
          return resolved;
        }
      } catch {
        // Fallback to ISO country code below.
      }
    }
  }
  return upper;
}

export function maskIp(ip) {
  if (!ip || typeof ip !== 'string') return 'unknown';
  const trimmed = ip.trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(trimmed)) {
    const parts = trimmed.split('.');
    return `${parts[0]}.${parts[1]}.x.x`;
  }
  if (trimmed.includes(':')) {
    if (trimmed.startsWith('::')) {
      return '::xxxx';
    }
    const segments = trimmed.split(':').filter((s, i) => !(i > 1 && s === ''));
    const prefix = segments.slice(0, 2).join(':').replace(/:+$/, '');
    if (!prefix) return '::xxxx';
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
  let out = text.replace(/\b(\d{1,3}(?:\.\d{1,3}){3})(\/\d{1,2})?\b/g, (match, addr, prefix) => {
    if (net.isIP(addr) !== 4) return match;
    if (addr === '127.0.0.1') return match;
    const masked = maskIp(addr);
    return prefix ? `${masked}${prefix}` : masked;
  });
  out = out.replace(
    /(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(\/\d{1,3})?(?![0-9a-fA-F:])/g,
    (match, prefix) => {
      const bare = prefix ? match.slice(0, -prefix.length) : match;
      if (net.isIP(bare) !== 6) return match;
      if (bare === '::1') return match;
      const masked = maskIp(bare);
      return prefix ? `${masked}${prefix}` : masked;
    }
  );
  return out;
}

function collectKnownPtrHostnames(scan) {
  const hosts = new Set();
  const candidates = [
    scan?.report?.ptr?.hostname,
    scan?.claudeReport?.ptr?.hostname,
    scan?.deep?.ipv6Report?.ptr?.hostname,
  ];
  for (const h of candidates) {
    if (typeof h === 'string' && h.trim() && net.isIP(h.trim()) === 0) {
      hosts.add(h.trim());
    }
  }
  return [...hosts].sort((a, b) => b.length - a.length);
}

function sanitizeText(text, knownHostnames, mask) {
  if (!text || typeof text !== 'string') return text || '';
  if (!mask) return text;
  let out = text;
  for (const host of knownHostnames) {
    if (out.includes(host)) {
      out = out.split(host).join(maskPtrHostname(host, true));
    }
  }
  return sanitizeIpsInText(out, true);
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

function translateScoreLabelEn(grade, rawLabel) {
  switch (grade) {
    case 'extremely_clean':
      return 'Extremely Clean';
    case 'clean':
      return 'Clean';
    case 'moderate':
      return 'Moderate';
    case 'mild_risk':
      return 'Elevated Noise';
    case 'risky':
      return 'High Risk';
    case 'high_risk':
      return 'Critical Risk';
    case 'insufficient':
      return 'Insufficient Evidence';
    default:
      break;
  }

  const labelMap = {
    '极度纯净': 'Extremely Clean',
    '纯净': 'Clean',
    '中性': 'Moderate',
    '偏杂': 'Elevated Noise',
    '风险偏高': 'High Risk',
    '极高风险': 'Critical Risk',
    '证据不足': 'Insufficient Evidence',
    '一般': 'Moderate',
    '有风险': 'Elevated Noise',
    '高风险': 'High Risk',
  };
  if (rawLabel && labelMap[rawLabel]) return labelMap[rawLabel];
  if (rawLabel && !hasCjk(rawLabel)) return rawLabel;
  return null;
}

function translateIpTypeLabelEn(ipType, rawLabelZh) {
  const raw = typeof rawLabelZh === 'string' ? rawLabelZh.trim() : '';
  const rawMap = {
    '骨干网': 'Tier-1 / Backbone Transit',
    '骨干网 · 非家宽': 'Tier-1 / Backbone Transit',
    '运营商网络 · 疑似转租': 'ISP Network (Suspected Sublease)',
    'ISP 代理段': 'ISP Proxy Range',
    '运营商网络 · 未确认家宽': 'Unverified ISP Network',
    '住宅家宽': 'Verified Residential ISP',
    '移动蜂窝': 'Mobile Carrier (CGNAT)',
    '数据中心/机房': 'Datacenter / Hosting',
    '商业宽带': 'Business Broadband',
    '教育机构': 'Education Network',
    '政府机构': 'Government Network',
    '未知类型': 'Unknown Network Type',
  };
  if (raw && rawMap[raw]) return rawMap[raw];
  if (raw && !hasCjk(raw)) return raw;

  switch (ipType) {
    case 'residential':
      return 'Verified Residential ISP';
    case 'isp_unverified':
      return 'Unverified ISP Network';
    case 'mobile':
      return 'Mobile Carrier (CGNAT)';
    case 'datacenter':
      return 'Datacenter / Hosting';
    case 'business':
      return 'Business Broadband';
    case 'education':
      return 'Education Network';
    case 'government':
      return 'Government Network';
    case 'backbone_transit':
      return 'Tier-1 / Backbone Transit';
    default:
      return 'Unknown Network Type';
  }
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
  const { value, label, grade } = report.score;
  const resolvedLabel = lang === 'en' ? translateScoreLabelEn(grade, label) : label;
  return formatScoreValue(value, resolvedLabel, options);
}

function formatAsnText(report, lang = 'zh') {
  if (!report?.asn?.asn) return lang === 'en' ? 'Unknown' : '未知';
  const rawOrg = report.asn.org;
  const safeOrg = lang === 'en' && hasCjk(rawOrg) ? '' : rawOrg;
  const org = safeOrg ? ` ${safeOrg}` : '';
  return `AS${report.asn.asn}${org}`;
}

function formatGeoText(report, lang = 'zh') {
  const primary = report?.geo?.primary;
  if (!primary) return lang === 'en' ? 'Unknown' : '未知';

  if (lang === 'en') {
    const enCountry =
      primary.countryName && !hasCjk(primary.countryName)
        ? primary.countryName
        : countryCodeToEnName(primary.countryCode);
    const city = primary.city && !hasCjk(primary.city) ? primary.city : null;
    const parts = [primary.countryCode];
    if (enCountry && enCountry !== primary.countryCode) parts.push(enCountry);
    if (city) parts.push(city);
    const filtered = parts.filter(Boolean);
    return filtered.length > 0 ? filtered.join(' · ') : 'Unknown';
  }

  const parts = [primary.countryName || primary.countryCode, primary.city].filter(Boolean);
  if (parts.length === 0) return '未知';
  return parts.join(' · ');
}

function formatIpTypeText(report, lang = 'zh') {
  if (!report) return lang === 'en' ? 'Unknown' : '未知类型';
  if (lang === 'en') {
    const base = translateIpTypeLabelEn(report.ipType, report.ipTypeLabel);
    const cp = report.flags?.cloudProvider;
    if (cp && !hasCjk(cp) && !base.includes(cp)) {
      return `${base} (${cp})`;
    }
    return base;
  }
  const base = report.ipTypeLabel || report.ipType || '未知类型';
  if (report.flags?.cloudProvider && !base.includes(report.flags.cloudProvider)) {
    return `${base}（${report.flags.cloudProvider}）`;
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
  if (!nc?.label && !nc?.status) return lang === 'en' ? 'N/A' : '无法判定';
  if (lang === 'en') {
    const labelMap = {
      '原生': 'Native',
      '疑似原生': 'Likely Native',
      '广播 IP': 'Broadcast',
      '广播': 'Broadcast',
      '无法判定': 'N/A',
    };
    const statusMap = {
      native: 'Native',
      likely_native: 'Likely Native',
      broadcast: 'Broadcast',
      unknown: 'N/A',
    };
    const label =
      (nc.label && labelMap[nc.label]) ||
      (nc.label && !hasCjk(nc.label) ? nc.label : null) ||
      (nc.status && statusMap[nc.status]) ||
      'N/A';
    if (nc.registeredCountry && nc.locatedCountry) {
      return `${label} (RIR ${nc.registeredCountry} / Geo ${nc.locatedCountry})`;
    }
    return label;
  }
  if (!nc?.label) return '无法判定';
  if (nc.registeredCountry && nc.locatedCountry) {
    return `${nc.label}（登记 ${nc.registeredCountry} / 定位 ${nc.locatedCountry}）`;
  }
  return nc.label;
}

function formatTypeEvidenceText(report, lang, knownHostnames, mask) {
  const raw = report?.ipTypeEvidence;
  if (!raw) return null;
  if (lang === 'en' && hasCjk(raw)) {
    return `${formatAsnText(report, 'en')} · ${formatIpTypeText(report, 'en')}`;
  }
  return sanitizeText(raw, knownHostnames, mask);
}

function formatNeighborSummaryText(report, lang, knownHostnames, mask) {
  const nb = report?.neighbor;
  if (!nb?.summary) return null;
  if (lang === 'en' && hasCjk(nb.summary)) {
    const cidr = nb.cidr24 ? sanitizeIpsInText(nb.cidr24, mask) : '/24';
    if (typeof nb.flaggedCount === 'number') {
      return nb.flaggedCount === 0
        ? `No blacklist-flagged neighbors in ${cidr}`
        : `${nb.flaggedCount} blacklist-flagged neighbor(s) in ${cidr}`;
    }
    return `Neighbor summary for ${cidr}`;
  }
  return sanitizeText(nb.summary, knownHostnames, mask);
}

function formatBreakdownItemEn(item, report) {
  const BREAKDOWN_ID_LABELS = {
    bogon: 'Private or Reserved IP Range',
    insufficient_evidence: 'Insufficient Independent Signal Sources',
    all_clear: 'All Clear — No Negative Risk Signals',
    apple_private_relay: 'Apple iCloud Private Relay',
    tor_exit: 'Tor Anonymous Exit Node',
    ipsum_extreme: 'IPsum Multi-Source Blacklist',
    ipsum_critical: 'IPsum Multi-Source Blacklist',
    ipsum_high: 'IPsum Multi-Source Blacklist',
    ipsum_low: 'IPsum Blacklist Hit',
    spamhaus_drop: 'Spamhaus DROP Malicious Prefix',
    spamhaus_asndrop: 'Spamhaus ASN-DROP Malicious AS',
    bitwire_outbound: 'Bitwire Outbound Abuse Blocklist',
    bitwire_inbound: 'Bitwire Inbound Scanner Log',
    blocklist_de: 'Blocklist.de Live Attack Source',
    realtime_dnsbl_mobile_dronebl_notice: 'Mobile CGNAT Shared Exit Notice (0 penalty)',
    realtime_dnsbl_residential_notice: 'Single Mail-Policy DNSBL Notice (0 penalty)',
    realtime_dnsbl_policy_notice: 'Dynamic / Policy DNSBL Notice (0 penalty)',
    realtime_dnsbl: 'Real-Time DNSBL Blocklist Hit',
    external_abuser: 'External Abuse Intelligence Flag',
    cloudflare_warp: 'Cloudflare WARP Shared Tunnel Exit',
    vpn_confirmed: 'Commercial VPN Exit',
    vpn_backbone_asn: 'High-Frequency VPN Hosting ASN',
    proxy_confirmed: 'Confirmed Proxy / Open Proxy Node',
    datacenter_type: 'Datacenter / Cloud Hosting',
    high_turnover_vps: 'High-Turnover Public VPS Range',
    subleased_hosting: 'Subleased ISP-to-Hosting Subnet',
    mobile_cgnat: 'Mobile Carrier Network (CGNAT)',
    backbone_transit: 'Tier-1 / Wholesale Backbone Transit',
    isp_unverified: 'Unverified ISP Network',
    org_network: 'Organizational Network',
    neighbor_catastrophic: '/24 Subnet Neighbor Pollution',
    neighbor_heavy: '/24 Subnet Neighbor Pollution',
    neighbor_high: '/24 Subnet Neighbor Pollution',
    neighbor_elevated: '/24 Subnet Neighbor Pollution',
    neighbor_minor_dc: '/24 Subnet Neighbor Pollution',
    asn_pollution_very_high: 'ASN Abuse Density',
    asn_pollution_high: 'ASN Abuse Density',
    asn_pollution_elevated: 'ASN Abuse Density',
    asn_high_bot_traffic: 'Elevated ASN Bot Traffic',
    broadcast_ip: 'Cross-Region Broadcast IP',
    geo_country_split: 'Multi-Database Country Discrepancy',
  };

  let label = item.label || '';
  if (hasCjk(label)) {
    const base = BREAKDOWN_ID_LABELS[item.id];
    if (base) {
      const cp = report?.flags?.cloudProvider;
      label =
        item.id === 'datacenter_type' && cp && !hasCjk(cp)
          ? `${base} (${cp})`
          : base;
    } else if (item.id) {
      label = String(item.id).replace(/_/g, ' ');
    } else {
      label = 'Network & Reputation Adjustment';
    }
  }

  let source = item.source || '';
  if (hasCjk(source)) {
    if (source.includes('DNSBL')) source = 'Cloudflare DoH + Unbound DNSBL';
    else if (source.includes('RDAP')) source = 'RDAP + PTR';
    else if (source.includes('RIR')) source = '5-RIR Delegated Registries';
    else if (source.includes('Cloudflare Radar')) source = 'Cloudflare Radar';
    else if (source.includes('云') || source.includes('机房')) source = 'Offline Cloud/DC DB';
    else source = 'IPQC Rulebook';
  }

  return { label, source };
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
  if (f.isVpn) active.push(`VPN${f.vpnProvider && !hasCjk(f.vpnProvider) ? `(${f.vpnProvider})` : ''}`);
  if (f.isProxy) active.push('Proxy');
  if (f.isRelay) active.push('Relay');
  if (f.isAbuser) active.push('Abuser');
  if (f.isDatacenter) active.push(`Datacenter${f.cloudProvider && !hasCjk(f.cloudProvider) ? `(${f.cloudProvider})` : ''}`);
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

export function reportPageUrl(scan, options = {}) {
  const lang = options?.lang === 'en' ? 'en' : 'zh';
  if (scan?.mode === 'claude' || scan?.mode === 'doctor' || scan?.mode === 'hook') {
    return lang === 'en' ? 'https://ipqc.cc/en/claude' : 'https://ipqc.cc/claude';
  }
  if (scan?.mode === 'link') {
    return 'https://ipqc.cc/cli';
  }
  return lang === 'en' ? 'https://ipqc.cc/en' : 'https://ipqc.cc/';
}

function formatProbeZh(probe) {
  if (!probe) return '—';
  if (probe.verdict === 'reachable') return `可达（HTTP ${probe.status}）`;
  if (probe.verdict === 'blocked_403') return '被拒绝（HTTP 403）';
  if (probe.verdict === 'rate_limited') return '触发限频（HTTP 429）';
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
  if (msg === 'Custom ANTHROPIC_BASE_URL set; API traffic routes via non-official endpoint') {
    return '检测到非官方 ANTHROPIC_BASE_URL，API 请求正发往自定义端点';
  }
  if (msg === 'NO_PROXY misses localhost/127.0.0.1 (OAuth loopback callbacks may route via proxy)') {
    return 'NO_PROXY 缺少 localhost / 127.0.0.1，OAuth 本地回环回调可能走代理失败';
  }
  if (msg === 'Anthropic domain parity warning: endpoints resolved via differing exits or partial failure') {
    return 'Anthropic 四域探测出现不同出口或部分端点失败';
  }
  if (msg === 'Env-only proxy or routing split detected: direct baseline differs from API exit') {
    return '直连基线与 API 出口不一致（仅环境变量代理或分流生效）';
  }
  if (msg === 'Terminal IPv6 egress differs in country or carries risk signals') {
    return '终端 IPv6 出口跨地区或命中风险信号';
  }
  if (msg === 'System clock skew exceeds 120s relative to server time') {
    return '系统时钟与服务端时间偏差超过 120 秒';
  }
  return msg;
}

function doctorSymbol(status, color) {
  switch (status) {
    case 'pass':
      return paint('✓', '1;32', color);
    case 'warn':
      return paint('⚠', '1;33', color);
    case 'fail':
      return paint('✗', '1;31', color);
    case 'info':
    default:
      return paint('ℹ', '36', color);
  }
}

function renderDoctorChecklistText(doctor, knownHostnames, mask, lang, color) {
  const items = Array.isArray(doctor?.items) ? doctor.items : [];
  if (items.length === 0) return [];

  const total = doctor.totalChecks ?? items.length;
  const measured = doctor.measuredCount ?? items.length;
  const issues = doctor.issueCount ?? items.filter((i) => i.status === 'warn' || i.status === 'fail').length;

  const lines = [''];
  const title =
    lang === 'en'
      ? `  Claude Code 12-Item Terminal Checkup (Measured ${measured}/${total} · Issues ${issues})`
      : `  Claude Code 终端 12 项体检清单（已测 ${measured}/${total} · 异常 ${issues}）`;
  lines.push(paint(title, '1;36', color));

  const grouped = new Map();
  for (const item of items) {
    const key = item.group || 'service';
    if (!grouped.has(key)) grouped.set(key, []);
    grouped.get(key).push(item);
  }

  for (const grp of DOCTOR_GROUPS) {
    const groupItems = grouped.get(grp.key);
    if (!groupItems || groupItems.length === 0) continue;

    lines.push('');
    lines.push(paint(`  ${lang === 'en' ? grp.titleEn : grp.titleZh}`, '1', color));
    for (const item of groupItems) {
      const sym = doctorSymbol(item.status, color);
      const label =
        lang === 'en'
          ? item.labelEn || item.labelZh || item.id
          : item.labelZh || item.labelEn || item.id;
      const rawValue =
        lang === 'en' ? item.valueEn || item.valueZh || '' : item.valueZh || item.valueEn || '';
      const rawDetail =
        lang === 'en' ? item.detailEn || item.detailZh || '' : item.detailZh || item.detailEn || '';

      const safeValue = sanitizeText(rawValue, knownHostnames, mask);
      const safeDetail = sanitizeText(rawDetail, knownHostnames, mask);
      lines.push(`    ${sym} ${label}: ${safeValue}`);

      const showDetail =
        Boolean(safeDetail) &&
        (item.status === 'warn' || item.status === 'fail' || item.status === 'info');
      if (showDetail) {
        lines.push(paint(`      ${safeDetail}`, '2', color));
      }
    }
  }

  return lines;
}

export function formatHookLine(scan, guard, options = {}) {
  const mask = Boolean(options.mask);
  const lang = resolveLang(options);
  const knownHostnames = collectKnownPtrHostnames(scan);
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
  const primaryLine = `[ipqc] ${displayIp} (${asnShort}, ${country}) | score ${score} | ${claudePart} | ${apiPart}${splitPart} | guard: ${verdict}${cachePart} | ${reportPageUrl(scan, { lang })}`;

  const details = [...(guard?.reasons || []), ...(guard?.warnings || [])].map((d) =>
    sanitizeText(d, knownHostnames, mask)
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
  const knownHostnames = collectKnownPtrHostnames(scan);
  const report = scan?.report;
  const claudeReport = scan?.claudeReport;
  const activeReport = claudeReport || report;
  const hasDoctor = Array.isArray(scan?.doctor?.items) && scan.doctor.items.length > 0;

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
    const evidenceText = formatTypeEvidenceText(report, lang, knownHostnames, mask);
    if (evidenceText) {
      lines.push(`  Type Basis  : ${evidenceText}`);
    }
    if (report.ptr) {
      lines.push(`  PTR (rDNS)  : ${formatPtrText(report.ptr, { mask, lang })}`);
    }
    lines.push(`  ASN         : ${formatAsnText(report, lang)}`);
    lines.push(`  Geo         : ${formatGeoText(report, lang)}`);
    if (report.nativeCheck?.label || report.nativeCheck?.status) {
      lines.push(`  Native Check: ${formatNativeText(report, lang)}`);
    }
    const neighborText = formatNeighborSummaryText(report, lang, knownHostnames, mask);
    if (neighborText) {
      lines.push(`  Neighbors   : ${neighborText}`);
    }
    if (!hasDoctor && Array.isArray(report.score?.breakdown) && report.score.breakdown.length > 0) {
      lines.push('');
      lines.push(paint('  Score Breakdown', '1', color));
      for (const item of report.score.breakdown) {
        const deltaStr = item.delta === 0 ? '  0' : String(item.delta).padStart(3);
        const capStr = typeof item.cap === 'number' ? ` [cap <= ${item.cap}]` : '';
        const localized = lang === 'en' ? formatBreakdownItemEn(item, report) : item;
        const srcStr = localized.source ? ` (${localized.source})` : '';
        lines.push(`    ${deltaStr}  ${sanitizeText(localized.label, knownHostnames, mask)}${capStr}${srcStr}`);
      }
    }
  } else if (scan?.reportError) {
    const errDisplay =
      lang === 'en' && hasCjk(scan.reportError) ? 'unavailable' : sanitizeText(scan.reportError, knownHostnames, mask);
    lines.push(`  ipqc.cc API : unavailable (${errDisplay})`);
  }

  if (scan?.splitRouting?.detected) {
    lines.push('');
    lines.push(paint('  [!] Split-Routing Detected', '1;33', color));
    lines.push(`      Default Egress : ${maybeMask(scan.splitRouting.defaultIp, mask, 'en')}`);
    lines.push(`      claude.ai Edge : ${maybeMask(scan.splitRouting.claudeIp, mask, 'en')}`);
    if (claudeReport) {
      lines.push(
        `      Claude IP Score: ${formatScoreText(claudeReport, { lang })} (${formatAsnText(claudeReport, lang)})`
      );
    }
  }

  const activeFlags = collectActiveFlags(activeReport, lang === 'en' ? 'en' : 'en');
  lines.push('');
  lines.push(`  Risk Flags  : ${activeFlags.length > 0 ? activeFlags.join(', ') : 'None'}`);

  if (hasDoctor) {
    lines.push(...renderDoctorChecklistText(scan.doctor, knownHostnames, mask, lang, color));
  } else {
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
  }

  if (guard) {
    lines.push('');
    const colorCode = guard.level === 'block' ? '1;31' : guard.level === 'pass' ? '1;32' : '1;33';
    lines.push(`  Guard       : ${paint(guard.level.toUpperCase(), colorCode, color)}`);
    for (const r of guard.reasons) {
      lines.push(`    - [BLOCK] ${sanitizeText(r, knownHostnames, mask)}`);
    }
    for (const w of guard.warnings) {
      lines.push(`    - [WARN]  ${sanitizeText(w, knownHostnames, mask)}`);
    }
  }

  lines.push('');
  lines.push(`  More details: ${reportPageUrl(scan, { lang })}`);
  lines.push('  Note: Network/IP signals only; account history and billing are separate.');
  return lines.join('\n');
}

export function formatMarkdownReport(scan, guard, options = {}) {
  const mask = Boolean(options.mask);
  const lang = resolveLang(options);
  const knownHostnames = collectKnownPtrHostnames(scan);
  const report = scan?.claudeReport || scan?.report;
  const displayIp = maybeMask(
    scan?.splitRouting?.detected ? scan.splitRouting.claudeIp : scan?.targetIp || report?.ip,
    mask,
    lang
  );
  const canonicalUrl = reportPageUrl(scan, { lang });
  const isClaudeMode = scan?.mode === 'claude' || scan?.mode === 'doctor' || scan?.mode === 'hook';

  if (lang === 'en') {
    const flags = collectActiveFlags(report, 'en');
    const evidenceText = formatTypeEvidenceText(report, 'en', knownHostnames, mask);
    const neighborText = formatNeighborSummaryText(report, 'en', knownHostnames, mask);
    const rows = [
      '| Dimension | Result |',
      '| :--- | :--- |',
      `| **${scan?.mode === 'ip' ? 'Target IP' : 'Egress IP'}** | \`${displayIp}\` |`,
      `| **Purity Score** | ${escapeMdCell(formatScoreText(report, { lang: 'en', bold: true }))} |`,
      `| **IP Type** | ${escapeMdCell(formatIpTypeText(report, 'en'))} |`,
      ...(evidenceText ? [`| **Type Basis** | ${escapeMdCell(evidenceText)} |`] : []),
      `| **PTR (rDNS)** | ${escapeMdCell(formatPtrText(report?.ptr, { mask, lang: 'en' }))} |`,
      `| **ASN** | ${escapeMdCell(formatAsnText(report, 'en'))} |`,
      `| **Geo (Primary)** | ${escapeMdCell(formatGeoText(report, 'en'))} |`,
      `| **Native Check** | ${escapeMdCell(formatNativeText(report, 'en'))} |`,
      ...(neighborText ? [`| **Neighbors (/24)** | ${escapeMdCell(neighborText)} |`] : []),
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

    if (Array.isArray(scan?.doctor?.items) && scan.doctor.items.length > 0) {
      const total = scan.doctor.totalChecks ?? scan.doctor.items.length;
      const measured = scan.doctor.measuredCount ?? scan.doctor.items.length;
      const issues = scan.doctor.issueCount ?? 0;
      sections.push(
        '',
        `#### Claude Code 12-Item Terminal Checkup (${measured}/${total} Measured · ${issues} Issues)`,
        '',
        '| Status | Check | Result |',
        '| :--- | :--- | :--- |'
      );
      for (const item of scan.doctor.items) {
        const pill = `\`${String(item.status || 'info').toUpperCase()}\``;
        const label = escapeMdCell(item.labelEn || item.labelZh || item.id);
        const value = escapeMdCell(
          sanitizeText(item.valueEn || item.valueZh || '', knownHostnames, mask)
        );
        sections.push(`| ${pill} | **${label}** | ${value} |`);
      }
    }

    if (Array.isArray(report?.score?.breakdown) && report.score.breakdown.length > 0) {
      sections.push('', '#### Score Breakdown');
      for (const item of report.score.breakdown) {
        const deltaStr = item.delta === 0 ? '0' : String(item.delta);
        const capStr = typeof item.cap === 'number' ? ` [cap <= ${item.cap}]` : '';
        const localized = formatBreakdownItemEn(item, report);
        const srcStr = localized.source ? ` (${localized.source})` : '';
        sections.push(
          `- \`${deltaStr}\` ${sanitizeText(localized.label, knownHostnames, mask)}${capStr}${srcStr}`
        );
      }
    }

    const guardNotes = [
      ...(guard?.reasons || []).map((r) => `- **[BLOCK]** ${sanitizeText(r, knownHostnames, mask)}`),
      ...(guard?.warnings || []).map((w) => `- **[WARN]** ${sanitizeText(w, knownHostnames, mask)}`),
    ];
    if (guardNotes.length > 0) {
      sections.push('', '#### Guard Signals', ...guardNotes);
    }

    const linkLabel = isClaudeMode
      ? `[Claude IP & Terminal Checkup · ipqc.cc/en/claude](${canonicalUrl})`
      : `[IP Purity Inspector · ipqc.cc/en](${canonicalUrl})`;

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
      ? [`| **判定依据** | ${escapeMdCell(sanitizeText(report.ipTypeEvidence, knownHostnames, mask))} |`]
      : []),
    `| **PTR 反向解析** | ${escapeMdCell(formatPtrText(report?.ptr, { mask, lang: 'zh' }))} |`,
    `| **ASN / 机构** | ${escapeMdCell(formatAsnText(report, 'zh'))} |`,
    `| **归属地** | ${escapeMdCell(formatGeoText(report, 'zh'))} |`,
    `| **原生 / 广播** | ${escapeMdCell(formatNativeText(report, 'zh'))} |`,
    ...(report?.neighbor?.summary
      ? [`| **同网段邻居** | ${escapeMdCell(sanitizeText(report.neighbor.summary, knownHostnames, mask))} |`]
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

  if (Array.isArray(scan?.doctor?.items) && scan.doctor.items.length > 0) {
    const total = scan.doctor.totalChecks ?? scan.doctor.items.length;
    const measured = scan.doctor.measuredCount ?? scan.doctor.items.length;
    const issues = scan.doctor.issueCount ?? 0;
    sections.push(
      '',
      `#### Claude Code 终端 12 项环境体检（已测 ${measured}/${total} · 异常 ${issues}）`,
      '',
      '| 状态 | 检查项 | 结果 |',
      '| :--- | :--- | :--- |'
    );
    for (const item of scan.doctor.items) {
      const pill = `\`${String(item.status || 'info').toUpperCase()}\``;
      const label = escapeMdCell(item.labelZh || item.labelEn || item.id);
      const value = escapeMdCell(
        sanitizeText(item.valueZh || item.valueEn || '', knownHostnames, mask)
      );
      sections.push(`| ${pill} | **${label}** | ${value} |`);
    }
  }

  if (Array.isArray(report?.score?.breakdown) && report.score.breakdown.length > 0) {
    sections.push('', '#### 扣分与证据明细');
    for (const item of report.score.breakdown) {
      const deltaStr = item.delta === 0 ? '0' : String(item.delta);
      const capStr = typeof item.cap === 'number' ? `（上限 ≤ ${item.cap}）` : '';
      const srcStr = item.source ? ` · ${item.source}` : '';
      sections.push(`- \`${deltaStr}\` ${sanitizeText(item.label, knownHostnames, mask)}${capStr}${srcStr}`);
    }
  }

  const guardNotes = [
    ...(guard?.reasons || []).map((r) => `- **[高危/阻断]** ${sanitizeText(localizeGuardMessageZh(r), knownHostnames, mask)}`),
    ...(guard?.warnings || []).map((w) => `- **[提示]** ${sanitizeText(localizeGuardMessageZh(w), knownHostnames, mask)}`),
  ];
  if (guardNotes.length > 0) {
    sections.push('', '#### 守卫告警明细', ...guardNotes);
  }

  const linkLabel = isClaudeMode
    ? `[Claude IP 检测与终端环境体检 · ipqc.cc/claude](${canonicalUrl})`
    : `[IP 纯净度检测 · ipqc.cc](${canonicalUrl})`;

  sections.push(
    '',
    `> 由 [ipqc-cli](https://github.com/bozhouDev/ipqc-cli) 生成 · ${linkLabel} · 仅反映网络与公开 IP 信号（账号历史、支付资料与使用行为另算）`
  );
  return sections.join('\n');
}

function formatLinkCountry(rawName, countryCode, lang) {
  if (lang === 'en') {
    const byCode = countryCodeToEnName(countryCode);
    if (byCode) return byCode;
    if (rawName && !hasCjk(rawName)) return rawName;
    return null;
  }
  return rawName || countryCode || null;
}

function formatLinkCliType(rawType, lang) {
  if (!rawType) return null;
  if (lang === 'en' && hasCjk(rawType)) {
    return translateIpTypeLabelEn(null, rawType);
  }
  return rawType;
}

function formatLinkErrorEn(result) {
  if (!result?.error || !hasCjk(result.error)) {
    return result?.error || 'Unable to pair terminal egress session';
  }
  if (result.status === 'expired') {
    return 'Link token does not exist or has expired (2-minute TTL); refresh at https://ipqc.cc/cli';
  }
  if (result.status === 'invalid_token') {
    return 'Invalid link token (expected 6-16 alphanumeric characters); copy from https://ipqc.cc/cli';
  }
  if (result.status === 'timeout') {
    return 'Timed out while pairing terminal egress; check network and retry';
  }
  if (result.status === 'waiting') {
    return 'Terminal egress not matched yet; retry or refresh token at https://ipqc.cc/cli';
  }
  return 'Unable to pair terminal egress session';
}

function sanitizeEnvNameList(rawNames) {
  if (!Array.isArray(rawNames)) return [];
  const clean = [];
  for (const entry of rawNames) {
    if (typeof entry !== 'string') continue;
    const head = entry.split('=')[0].trim();
    if (head && /^[A-Za-z0-9_]+$/.test(head)) {
      clean.push(head);
    }
  }
  return clean;
}

function formatCliDeepDisplay(deep, s, mask, lang) {
  if (!deep || typeof deep !== 'object') return null;

  const anthropicLocColo = [deep.anthropicLoc, deep.anthropicColo].filter(Boolean).join(' / ');
  const anthropicDisplay = deep.anthropicIp
    ? `${maybeMask(deep.anthropicIp, mask, lang)}${anthropicLocColo ? ` (${anthropicLocColo})` : ''}`
    : lang === 'en'
      ? 'Unavailable'
      : '未测出';

  const compareExitIp = deep.anthropicIp || s?.cliIp || null;
  const npCountry = formatLinkCountry(deep.noproxyCountryName, deep.noproxyCountryCode, lang);
  let noproxyDisplay;
  if (deep.noproxyIp) {
    const maskedNp = maybeMask(deep.noproxyIp, mask, lang);
    const countrySuffix = npCountry
      ? lang === 'en'
        ? ` (${npCountry})`
        : `（${npCountry}）`
      : '';
    if (compareExitIp && deep.noproxyIp === compareExitIp) {
      noproxyDisplay =
        lang === 'en'
          ? `${maskedNp}${countrySuffix} — TUN / matches API exit`
          : `${maskedNp}${countrySuffix}（与 API 出口一致 / TUN 接管）`;
    } else if (compareExitIp && deep.noproxyIp !== compareExitIp) {
      noproxyDisplay =
        lang === 'en'
          ? `${maskedNp}${countrySuffix} — env-only proxy (differs from API exit)`
          : `${maskedNp}${countrySuffix}（≠ API 出口 / 仅环境变量代理）`;
    } else {
      noproxyDisplay = `${maskedNp}${countrySuffix}`;
    }
  } else {
    noproxyDisplay = lang === 'en' ? 'Unavailable / skipped' : '未上报或不可达';
  }

  const ipv6Display = deep.cliIpv6
    ? maybeMask(deep.cliIpv6, mask, lang)
    : lang === 'en'
      ? 'None (IPv4-only)'
      : '无公网 IPv6';

  const envNames = sanitizeEnvNameList(deep.proxyEnvNames);
  const envDisplay =
    envNames.length > 0 ? envNames.join(', ') : lang === 'en' ? 'None' : '未设置';

  const noProxyDisplay =
    deep.noProxyHasLocalhost === true
      ? lang === 'en'
        ? 'Includes localhost / 127.0.0.1'
        : '已豁免 localhost / 127.0.0.1'
      : deep.noProxyHasLocalhost === false
        ? lang === 'en'
          ? 'Missing localhost / 127.0.0.1 (OAuth risk)'
          : '缺少 localhost / 127.0.0.1（OAuth 回调风险）'
        : lang === 'en'
          ? 'N/A (no proxy env)'
          : '不适用（未设代理变量）';

  const baseUrlDisplay =
    deep.baseUrlIsOfficial === true
      ? lang === 'en'
        ? 'Official default endpoint'
        : '官方默认端点'
      : deep.baseUrlIsOfficial === false
        ? lang === 'en'
          ? 'Custom endpoint (non-official)'
          : '自定义中转端点（非官方）'
        : lang === 'en'
          ? 'Unknown'
          : '未知';

  return {
    anthropicDisplay,
    noproxyDisplay,
    ipv6Display,
    envDisplay,
    noProxyDisplay,
    baseUrlDisplay,
  };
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
        `  Reason : ${formatLinkErrorEn(result)}`,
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
  const cliDeep = result?.cliDeep || s?.cliDeep || null;
  const deepDisplay = formatCliDeepDisplay(cliDeep, s, mask, lang);
  const browserCountry = formatLinkCountry(s.browserCountry, s.browserCountryCode, lang);
  const cliCountry = formatLinkCountry(s.cliCountry, s.cliCountryCode, lang);
  const cliIpType = formatLinkCliType(s.cliIpType, lang);

  if (lang === 'en') {
    const verdictText =
      result.sameEgress === true
        ? paint('MATCHED (browser and terminal share the same egress IP)', '1;32', color)
        : result.sameEgress === false
          ? paint('MISMATCH (browser and terminal use different egress IPs)', '1;33', color)
          : paint('LINKED (check web page for live comparison)', '1;36', color);

    const lines = [
      paint(`ipqc-cli v${CLI_VERSION} — link`, '1;36', color),
      '',
      `  Token          : ${result.token}`,
      `  Browser Egress : ${browserIp}${browserCountry ? ` (${browserCountry})` : ''}`,
      `  Terminal Egress: ${cliIp}${cliCountry ? ` (${cliCountry})` : ''}`,
      ...(cliIpType ? [`  Terminal Type  : ${cliIpType}`] : []),
      ...(s.cliAsn && !hasCjk(s.cliAsn) ? [`  Terminal ASN   : ${s.cliAsn}`] : []),
      `  Terminal Score : ${scoreDisplay}`,
      `  Comparison     : ${verdictText}`,
    ];

    if (deepDisplay) {
      lines.push(
        '',
        paint('  Synced Terminal Deep Diagnostics', '1', color),
        `    api.anthropic.com : ${deepDisplay.anthropicDisplay}`,
        `    Direct / TUN Check: ${deepDisplay.noproxyDisplay}`,
        `    Terminal IPv6     : ${deepDisplay.ipv6Display}`,
        `    Proxy Env Names   : ${deepDisplay.envDisplay}`,
        `    NO_PROXY Localhost: ${deepDisplay.noProxyDisplay}`,
        `    ANTHROPIC_BASE_URL: ${deepDisplay.baseUrlDisplay}`
      );
    }

    lines.push(
      '',
      '  Web comparison : https://ipqc.cc/cli',
      '  Claude check   : https://ipqc.cc/en/claude',
      '  Note: Compares egress IPs seen by ipqc.cc only; per-domain routing may differ.'
    );
    return lines.join('\n');
  }

  const verdictText =
    result.sameEgress === true
      ? paint('✓ 出口一致（浏览器与终端访问 ipqc.cc 使用同一个出口 IP）', '1;32', color)
      : result.sameEgress === false
        ? paint('⚠ 两边出口不同（网页与终端访问 ipqc.cc 走了不同出口，请核查终端网络环境变量）', '1;33', color)
        : paint('✓ 已回写终端出口，请切回网页查看实时对比结果', '1;36', color);

  const lines = [
    paint(`ipqc-cli v${CLI_VERSION} — 网页 ↔ 终端出口联动`, '1;36', color),
    '',
    `  联动令牌   : ${result.token}`,
    `  网页出口   : ${browserIp}${browserCountry ? `（${browserCountry}）` : ''}`,
    `  终端出口   : ${cliIp}${cliCountry ? `（${cliCountry}）` : ''}`,
    ...(cliIpType ? [`  终端类型   : ${cliIpType}`] : []),
    ...(s.cliAsn ? [`  终端 ASN   : ${s.cliAsn}`] : []),
    `  终端纯净度 : ${scoreDisplay}`,
    `  对比结论   : ${verdictText}`,
  ];

  if (deepDisplay) {
    lines.push(
      '',
      paint('  已同步终端深层诊断（仅变量名与只读探测）', '1', color),
      `    api.anthropic.com : ${deepDisplay.anthropicDisplay}`,
      `    直连 / TUN 核对   : ${deepDisplay.noproxyDisplay}`,
      `    终端 IPv6         : ${deepDisplay.ipv6Display}`,
      `    代理环境变量名    : ${deepDisplay.envDisplay}`,
      `    NO_PROXY 回环豁免 : ${deepDisplay.noProxyDisplay}`,
      `    ANTHROPIC_BASE_URL: ${deepDisplay.baseUrlDisplay}`
    );
  }

  lines.push(
    '',
    '  网页对比页 : https://ipqc.cc/cli',
    '  Claude 专页: https://ipqc.cc/claude',
    '  说明: 本次对比的是浏览器与终端访问 ipqc.cc 时的出口 IP；仅反映网络层信号。'
  );
  return lines.join('\n');
}

export function formatLinkMarkdownReport(result, options = {}) {
  const mask = Boolean(options.mask);
  const lang = resolveLang(options);
  const s = result?.session || {};
  const browserIp = maybeMask(s.browserIp, mask, lang);
  const cliIp = maybeMask(s.cliIp, mask, lang);
  const scoreDisplay = formatScoreValue(s.cliScore, null, { lang, bold: true });
  const cliDeep = result?.cliDeep || s?.cliDeep || null;
  const deepDisplay = formatCliDeepDisplay(cliDeep, s, mask, lang);
  const browserCountry = formatLinkCountry(s.browserCountry, s.browserCountryCode, lang);
  const cliCountry = formatLinkCountry(s.cliCountry, s.cliCountryCode, lang);
  const cliIpType = formatLinkCliType(s.cliIpType, lang);

  if (lang === 'en') {
    const verdict =
      result?.sameEgress === true
        ? '**Matched** (same egress IP)'
        : result?.sameEgress === false
          ? '**Mismatch** (different egress IPs)'
          : result?.ok
            ? '**Linked**'
            : `**Failed** (${escapeMdCell(formatLinkErrorEn(result))})`;

    const rows = [
      '### IPQC Web vs. Terminal Egress Comparison',
      '',
      '| Dimension | Result |',
      '| :--- | :--- |',
      `| **Browser Egress** | \`${browserIp}\`${browserCountry ? ` (${escapeMdCell(browserCountry)})` : ''} |`,
      `| **Terminal Egress** | \`${cliIp}\`${cliCountry ? ` (${escapeMdCell(cliCountry)})` : ''} |`,
      ...(cliIpType ? [`| **Terminal Type** | ${escapeMdCell(cliIpType)} |`] : []),
      ...(s.cliAsn && !hasCjk(s.cliAsn) ? [`| **Terminal ASN** | ${escapeMdCell(s.cliAsn)} |`] : []),
      `| **Terminal Score** | ${escapeMdCell(scoreDisplay)} |`,
      `| **Comparison** | ${verdict} |`,
    ];

    if (deepDisplay) {
      rows.push(
        `| **api.anthropic.com Exit** | ${escapeMdCell(deepDisplay.anthropicDisplay)} |`,
        `| **Direct / TUN Check** | ${escapeMdCell(deepDisplay.noproxyDisplay)} |`,
        `| **Terminal IPv6** | ${escapeMdCell(deepDisplay.ipv6Display)} |`,
        `| **Proxy Env Names** | ${escapeMdCell(deepDisplay.envDisplay)} |`,
        `| **NO_PROXY Localhost** | ${escapeMdCell(deepDisplay.noProxyDisplay)} |`,
        `| **ANTHROPIC_BASE_URL** | ${escapeMdCell(deepDisplay.baseUrlDisplay)} |`
      );
    }

    rows.push(
      '',
      '> Generated by [ipqc-cli](https://github.com/bozhouDev/ipqc-cli) · [Web vs. Terminal Egress Check · ipqc.cc/cli](https://ipqc.cc/cli) · [Claude IP Check · ipqc.cc/en/claude](https://ipqc.cc/en/claude) · [IP Purity Inspector · ipqc.cc/en](https://ipqc.cc/en)'
    );
    return rows.join('\n');
  }

  const verdict =
    result?.sameEgress === true
      ? '**出口一致**（网页与终端使用同一出口 IP）'
      : result?.sameEgress === false
        ? '**两边 IP 不同**（网页与终端存在出口差异）'
        : result?.ok
          ? '**已回写终端出口**'
          : `**联动失败**（${escapeMdCell(result?.error || '未知错误')}）`;

  const rows = [
    '### IPQC 网页 vs 终端出口联动对比卡',
    '',
    '| 对比维度 | 结果 |',
    '| :--- | :--- |',
    `| **网页出口** | \`${browserIp}\`${browserCountry ? `（${escapeMdCell(browserCountry)}）` : ''} |`,
    `| **终端出口** | \`${cliIp}\`${cliCountry ? `（${escapeMdCell(cliCountry)}）` : ''} |`,
    ...(cliIpType ? [`| **终端网络类型** | ${escapeMdCell(cliIpType)} |`] : []),
    ...(s.cliAsn ? [`| **终端 ASN** | ${escapeMdCell(s.cliAsn)} |`] : []),
    `| **终端纯净度评分** | ${escapeMdCell(scoreDisplay)} |`,
    `| **对比结论** | ${verdict} |`,
  ];

  if (deepDisplay) {
    rows.push(
      `| **api.anthropic.com 出口** | ${escapeMdCell(deepDisplay.anthropicDisplay)} |`,
      `| **直连 / TUN 核对** | ${escapeMdCell(deepDisplay.noproxyDisplay)} |`,
      `| **终端 IPv6** | ${escapeMdCell(deepDisplay.ipv6Display)} |`,
      `| **代理环境变量名** | ${escapeMdCell(deepDisplay.envDisplay)} |`,
      `| **NO_PROXY 本地豁免** | ${escapeMdCell(deepDisplay.noProxyDisplay)} |`,
      `| **ANTHROPIC_BASE_URL** | ${escapeMdCell(deepDisplay.baseUrlDisplay)} |`
    );
  }

  rows.push(
    '',
    '> 由 [ipqc-cli](https://github.com/bozhouDev/ipqc-cli) 生成 · [网页 vs 终端出口对比 · ipqc.cc/cli](https://ipqc.cc/cli) · [Claude 专页 · ipqc.cc/claude](https://ipqc.cc/claude) · [IP 纯净度检测 · ipqc.cc](https://ipqc.cc/)'
  );
  return rows.join('\n');
}

function maskCliDeepObject(deep) {
  if (!deep || typeof deep !== 'object') return;
  if (deep.anthropicIp) deep.anthropicIp = maskIp(deep.anthropicIp);
  if (deep.noproxyIp) deep.noproxyIp = maskIp(deep.noproxyIp);
  if (deep.cliIpv6) deep.cliIpv6 = maskIp(deep.cliIpv6);
}

export function formatLinkJsonReport(result, options = {}) {
  const mask = Boolean(options.mask);
  const clone = structuredClone(result);
  if (mask && clone) {
    if (clone.session) {
      if (clone.session.browserIp) clone.session.browserIp = maskIp(clone.session.browserIp);
      if (clone.session.cliIp) clone.session.cliIp = maskIp(clone.session.cliIp);
      maskCliDeepObject(clone.session.cliDeep);
    }
    maskCliDeepObject(clone.cliDeep);
  }
  return JSON.stringify(clone, null, 2);
}

const SKIP_REPORT_MASK_KEYS = new Set([
  'queriedAt',
  'checkedAt',
  'offlineBuiltAt',
  'onlineFetchedAt',
  'upstreamObservedAt',
  'cacheExpiresAt',
  'allocatedDate',
  'snapshotDate',
  'observedAt',
  'cachedAt',
  'createdAt',
  'expiresAt',
  'cliHitAt',
  'reportedAt',
  'timestamp',
  'modelVersion',
  'sanitizerVersion',
  'feedbackToken',
  'id',
]);

function sanitizeUrlIps(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return rawUrl;
  let out = sanitizeIpsInText(rawUrl, true);
  if (out.includes('%3A') || out.includes('%3a')) {
    try {
      const decoded = decodeURIComponent(out);
      const maskedDecoded = sanitizeIpsInText(decoded, true);
      if (maskedDecoded !== decoded) {
        out = maskedDecoded;
      }
    } catch {
      // Ignore malformed percent-encoding.
    }
  }
  return out;
}

function sanitizeReportNode(node, knownHostnames = [], key = '') {
  if (node === null || node === undefined) return node;
  if (typeof node === 'string') {
    if (SKIP_REPORT_MASK_KEYS.has(key)) return node;
    if (key === 'officialUrl') return sanitizeUrlIps(node);
    return sanitizeText(node, knownHostnames, true);
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      node[i] = sanitizeReportNode(node[i], knownHostnames, key);
    }
    return node;
  }
  if (typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) {
      if (k === 'ptr' && v && typeof v === 'object') {
        if (v.hostname) {
          v.hostname = maskPtrHostname(v.hostname, true);
        }
        sanitizeReportNode(v, knownHostnames, k);
      } else if (k === 'hostname' && key === 'ptr') {
        continue;
      } else {
        node[k] = sanitizeReportNode(v, knownHostnames, k);
      }
    }
  }
  return node;
}

function maskReportObject(report, knownHostnames = []) {
  if (!report || typeof report !== 'object') return;
  if (report.ip) report.ip = maskIp(report.ip);
  if (report.ptr?.hostname) {
    report.ptr.hostname = maskPtrHostname(report.ptr.hostname, true);
  }
  if (report.registry?.range) {
    if (report.registry.range.start) {
      report.registry.range.start = maskIp(report.registry.range.start);
    }
    if (report.registry.range.end) {
      report.registry.range.end = maskIp(report.registry.range.end);
    }
  }
  sanitizeReportNode(report, knownHostnames);
}

export function formatJsonReport(scan, guard, options = {}) {
  const mask = Boolean(options.mask);
  const knownHostnames = collectKnownPtrHostnames(scan);
  const clone = structuredClone(scan);
  const guardClone = guard ? structuredClone(guard) : guard;

  if (mask) {
    if (clone.targetIp) clone.targetIp = maskIp(clone.targetIp);
    if (clone.whoami?.ip) clone.whoami.ip = maskIp(clone.whoami.ip);
    maskReportObject(clone.report, knownHostnames);
    maskReportObject(clone.claudeReport, knownHostnames);
    if (clone.splitRouting) {
      if (clone.splitRouting.defaultIp) clone.splitRouting.defaultIp = maskIp(clone.splitRouting.defaultIp);
      if (clone.splitRouting.claudeIp) clone.splitRouting.claudeIp = maskIp(clone.splitRouting.claudeIp);
    }
    for (const trace of Object.values(clone.traces || {})) {
      if (!trace || typeof trace !== 'object') continue;
      if (trace.ip) trace.ip = maskIp(trace.ip);
      if (trace.fields?.ip) trace.fields.ip = maskIp(trace.fields.ip);
      if (trace.error) trace.error = sanitizeText(trace.error, knownHostnames, true);
    }
    if (clone.deep) {
      if (clone.deep.directNoProxy?.ip) {
        clone.deep.directNoProxy.ip = maskIp(clone.deep.directNoProxy.ip);
      }
      if (clone.deep.directNoProxy?.error) {
        clone.deep.directNoProxy.error = sanitizeText(clone.deep.directNoProxy.error, knownHostnames, true);
      }
      if (clone.deep.ipv6Probe?.ip) {
        clone.deep.ipv6Probe.ip = maskIp(clone.deep.ipv6Probe.ip);
      }
      if (clone.deep.ipv6Probe?.error) {
        clone.deep.ipv6Probe.error = sanitizeText(clone.deep.ipv6Probe.error, knownHostnames, true);
      }
      maskReportObject(clone.deep.ipv6Report, knownHostnames);
    }
    if (clone.doctor) {
      if (clone.doctor.primaryExitIp) {
        clone.doctor.primaryExitIp = maskIp(clone.doctor.primaryExitIp);
      }
      if (Array.isArray(clone.doctor.items)) {
        for (const item of clone.doctor.items) {
          if (!item || typeof item !== 'object') continue;
          if (item.valueZh) item.valueZh = sanitizeText(item.valueZh, knownHostnames, true);
          if (item.valueEn) item.valueEn = sanitizeText(item.valueEn, knownHostnames, true);
          if (item.detailZh) item.detailZh = sanitizeText(item.detailZh, knownHostnames, true);
          if (item.detailEn) item.detailEn = sanitizeText(item.detailEn, knownHostnames, true);
        }
      }
    }
    if (guardClone) {
      if (Array.isArray(guardClone.reasons)) {
        guardClone.reasons = guardClone.reasons.map((r) => sanitizeText(r, knownHostnames, true));
      }
      if (Array.isArray(guardClone.warnings)) {
        guardClone.warnings = guardClone.warnings.map((w) => sanitizeText(w, knownHostnames, true));
      }
    }
  }

  return JSON.stringify({ ...clone, guard: guardClone }, null, 2);
}
