export const CLAUDE_UNSUPPORTED_COUNTRIES = new Set([
  'CN', 'RU', 'BY', 'IR', 'KP', 'SY', 'CU', 'AF', 'HK', 'MO',
  'VE', 'SD', 'SS', 'SO', 'CF', 'CD', 'ER', 'LY', 'YE',
]);

const ANTHROPIC_TRACE_DOMAINS = [
  ['anthropicApi', 'api.anthropic.com'],
  ['claude', 'claude.ai'],
  ['claudeConsole', 'console.anthropic.com'],
  ['claudePlatform', 'platform.claude.com'],
];

function isBackboneTransit(report) {
  if (!report) return false;
  if (report.ipType === 'backbone_transit') return true;
  if (report.ipTypeReasonCode === 'backbone_transit') return true;
  if (report.networkType === 'backbone_transit') return true;
  if (
    Array.isArray(report.score?.breakdown) &&
    report.score.breakdown.some((item) => item?.id === 'backbone_transit')
  ) {
    return true;
  }
  return false;
}

function isIspUnverified(report) {
  if (!report) return false;
  if (report.ipType === 'isp_unverified') return true;
  if (report.ipTypeReasonCode === 'isp_unverified') return true;
  if (report.networkType === 'isp_unverified') return true;
  if (
    Array.isArray(report.score?.breakdown) &&
    report.score.breakdown.some((item) => item?.id === 'isp_unverified')
  ) {
    return true;
  }
  return false;
}

export function classifyDualIspReport(report) {
  if (!report) return 'standard';
  const subleaseStatus = report?.subleaseInfo?.status ?? null;
  if (
    subleaseStatus === 'subleased_hosting' ||
    (report?.flags?.isSubleased && subleaseStatus !== 'subleased_org')
  ) {
    return 'pseudo';
  }
  if (
    subleaseStatus === 'native_isp' &&
    ['residential', 'mobile', 'isp_unverified'].includes(report?.ipType)
  ) {
    return 'verified';
  }
  if (isBackboneTransit(report)) {
    return 'backbone';
  }
  if (report?.ipType === 'datacenter' || report?.flags?.isDatacenter) {
    return 'datacenter';
  }
  if (isIspUnverified(report)) {
    return 'isp_unverified';
  }
  return 'standard';
}

function formatUtcOffset(offsetMinutes) {
  if (typeof offsetMinutes !== 'number' || !Number.isFinite(offsetMinutes)) {
    return 'UTC';
  }
  const sign = offsetMinutes >= 0 ? '+' : '-';
  const abs = Math.abs(Math.round(offsetMinutes));
  const hours = Math.floor(abs / 60);
  const mins = abs % 60;
  return mins === 0 ? `UTC${sign}${hours}` : `UTC${sign}${hours}:${String(mins).padStart(2, '0')}`;
}

function resolvePrimaryExit(scan) {
  const traces = scan?.traces || {};
  const anthropicApiTrace = traces.anthropicApi;
  const claudeTrace = traces.claude;

  let primaryExitIp = null;
  let primaryExitSource = null;
  if (anthropicApiTrace?.ok && anthropicApiTrace.ip) {
    primaryExitIp = anthropicApiTrace.ip;
    primaryExitSource = 'api.anthropic.com';
  } else if (claudeTrace?.ok && claudeTrace.ip) {
    primaryExitIp = claudeTrace.ip;
    primaryExitSource = 'claude.ai';
  } else if (scan?.splitRouting?.claudeIp) {
    primaryExitIp = scan.splitRouting.claudeIp;
    primaryExitSource = 'claude.ai';
  } else if (scan?.whoami?.ok && scan.whoami.ip) {
    primaryExitIp = scan.whoami.ip;
    primaryExitSource = 'ipqc.cc';
  } else if (scan?.targetIp) {
    primaryExitIp = scan.targetIp;
    primaryExitSource = 'ipqc.cc';
  } else if (scan?.claudeReport?.ip || scan?.report?.ip) {
    primaryExitIp = scan?.claudeReport?.ip || scan?.report?.ip;
    primaryExitSource = 'ipqc.cc';
  }

  let primaryReport = null;
  if (scan?.claudeReport && (!primaryExitIp || scan.claudeReport.ip === primaryExitIp)) {
    primaryReport = scan.claudeReport;
  } else if (scan?.report && (!primaryExitIp || scan.report.ip === primaryExitIp)) {
    primaryReport = scan.report;
  } else {
    primaryReport = scan?.claudeReport || scan?.report || null;
  }

  const rawCountry =
    (anthropicApiTrace?.ok && anthropicApiTrace.ip === primaryExitIp ? anthropicApiTrace.loc : null) ||
    (claudeTrace?.ok && claudeTrace.ip === primaryExitIp ? claudeTrace.loc : null) ||
    primaryReport?.geo?.primary?.countryCode ||
    (scan?.whoami?.ip === primaryExitIp ? scan?.whoami?.cfCountry : null) ||
    null;

  const primaryCountryCode =
    typeof rawCountry === 'string' && rawCountry.trim()
      ? rawCountry.trim().toUpperCase()
      : null;

  const primaryColo =
    (anthropicApiTrace?.ok && anthropicApiTrace.ip === primaryExitIp ? anthropicApiTrace.colo : null) ||
    (claudeTrace?.ok && claudeTrace.ip === primaryExitIp ? claudeTrace.colo : null) ||
    (scan?.whoami?.ip === primaryExitIp ? scan?.whoami?.cfColo : null) ||
    null;

  return {
    primaryExitIp,
    primaryExitSource,
    primaryReport,
    primaryCountryCode,
    primaryColo,
  };
}

function buildAnthropicExitItem(ctx) {
  const { primaryExitIp, primaryExitSource, primaryReport, primaryCountryCode, primaryColo } = ctx;
  const scoreValue =
    typeof primaryReport?.score?.value === 'number' && Number.isFinite(primaryReport.score.value)
      ? primaryReport.score.value
      : null;
  const scoreTextZh =
    scoreValue !== null
      ? `纯净度 ${scoreValue}/100`
      : primaryReport?.score?.insufficientEvidence
        ? '纯净度暂缺（证据不足）'
        : '纯净度未评分';
  const scoreTextEn =
    scoreValue !== null
      ? `Purity ${scoreValue}/100`
      : primaryReport?.score?.insufficientEvidence
        ? 'Purity N/A (insufficient evidence)'
        : 'Purity unavailable';
  const locBadge = primaryCountryCode
    ? ` (${primaryCountryCode}${primaryColo ? `/${primaryColo}` : ''})`
    : '';
  const asnLabel = primaryReport?.asn?.asn
    ? `AS${primaryReport.asn.asn}${primaryReport.asn.org ? ` ${primaryReport.asn.org}` : ''}`
    : null;

  if (!primaryExitIp && !primaryReport) {
    return {
      measured: false,
      item: {
        id: 'anthropic_exit',
        group: 'exit',
        status: 'fail',
        labelZh: 'Anthropic API 出口与地区',
        labelEn: 'Anthropic API Exit & Region',
        valueZh: '未能测出出口 IP',
        valueEn: 'Unable to resolve exit IP',
        detailZh: 'api.anthropic.com trace 与 ipqc.cc/api/whoami 均未返回有效公网出口 IP。',
        detailEn: 'Neither api.anthropic.com trace nor ipqc.cc/api/whoami returned a valid public egress IP.',
      },
    };
  }

  const ipDisplay = primaryExitIp || primaryReport?.ip || 'unknown';
  const flags = primaryReport?.flags || {};
  const isUnsupported = Boolean(primaryCountryCode && CLAUDE_UNSUPPORTED_COUNTRIES.has(primaryCountryCode));
  const dnsblHits = Array.isArray(flags.effectiveDnsblHits) ? flags.effectiveDnsblHits.length : 0;
  const ipsumHits = typeof flags.ipsumHits === 'number' ? flags.ipsumHits : 0;
  const hardRisk = Boolean(
    flags.isTor ||
      flags.inSpamhausDrop ||
      flags.inAsnDrop ||
      dnsblHits >= 2 ||
      ipsumHits >= 3 ||
      (scoreValue !== null && scoreValue < 50)
  );
  const softRisk = Boolean(
    dnsblHits === 1 ||
      ipsumHits > 0 ||
      flags.isVpn ||
      flags.isProxy ||
      flags.isRelay ||
      flags.isBotProxy ||
      (scoreValue !== null && scoreValue < 70) ||
      primaryReport?.score?.insufficientEvidence
  );

  let status = 'pass';
  let valueZh = `${ipDisplay}${locBadge} · 支持地区 · ${scoreTextZh}`;
  let valueEn = `${ipDisplay}${locBadge} · Supported · ${scoreTextEn}`;
  let detailZh = `主出口来自 ${primaryExitSource || 'ipqc.cc'}${asnLabel ? `（${asnLabel}）` : ''}，所在国家/地区未命中 Anthropic 受限名单。`;
  let detailEn = `Primary exit observed via ${primaryExitSource || 'ipqc.cc'}${asnLabel ? ` (${asnLabel})` : ''}; region is outside Anthropic's unsupported list.`;

  if (isUnsupported) {
    status = 'fail';
    valueZh = `${ipDisplay}${locBadge} · 不支持地区 · ${scoreTextZh}`;
    valueEn = `${ipDisplay}${locBadge} · Unsupported region · ${scoreTextEn}`;
    detailZh = `出口国家/地区 ${primaryCountryCode} 位于 Anthropic 不支持名单中（来源 ${primaryExitSource || 'ipqc.cc'}），网络层可能直接被拒。`;
    detailEn = `Egress country ${primaryCountryCode} is in Anthropic's unsupported list (via ${primaryExitSource || 'ipqc.cc'}).`;
  } else if (hardRisk) {
    status = 'fail';
    valueZh = `${ipDisplay}${locBadge} · 高危信号 · ${scoreTextZh}`;
    valueEn = `${ipDisplay}${locBadge} · High-risk · ${scoreTextEn}`;
    detailZh = `出口命中高危风险信号（Tor/DROP/多源黑名单或低纯净度）${asnLabel ? ` · ${asnLabel}` : ''}。`;
    detailEn = `Exit triggered high-risk reputation signals (Tor/DROP/multi-feed blacklist or low purity)${asnLabel ? ` · ${asnLabel}` : ''}.`;
  } else if (!primaryCountryCode || softRisk) {
    status = 'warn';
    if (!primaryCountryCode) {
      valueZh = `${ipDisplay} · 地区未知 · ${scoreTextZh}`;
      valueEn = `${ipDisplay} · Region unknown · ${scoreTextEn}`;
      detailZh = `已获取出口地址${asnLabel ? `（${asnLabel}）` : ''}，但未确认所属国家/地区代码。`;
      detailEn = `Resolved exit IP${asnLabel ? ` (${asnLabel})` : ''}, but country code could not be confirmed.`;
    } else {
      valueZh = `${ipDisplay}${locBadge} · 存在风险提示 · ${scoreTextZh}`;
      valueEn = `${ipDisplay}${locBadge} · Caution · ${scoreTextEn}`;
      detailZh = `出口地区支持，但纯净度偏低、存在代理/黑名单轻度信号或证据不足${asnLabel ? `（${asnLabel}）` : ''}。`;
      detailEn = `Supported region, but purity is lowered, proxy/feed signal is present, or evidence is insufficient${asnLabel ? ` (${asnLabel})` : ''}.`;
    }
  }

  return {
    measured: true,
    item: {
      id: 'anthropic_exit',
      group: 'exit',
      status,
      labelZh: 'Anthropic API 出口与地区',
      labelEn: 'Anthropic API Exit & Region',
      valueZh,
      valueEn,
      detailZh,
      detailEn,
    },
  };
}

function buildDualIspItem(primaryReport) {
  if (!primaryReport) {
    return {
      measured: false,
      item: {
        id: 'dual_isp_rdap',
        group: 'exit',
        status: 'info',
        labelZh: 'RDAP 双 ISP 与网络属性',
        labelEn: 'RDAP Dual-ISP & Network Type',
        valueZh: '暂缺（未取回 IP 详情报告）',
        valueEn: 'Unavailable (no IP report)',
        detailZh: '当前未取回 ipqc.cc 报告，无法核验 ASN 与 RDAP 直接登记机构。',
        detailEn: 'ipqc.cc IP report unavailable; cannot cross-check ASN and RDAP direct registrant.',
      },
    };
  }

  const kind = classifyDualIspReport(primaryReport);
  const asnOrg = primaryReport.asn?.org ? `（${primaryReport.asn.org}）` : '';
  const asnOrgEn = primaryReport.asn?.org ? ` (${primaryReport.asn.org})` : '';
  const registrant = primaryReport.subleaseInfo?.registrantOrg;

  if (kind === 'pseudo') {
    return {
      measured: true,
      item: {
        id: 'dual_isp_rdap',
        group: 'exit',
        status: 'fail',
        labelZh: 'RDAP 双 ISP 与网络属性',
        labelEn: 'RDAP Dual-ISP & Network Type',
        valueZh: '伪双 ISP（运营商子段外租托管）',
        valueEn: 'Pseudo Dual-ISP (subleased hosting)',
        detailZh: `ASN 虽呈运营商名义，但 RDAP/实证显示该子段外租给托管机构${registrant ? `（登记主体：${registrant}）` : ''}。`,
        detailEn: `ASN appears ISP-owned, but RDAP/evidence indicates subnet is subleased to hosting${registrant ? ` (registrant: ${registrant})` : ''}.`,
      },
    };
  }

  if (kind === 'verified') {
    const isRes = primaryReport.ipType === 'residential';
    return {
      measured: true,
      item: {
        id: 'dual_isp_rdap',
        group: 'exit',
        status: 'pass',
        labelZh: 'RDAP 双 ISP 与网络属性',
        labelEn: 'RDAP Dual-ISP & Network Type',
        valueZh: isRes ? '真家宽 · 双 ISP 已核实' : '运营商双 ISP 已核实',
        valueEn: isRes ? 'Verified Residential · Dual-ISP' : 'Verified ISP Dual-ISP',
        detailZh: `ASN 与 RDAP 直接登记主体同属原生运营商（native_isp）${asnOrg}。`,
        detailEn: `ASN and RDAP direct registrant match the same native ISP${asnOrgEn}.`,
      },
    };
  }

  if (kind === 'backbone') {
    return {
      measured: true,
      item: {
        id: 'dual_isp_rdap',
        group: 'exit',
        status: 'warn',
        labelZh: 'RDAP 双 ISP 与网络属性',
        labelEn: 'RDAP Dual-ISP & Network Type',
        valueZh: `骨干转接 / 批发网络${asnOrg}`,
        valueEn: `Backbone / Transit ASN${asnOrgEn}`,
        detailZh: '所属 ASN 为骨干传输或批发网络，不属于面向终端家庭的接入宽带段。',
        detailEn: 'ASN belongs to backbone transit or wholesale infrastructure rather than consumer broadband.',
      },
    };
  }

  if (kind === 'datacenter') {
    const provider = primaryReport.flags?.cloudProvider;
    return {
      measured: true,
      item: {
        id: 'dual_isp_rdap',
        group: 'exit',
        status: 'warn',
        labelZh: 'RDAP 双 ISP 与网络属性',
        labelEn: 'RDAP Dual-ISP & Network Type',
        valueZh: `数据中心 / 云机房段${provider ? `（${provider}）` : ''}`,
        valueEn: `Datacenter / Cloud ASN${provider ? ` (${provider})` : ''}`,
        detailZh: `属机房或云服务商网段${asnOrg}，较易遭遇额外风控或人机挑战。`,
        detailEn: `Datacenter or cloud provider segment${asnOrgEn}; more prone to extra challenges than residential ISPs.`,
      },
    };
  }

  if (kind === 'isp_unverified') {
    return {
      measured: true,
      item: {
        id: 'dual_isp_rdap',
        group: 'exit',
        status: 'warn',
        labelZh: 'RDAP 双 ISP 与网络属性',
        labelEn: 'RDAP Dual-ISP & Network Type',
        valueZh: `运营商网络 · 未确认家宽${asnOrg}`,
        valueEn: `ISP Network · Unverified Residential${asnOrgEn}`,
        detailZh: '虽属运营商 ASN，但缺乏 RDAP 原生登记或 PTR 家宽归属核验证据。',
        detailEn: 'ISP ASN lacks verified residential RDAP or PTR ownership evidence.',
      },
    };
  }

  const isResidential = primaryReport.ipType === 'residential';
  const isMobile = primaryReport.ipType === 'mobile';
  const isUnknown = !primaryReport.ipType || primaryReport.ipType === 'unknown';
  return {
    measured: true,
    item: {
      id: 'dual_isp_rdap',
      group: 'exit',
      status: isMobile ? 'warn' : isUnknown ? 'info' : 'pass',
      labelZh: 'RDAP 双 ISP 与网络属性',
      labelEn: 'RDAP Dual-ISP & Network Type',
      valueZh: isResidential
        ? `住宅家宽（标准）${asnOrg}`
        : isMobile
          ? `移动蜂窝网络（CGNAT）${asnOrg}`
          : `${primaryReport.ipTypeLabel || primaryReport.ipType || '标准网络'}${asnOrg}`,
      valueEn: isResidential
        ? `Residential Broadband${asnOrgEn}`
        : isMobile
          ? `Mobile Cellular (CGNAT)${asnOrgEn}`
          : `${primaryReport.ipType || 'Standard Network'}${asnOrgEn}`,
      detailZh: isResidential
        ? '识别为住宅宽带网络；如缺少 RDAP 子段登记详情则按标准家宽呈现。'
        : isMobile
          ? '移动蜂窝出口存在多人共享 CGNAT 地址特征。'
          : `网络类型为 ${primaryReport.ipTypeLabel || primaryReport.ipType || '未知'}。`,
      detailEn: isResidential
        ? 'Identified as residential broadband; RDAP sublease verification details not present.'
        : isMobile
          ? 'Mobile cellular exit typically shares CGNAT addresses across subscribers.'
          : `Classified network type: ${primaryReport.ipType || 'unknown'}.`,
    },
  };
}

function buildRadarNeighborItem(primaryReport) {
  const rawHuman = primaryReport?.asnTraffic?.humanRatio;
  const hasHuman = typeof rawHuman === 'number' && Number.isFinite(rawHuman);
  const humanPct = hasHuman ? Math.round(Math.max(0, Math.min(1, rawHuman)) * 100) : null;

  const nb = primaryReport?.neighbor;
  const hasNeighbor = Boolean(nb && nb.cidr24 && nb.level !== 'unknown' && typeof nb.flaggedCount === 'number');

  const radarZh = hasHuman ? `人类流量 ${humanPct}%` : 'Radar 暂缺';
  const radarEn = hasHuman ? `Human ${humanPct}%` : 'Radar N/A';
  const nbZh = hasNeighbor ? `/24 邻居 ${nb.flaggedCount} 标记` : '/24 邻居暂缺';
  const nbEn = hasNeighbor ? `/24 neighbors ${nb.flaggedCount} flagged` : '/24 neighbors N/A';

  if (!hasHuman && !hasNeighbor) {
    return {
      measured: false,
      item: {
        id: 'radar_neighbor',
        group: 'exit',
        status: 'info',
        labelZh: 'Radar 人类流量比与 /24 邻居',
        labelEn: 'Radar Human Ratio & /24 Neighbors',
        valueZh: `${radarZh} · ${nbZh}`,
        valueEn: `${radarEn} · ${nbEn}`,
        detailZh: '当前离线快检或报告未返回 Cloudflare Radar ASN 人类流量占比与 /24 邻居数据（缺数如实标暂缺）。',
        detailEn: 'Cloudflare Radar ASN human ratio and /24 neighbor counts were not included in this report.',
      },
    };
  }

  let status = 'pass';
  if (
    (humanPct !== null && humanPct < 40) ||
    (hasNeighbor && (nb.flaggedCount >= 4 || nb.level === 'heavy'))
  ) {
    status = 'fail';
  } else if (
    (humanPct !== null && humanPct < 70) ||
    (hasNeighbor && (nb.flaggedCount >= 1 || nb.level === 'elevated' || nb.level === 'low'))
  ) {
    status = 'warn';
  }

  const detailZhParts = [];
  const detailEnParts = [];
  if (hasHuman) {
    const windowDays = primaryReport.asnTraffic?.windowDays ?? 30;
    detailZhParts.push(`Cloudflare Radar 近 ${windowDays} 天 ASN 人类流量占比 ${humanPct}%`);
    detailEnParts.push(`Cloudflare Radar ${windowDays}d ASN human traffic ratio: ${humanPct}%`);
  } else {
    detailZhParts.push('Cloudflare Radar 数据暂缺');
    detailEnParts.push('Cloudflare Radar ratio unavailable');
  }
  if (hasNeighbor) {
    detailZhParts.push(`同 ${nb.cidr24} 网段发现 ${nb.flaggedCount} 个黑名单标记邻居`);
    detailEnParts.push(`${nb.flaggedCount} blacklist-flagged neighbor(s) in ${nb.cidr24}`);
  } else {
    detailZhParts.push('/24 邻居统计暂缺（IPv6 或未覆盖段）');
    detailEnParts.push('/24 neighbor stats unavailable (IPv6 or uncovered prefix)');
  }

  return {
    measured: true,
    item: {
      id: 'radar_neighbor',
      group: 'exit',
      status,
      labelZh: 'Radar 人类流量比与 /24 邻居',
      labelEn: 'Radar Human Ratio & /24 Neighbors',
      valueZh: `${radarZh} · ${nbZh}`,
      valueEn: `${radarEn} · ${nbEn}`,
      detailZh: `${detailZhParts.join('；')}。`,
      detailEn: `${detailEnParts.join('; ')}.`,
    },
  };
}

function buildDomainParityItem(scan) {
  const traces = scan?.traces || {};
  const entries = ANTHROPIC_TRACE_DOMAINS
    .map(([key, host]) => ({ key, host, trace: traces[key] || null }))
    .filter((entry) => entry.trace !== null);

  if (entries.length === 0) {
    return {
      measured: false,
      item: {
        id: 'domain_parity',
        group: 'routing',
        status: 'info',
        labelZh: 'Anthropic 四域出口一致性',
        labelEn: '4-Domain Anthropic Exit Parity',
        valueZh: '未执行四域探测',
        valueEn: '4-domain probes not run',
        detailZh: '当前模式未采集四个 Anthropic 域名的 trace 出口数据。',
        detailEn: 'Domain trace probes for all 4 Anthropic hosts were not executed in this mode.',
      },
    };
  }

  const reachable = entries.filter((e) => e.trace?.ok && e.trace?.ip);
  const failed = entries.filter((e) => !e.trace?.ok || !e.trace?.ip);
  const uniqueIps = [...new Set(reachable.map((e) => e.trace.ip))];
  const uniqueCountries = [
    ...new Set(reachable.map((e) => e.trace.loc).filter((c) => typeof c === 'string' && c.trim())),
  ];

  const summaryList = entries
    .map((e) => {
      if (e.trace?.ok && e.trace?.ip) {
        const meta = [e.trace.loc, e.trace.colo].filter(Boolean).join('/');
        return `${e.host}=${e.trace.ip}${meta ? `(${meta})` : ''}`;
      }
      return `${e.host}=ERR`;
    })
    .join(', ');

  if (reachable.length === 0) {
    return {
      measured: true,
      item: {
        id: 'domain_parity',
        group: 'routing',
        status: 'fail',
        labelZh: 'Anthropic 四域出口一致性',
        labelEn: '4-Domain Anthropic Exit Parity',
        valueZh: `0/${entries.length} 域可达`,
        valueEn: `0/${entries.length} domains reachable`,
        detailZh: `全部探测域名均未返回有效 trace（${summaryList}）。`,
        detailEn: `All probed Anthropic domains failed trace lookup (${summaryList}).`,
      },
    };
  }

  if (uniqueIps.length > 1) {
    const crossCountry = uniqueCountries.length > 1;
    return {
      measured: true,
      item: {
        id: 'domain_parity',
        group: 'routing',
        status: crossCountry ? 'fail' : 'warn',
        labelZh: 'Anthropic 四域出口一致性',
        labelEn: '4-Domain Anthropic Exit Parity',
        valueZh: crossCountry
          ? `跨地区分流（${reachable.length}/${entries.length} 可达 · ${uniqueIps.length} 出口）`
          : `同区多出口分流（${reachable.length}/${entries.length} 可达 · ${uniqueIps.length} 出口）`,
        valueEn: crossCountry
          ? `Cross-country split (${reachable.length}/${entries.length} OK · ${uniqueIps.length} IPs)`
          : `Split routing (${reachable.length}/${entries.length} OK · ${uniqueIps.length} IPs)`,
        detailZh: `各域名实际出口不一致：${summaryList}。`,
        detailEn: `Domain exits differ: ${summaryList}.`,
      },
    };
  }

  const singleIp = uniqueIps[0];
  const singleLoc = uniqueCountries[0] ? ` (${uniqueCountries[0]})` : '';
  if (failed.length > 0) {
    return {
      measured: true,
      item: {
        id: 'domain_parity',
        group: 'routing',
        status: 'warn',
        labelZh: 'Anthropic 四域出口一致性',
        labelEn: '4-Domain Anthropic Exit Parity',
        valueZh: `${reachable.length}/${entries.length} 域可达 · 同出口 ${singleIp}${singleLoc}`,
        valueEn: `${reachable.length}/${entries.length} OK · same IP ${singleIp}${singleLoc}`,
        detailZh: `可达域名出口一致，但存在失败域：${summaryList}。`,
        detailEn: `Reachable domains share one exit, but some probes failed: ${summaryList}.`,
      },
    };
  }

  return {
    measured: true,
    item: {
      id: 'domain_parity',
      group: 'routing',
      status: 'pass',
      labelZh: 'Anthropic 四域出口一致性',
      labelEn: '4-Domain Anthropic Exit Parity',
      valueZh: `${reachable.length}/${entries.length} 域同出口 · ${singleIp}${singleLoc}`,
      valueEn: `${reachable.length}/${entries.length} matched · ${singleIp}${singleLoc}`,
      detailZh: `四域出口完全一致：${summaryList}。`,
      detailEn: `All probed Anthropic domains share one exit: ${summaryList}.`,
    },
  };
}

function buildTunTakeoverItem(scan, ctx) {
  const directNoProxy = scan?.deep?.directNoProxy;
  const localEnv = scan?.deep?.localEnv;
  const claudeTraceIp = scan?.traces?.claude?.ok ? scan.traces.claude.ip : null;
  const anthropicTraceIp = scan?.traces?.anthropicApi?.ok ? scan.traces.anthropicApi.ip : null;
  const apiExitIp = anthropicTraceIp || claudeTraceIp || ctx.primaryExitIp;

  if (!directNoProxy || directNoProxy.skipped === true) {
    return {
      measured: false,
      item: {
        id: 'tun_takeover',
        group: 'routing',
        status: 'info',
        labelZh: 'TUN 全局接管与直连核对',
        labelEn: 'TUN Takeover vs. Direct Egress',
        valueZh: '已跳过（模拟或离线测试环境）',
        valueEn: 'Skipped (mock or offline test)',
        detailZh: '未发起绕过代理变量的直连探针（仅面向 ipqc.cc/api/whoami，绝不直连 Anthropic）。',
        detailEn: 'Direct no-proxy baseline probe to ipqc.cc was skipped.',
      },
    };
  }

  if (!directNoProxy.ok || !directNoProxy.ip) {
    return {
      measured: false,
      item: {
        id: 'tun_takeover',
        group: 'routing',
        status: 'info',
        labelZh: 'TUN 全局接管与直连核对',
        labelEn: 'TUN Takeover vs. Direct Egress',
        valueZh: '直连基线不可达（仅探测 ipqc.cc）',
        valueEn: 'Direct baseline unreachable (ipqc.cc only)',
        detailZh: `绕过环境变量直连 ipqc.cc 失败（${directNoProxy.error || '超时'}），无法对照是否处于 TUN 接管状态。`,
        detailEn: `Direct no-proxy check to ipqc.cc failed (${directNoProxy.error || 'timeout'}); cannot verify TUN takeover.`,
      },
    };
  }

  const directIp = directNoProxy.ip;
  if (!apiExitIp) {
    return {
      measured: true,
      item: {
        id: 'tun_takeover',
        group: 'routing',
        status: 'info',
        labelZh: 'TUN 全局接管与直连核对',
        labelEn: 'TUN Takeover vs. Direct Egress',
        valueZh: `直连 ipqc.cc 出口 ${directIp}`,
        valueEn: `Direct ipqc.cc exit ${directIp}`,
        detailZh: '已测得无代理环境变量下的直连出口，但未测得 Anthropic 出口进行对比。',
        detailEn: 'Direct no-proxy exit measured, but Anthropic exit IP was unavailable for comparison.',
      },
    };
  }

  if (directIp === apiExitIp) {
    if (ctx.primaryCountryCode && CLAUDE_UNSUPPORTED_COUNTRIES.has(ctx.primaryCountryCode)) {
      return {
        measured: true,
        item: {
          id: 'tun_takeover',
          group: 'routing',
          status: 'fail',
          labelZh: 'TUN 全局接管与直连核对',
          labelEn: 'TUN Takeover vs. Direct Egress',
          valueZh: `直连与 API 同走受限地区出口 ${directIp} (${ctx.primaryCountryCode})`,
          valueEn: `Direct & API share unsupported exit ${directIp} (${ctx.primaryCountryCode})`,
          detailZh: '绕过代理环境变量直连与 API 探测返回相同受限地区 IP，终端流量未走合规支持地区出口。',
          detailEn: 'Direct baseline and API probe share the same unsupported-region IP.',
        },
      };
    }

    const hasProxy = Boolean(localEnv?.hasProxyEnv);
    return {
      measured: true,
      item: {
        id: 'tun_takeover',
        group: 'routing',
        status: 'pass',
        labelZh: 'TUN 全局接管与直连核对',
        labelEn: 'TUN Takeover vs. Direct Egress',
        valueZh: hasProxy
          ? `TUN 接管已生效（直连 = API 出口 ${directIp}）`
          : `系统级统一出口（直连 = API 出口 ${directIp}）`,
        valueEn: hasProxy
          ? `TUN takeover active (direct = API ${directIp})`
          : `Unified system egress (direct = API ${directIp})`,
        detailZh: hasProxy
          ? '虽设置了代理环境变量，但绕过变量直连 ipqc.cc 仍与 Anthropic 出口一致，说明系统级 TUN 接管正在生效。'
          : '未设代理环境变量且直连 ipqc.cc 与 Anthropic 出口一致，无仅环境变量分流漏出风险。',
        detailEn: hasProxy
          ? 'Direct no-proxy requests to ipqc.cc yield the same exit IP as Anthropic, confirming system-wide TUN routing.'
          : 'No proxy env vars set and direct ipqc.cc exit matches Anthropic exit.',
      },
    };
  }

  const hasProxy = Boolean(localEnv?.hasProxyEnv);
  return {
    measured: true,
    item: {
      id: 'tun_takeover',
      group: 'routing',
      status: 'warn',
      labelZh: 'TUN 全局接管与直连核对',
      labelEn: 'TUN Takeover vs. Direct Egress',
      valueZh: hasProxy
        ? `仅环境变量代理（直连 ${directIp} ≠ API ${apiExitIp}）`
        : `系统分流差异（直连 ${directIp} ≠ API ${apiExitIp}）`,
      valueEn: hasProxy
        ? `Env-only proxy (direct ${directIp} ≠ API ${apiExitIp})`
        : `Routing split (direct ${directIp} ≠ API ${apiExitIp})`,
      detailZh: hasProxy
        ? `绕过代理变量直连 ipqc.cc 走 ${directIp}，而 API 请求走 ${apiExitIp}。未开启系统级 TUN 接管时，忽略代理变量的子进程或底层连接可能直连本地网络。`
        : `直连 ipqc.cc 走 ${directIp}，而 API 出口走 ${apiExitIp}，存在按域名或策略路由分流。`,
      detailEn: hasProxy
        ? `Direct no-proxy traffic to ipqc.cc exits via ${directIp} while API exits via ${apiExitIp}. Subprocesses ignoring proxy env vars will go directly unless TUN mode is active.`
        : `Direct ipqc.cc exit (${directIp}) differs from API exit (${apiExitIp}), indicating split routing.`,
    },
  };
}

function buildIpv6StackItem(scan, ctx) {
  const ipv6Probe = scan?.deep?.ipv6Probe;
  const ipv6Report = scan?.deep?.ipv6Report;

  if (!ipv6Probe || ipv6Probe.skipped === true || !ipv6Probe.ok) {
    return {
      measured: false,
      item: {
        id: 'ipv6_stack',
        group: 'routing',
        status: 'info',
        labelZh: '终端 IPv6 双栈与泄露核查',
        labelEn: 'Terminal IPv6 Dual-Stack Check',
        valueZh: ipv6Probe?.skipped ? '已跳过（模拟或离线测试环境）' : 'IPv6 探针未测出',
        valueEn: ipv6Probe?.skipped ? 'Skipped (mock or offline test)' : 'IPv6 probe unavailable',
        detailZh: '未执行 v6.ipqc.cc 终端 IPv6 探测或探针被跳过。',
        detailEn: 'Terminal IPv6 probe against v6.ipqc.cc was skipped or unavailable.',
      },
    };
  }

  if (!ipv6Probe.hasIpv6 || !ipv6Probe.ip) {
    return {
      measured: true,
      item: {
        id: 'ipv6_stack',
        group: 'routing',
        status: 'pass',
        labelZh: '终端 IPv6 双栈与泄露核查',
        labelEn: 'Terminal IPv6 Dual-Stack Check',
        valueZh: '无公网 IPv6 出口（无双栈分流风险）',
        valueEn: 'No public IPv6 egress (IPv4-only)',
        detailZh: '终端未测出公网 IPv6 连通性，不存在 IPv6 与 IPv4 出口分走不同地区的风险。',
        detailEn: 'No public IPv6 egress detected; immune to IPv6/IPv4 dual-stack country mismatch.',
      },
    };
  }

  const v6Ip = ipv6Probe.ip;
  const v6Country =
    typeof ipv6Report?.geo?.primary?.countryCode === 'string' &&
    ipv6Report.geo.primary.countryCode.trim()
      ? ipv6Report.geo.primary.countryCode.trim().toUpperCase()
      : null;
  const v6Unsupported = Boolean(v6Country && CLAUDE_UNSUPPORTED_COUNTRIES.has(v6Country));
  const v6Score =
    typeof ipv6Report?.score?.value === 'number' && Number.isFinite(ipv6Report.score.value)
      ? ipv6Report.score.value
      : null;
  const v6Dirty = Boolean(
    ipv6Report?.flags?.isTor ||
      ipv6Report?.flags?.inSpamhausDrop ||
      ipv6Report?.flags?.inAsnDrop ||
      (v6Score !== null && v6Score < 60)
  );
  const crossCountry = Boolean(
    v6Country && ctx.primaryCountryCode && v6Country !== ctx.primaryCountryCode
  );

  if (v6Unsupported) {
    return {
      measured: true,
      item: {
        id: 'ipv6_stack',
        group: 'routing',
        status: 'fail',
        labelZh: '终端 IPv6 双栈与泄露核查',
        labelEn: 'Terminal IPv6 Dual-Stack Check',
        valueZh: `受限地区 IPv6 出口 ${v6Ip} (${v6Country})`,
        valueEn: `Unsupported IPv6 egress ${v6Ip} (${v6Country})`,
        detailZh: `终端 IPv6 位于 Anthropic 不支持地区 ${v6Country}，双栈站点优先走 IPv6 时将暴露受限归属地。`,
        detailEn: `Terminal IPv6 egress resolves to unsupported region ${v6Country}, risking dual-stack leaks.`,
      },
    };
  }

  if (crossCountry || v6Dirty) {
    return {
      measured: true,
      item: {
        id: 'ipv6_stack',
        group: 'routing',
        status: 'warn',
        labelZh: '终端 IPv6 双栈与泄露核查',
        labelEn: 'Terminal IPv6 Dual-Stack Check',
        valueZh: crossCountry
          ? `跨国双栈差异：IPv6 ${v6Ip} (${v6Country}) ≠ IPv4 (${ctx.primaryCountryCode})`
          : `IPv6 出口存在信誉告警：${v6Ip}${v6Country ? ` (${v6Country})` : ''}`,
        valueEn: crossCountry
          ? `Cross-country IPv6: ${v6Ip} (${v6Country}) ≠ IPv4 (${ctx.primaryCountryCode})`
          : `IPv6 reputation warning: ${v6Ip}${v6Country ? ` (${v6Country})` : ''}`,
        detailZh: crossCountry
          ? `IPv6 出口国家（${v6Country}）与 IPv4 主出口（${ctx.primaryCountryCode}）不一致，双栈并发请求可能被视为跨区切换。`
          : `IPv6 出口纯净度偏低或命中风险名单（${v6Score !== null ? `${v6Score}/100` : '高危标记'}）。`,
        detailEn: crossCountry
          ? `IPv6 exit country (${v6Country}) differs from IPv4 (${ctx.primaryCountryCode}), creating cross-region dual-stack traffic.`
          : `IPv6 egress has low purity or blacklist hits (${v6Score !== null ? `${v6Score}/100` : 'flagged'}).`,
      },
    };
  }

  const sameCountry = Boolean(
    v6Country && ctx.primaryCountryCode && v6Country === ctx.primaryCountryCode
  );
  return {
    measured: true,
    item: {
      id: 'ipv6_stack',
      group: 'routing',
      status: sameCountry ? 'pass' : 'info',
      labelZh: '终端 IPv6 双栈与泄露核查',
      labelEn: 'Terminal IPv6 Dual-Stack Check',
      valueZh: `IPv6 出口 ${v6Ip}${v6Country ? ` (${v6Country})` : ''}${sameCountry ? ' · 与 IPv4 同国' : ''}`,
      valueEn: `IPv6 egress ${v6Ip}${v6Country ? ` (${v6Country})` : ''}${sameCountry ? ' · matches IPv4 country' : ''}`,
      detailZh: sameCountry
        ? '终端 IPv6 出口与 IPv4 主出口位于同一支持地区，且未发现高危黑名单命中。'
        : '检测到公网 IPv6 出口，但未能核对完整归属国家信息。',
      detailEn: sameCountry
        ? 'Terminal IPv6 egress matches the IPv4 country in a supported region with no high-risk flags.'
        : 'Public IPv6 egress detected; country alignment could not be fully verified.',
    },
  };
}

function buildEnvRelayItem(scan) {
  const localEnv = scan?.deep?.localEnv;
  if (!localEnv) {
    return {
      measured: false,
      item: {
        id: 'env_relay',
        group: 'env',
        status: 'info',
        labelZh: '代理环境变量与中转 URL 审计',
        labelEn: 'Proxy Env & Base URL Audit',
        valueZh: '未采集本机环境变量',
        valueEn: 'Local env not inspected',
        detailZh: '当前未读入环境变量状态。',
        detailEn: 'Environment inspection was not included in this scan.',
      },
    };
  }

  const names = Array.isArray(localEnv.proxyEnvNames) ? localEnv.proxyEnvNames : [];
  const namesZh = names.length > 0 ? names.join(', ') : '无';
  const namesEn = names.length > 0 ? names.join(', ') : 'None';
  const schemeNote = localEnv.proxyScheme ? ` (${localEnv.proxyScheme})` : '';
  const hasCustomBase = localEnv.baseUrlStatus === 'custom';
  const overrideKeys = [
    localEnv.hasAnthropicApiKey ? 'ANTHROPIC_API_KEY' : null,
    localEnv.hasAnthropicAuthToken ? 'ANTHROPIC_AUTH_TOKEN' : null,
  ].filter(Boolean);

  if (hasCustomBase) {
    return {
      measured: true,
      item: {
        id: 'env_relay',
        group: 'env',
        status: 'warn',
        labelZh: '代理环境变量与中转 URL 审计',
        labelEn: 'Proxy Env & Base URL Audit',
        valueZh: `非官方 ANTHROPIC_BASE_URL（已脱敏） · 变量: ${namesZh}${schemeNote}`,
        valueEn: `Custom ANTHROPIC_BASE_URL (redacted) · Vars: ${namesEn}${schemeNote}`,
        detailZh: `检测到非官方 ANTHROPIC_BASE_URL，API 请求会发往第三方或自建中转端点${overrideKeys.length > 0 ? `；同时存在 ${overrideKeys.join(' / ')}，将覆盖订阅登录` : ''}（仅记录变量名，绝不回传值）。`,
        detailEn: `ANTHROPIC_BASE_URL points to a non-official host${overrideKeys.length > 0 ? `, and ${overrideKeys.join(' / ')} is set (overrides subscription login)` : ''} (names only; values never logged).`,
      },
    };
  }

  if (overrideKeys.length > 0) {
    return {
      measured: true,
      item: {
        id: 'env_relay',
        group: 'env',
        status: 'info',
        labelZh: '代理环境变量与中转 URL 审计',
        labelEn: 'Proxy Env & Base URL Audit',
        valueZh: `官方端点 · 存在 ${overrideKeys.join(' / ')}（覆盖订阅登录）`,
        valueEn: `Official URL · ${overrideKeys.join(' / ')} set (overrides subscription)`,
        detailZh: `已设 ${overrideKeys.join(' / ')}，Claude Code 可能优先按 API Key/Token 认证而非 Pro/Max 订阅认证；代理变量: ${namesZh}${schemeNote}（仅展示名称）。`,
        detailEn: `${overrideKeys.join(' / ')} is present and may override Claude subscription auth; proxy vars: ${namesEn}${schemeNote} (names only).`,
      },
    };
  }

  return {
    measured: true,
    item: {
      id: 'env_relay',
      group: 'env',
      status: 'pass',
      labelZh: '代理环境变量与中转 URL 审计',
      labelEn: 'Proxy Env & Base URL Audit',
      valueZh: `官方默认端点 · 变量: ${namesZh}${schemeNote}`,
      valueEn: `Official endpoint · Vars: ${namesEn}${schemeNote}`,
      detailZh: '未设置第三方 ANTHROPIC_BASE_URL 或覆盖凭据变量；仅记录白名单变量名与代理协议前缀，绝不泄露具体地址或密钥。',
      detailEn: 'No custom ANTHROPIC_BASE_URL or API key/token overrides; only var names and proxy scheme prefix are recorded.',
    },
  };
}

function buildOauthNoProxyItem(scan) {
  const localEnv = scan?.deep?.localEnv;
  if (!localEnv) {
    return {
      measured: false,
      item: {
        id: 'oauth_noproxy',
        group: 'env',
        status: 'info',
        labelZh: 'OAuth 本地回环回调（NO_PROXY）',
        labelEn: 'OAuth Loopback Safety (NO_PROXY)',
        valueZh: '未采集本机环境变量',
        valueEn: 'Local env not inspected',
        detailZh: '未检查 NO_PROXY 对 localhost / 127.0.0.1 的豁免情况。',
        detailEn: 'NO_PROXY localhost exclusion was not inspected.',
      },
    };
  }

  if (localEnv.hasProxyEnv && localEnv.noProxyHasLocalhost === false) {
    return {
      measured: true,
      item: {
        id: 'oauth_noproxy',
        group: 'env',
        status: 'warn',
        labelZh: 'OAuth 本地回环回调（NO_PROXY）',
        labelEn: 'OAuth Loopback Safety (NO_PROXY)',
        valueZh: 'NO_PROXY 缺少 localhost / 127.0.0.1',
        valueEn: 'NO_PROXY misses localhost, 127.0.0.1',
        detailZh: '已设置代理环境变量但 NO_PROXY 未豁免 localhost / 127.0.0.1 / ::1，浏览器完成 OAuth 授权后本地回环回调可能经过代理导致登录失败。',
        detailEn: 'Proxy env vars are set without localhost/127.0.0.1/::1 in NO_PROXY; OAuth loopback callbacks may be routed via proxy and fail.',
      },
    };
  }

  if (localEnv.hasProxyEnv) {
    return {
      measured: true,
      item: {
        id: 'oauth_noproxy',
        group: 'env',
        status: 'pass',
        labelZh: 'OAuth 本地回环回调（NO_PROXY）',
        labelEn: 'OAuth Loopback Safety (NO_PROXY)',
        valueZh: 'NO_PROXY 已豁免本地回环地址',
        valueEn: 'NO_PROXY excludes loopback hosts',
        detailZh: 'NO_PROXY 已包含 localhost / 127.0.0.1 / ::1 或通配符，不影响本地 OAuth 回调端口。',
        detailEn: 'NO_PROXY covers localhost/127.0.0.1/::1, keeping OAuth loopback callbacks direct.',
      },
    };
  }

  return {
    measured: true,
    item: {
      id: 'oauth_noproxy',
      group: 'env',
      status: 'pass',
      labelZh: 'OAuth 本地回环回调（NO_PROXY）',
      labelEn: 'OAuth Loopback Safety (NO_PROXY)',
      valueZh: '未设置代理变量（回环直连正常）',
      valueEn: 'No proxy env vars (loopback direct)',
      detailZh: '未启用代理环境变量，本地 OAuth 回环回调不受影响。',
      detailEn: 'No proxy env vars active; OAuth loopback callbacks stay direct.',
    },
  };
}

function buildTimezoneClockItem(scan, ctx) {
  const localEnv = scan?.deep?.localEnv;
  const tz =
    localEnv?.systemTimezone ||
    Intl.DateTimeFormat().resolvedOptions().timeZone ||
    null;
  const offsetMin =
    typeof localEnv?.utcOffsetMinutes === 'number' && Number.isFinite(localEnv.utcOffsetMinutes)
      ? localEnv.utcOffsetMinutes
      : -new Date().getTimezoneOffset();
  const utcLabel = formatUtcOffset(offsetMin);
  const skew =
    typeof scan?.deep?.clockSkewSec === 'number' && Number.isFinite(scan.deep.clockSkewSec)
      ? Math.round(scan.deep.clockSkewSec)
      : null;

  const tzDisplay = tz ? `${tz} (${utcLabel})` : utcLabel;
  const exitTz = ctx.primaryReport?.geo?.primary?.timezone || null;
  const tzNoteZh = exitTz
    ? `出口定位时区 ${exitTz}（国内/工作时区仅如实对比，不作扣分项）`
    : '系统时区仅作客观展示，不因常见本地时区扣分';
  const tzNoteEn = exitTz
    ? `Exit timezone ${exitTz} (local working timezone is shown neutrally without penalty)`
    : 'Local working timezone is shown neutrally without penalty';

  if (skew === null) {
    return {
      measured: Boolean(tz),
      item: {
        id: 'timezone_clock',
        group: 'env',
        status: 'info',
        labelZh: '系统时区与时钟偏差',
        labelEn: 'System Timezone & Clock Skew',
        valueZh: `${tzDisplay} · 时钟偏差未测`,
        valueEn: `${tzDisplay} · clock skew N/A`,
        detailZh: `${tzNoteZh}；未拿到服务端标准时间戳，未能计算时钟偏差。`,
        detailEn: `${tzNoteEn}; server timestamp unavailable to measure clock skew.`,
      },
    };
  }

  const absSkew = Math.abs(skew);
  const signedSkew = `${skew >= 0 ? '+' : ''}${skew}s`;
  if (absSkew > 300) {
    return {
      measured: true,
      item: {
        id: 'timezone_clock',
        group: 'env',
        status: 'fail',
        labelZh: '系统时区与时钟偏差',
        labelEn: 'System Timezone & Clock Skew',
        valueZh: `${tzDisplay} · 时钟严重偏移 ${signedSkew}`,
        valueEn: `${tzDisplay} · severe clock skew ${signedSkew}`,
        detailZh: `本机时间与服务端标准时间相差 ${absSkew} 秒（> 300s），可能导致 TLS 证书、OAuth Token 或请求签名校验失败。`,
        detailEn: `System clock differs from server time by ${absSkew}s (> 300s), which can break TLS, OAuth tokens, and request signatures.`,
      },
    };
  }

  if (absSkew > 120) {
    return {
      measured: true,
      item: {
        id: 'timezone_clock',
        group: 'env',
        status: 'warn',
        labelZh: '系统时区与时钟偏差',
        labelEn: 'System Timezone & Clock Skew',
        valueZh: `${tzDisplay} · 时钟偏移 ${signedSkew}`,
        valueEn: `${tzDisplay} · clock skew ${signedSkew}`,
        detailZh: `本机时间与服务端标准时间相差 ${absSkew} 秒（> 120s），建议开启系统 NTP 自动校时；${tzNoteZh}。`,
        detailEn: `System clock differs from server time by ${absSkew}s (> 120s); enable NTP sync. ${tzNoteEn}.`,
      },
    };
  }

  return {
    measured: true,
    item: {
      id: 'timezone_clock',
      group: 'env',
      status: 'pass',
      labelZh: '系统时区与时钟偏差',
      labelEn: 'System Timezone & Clock Skew',
      valueZh: `${tzDisplay} · 时钟偏差 ${signedSkew}`,
      valueEn: `${tzDisplay} · clock skew ${signedSkew}`,
      detailZh: `时钟误差在 120 秒以内；${tzNoteZh}。`,
      detailEn: `Clock skew within 120s tolerance; ${tzNoteEn}.`,
    },
  };
}

function buildApiAuthProbeItem(scan) {
  const probe = scan?.probes?.anthropic;
  if (!probe) {
    return {
      measured: false,
      item: {
        id: 'api_auth_probe',
        group: 'service',
        status: 'info',
        labelZh: 'Anthropic API 鉴权层探测',
        labelEn: 'Anthropic API Auth Probe',
        valueZh: '未执行接口探测',
        valueEn: 'API probe not executed',
        detailZh: '未请求 api.anthropic.com/v1/models。',
        detailEn: 'Did not probe api.anthropic.com/v1/models.',
      },
    };
  }

  const latencyNote =
    typeof probe.latencyMs === 'number' && Number.isFinite(probe.latencyMs)
      ? ` · ${Math.round(probe.latencyMs)}ms`
      : '';

  if (probe.status === 401 || probe.status === 200) {
    return {
      measured: true,
      item: {
        id: 'api_auth_probe',
        group: 'service',
        status: 'pass',
        labelZh: 'Anthropic API 鉴权层探测',
        labelEn: 'Anthropic API Auth Probe',
        valueZh: `HTTP ${probe.status} · 已到达鉴权层${latencyNote}`,
        valueEn: `HTTP ${probe.status} · Auth layer reached${latencyNote}`,
        detailZh: `未附带凭证访问 /v1/models 返回 HTTP ${probe.status}，确认出口到达 Anthropic API 鉴权网关。`,
        detailEn: `Unauthenticated /v1/models probe returned HTTP ${probe.status}, confirming clean reachability to Anthropic's auth gateway.`,
      },
    };
  }

  if (probe.status === 403 || probe.blocked) {
    const hints = [];
    const hintsEn = [];
    if (probe.isRegionBlockHint) {
      hints.push('响应体提示地区/权限受限');
      hintsEn.push('region/access restriction hint');
    }
    if (probe.errorType) {
      hints.push(`errorType=${probe.errorType}`);
      hintsEn.push(`errorType=${probe.errorType}`);
    }
    const hintZh = hints.length > 0 ? `（${hints.join('，')}）` : '（在网关层被拒绝）';
    const hintEn = hintsEn.length > 0 ? ` (${hintsEn.join(', ')})` : ' (rejected at gateway)';
    return {
      measured: true,
      item: {
        id: 'api_auth_probe',
        group: 'service',
        status: 'fail',
        labelZh: 'Anthropic API 鉴权层探测',
        labelEn: 'Anthropic API Auth Probe',
        valueZh: `HTTP 403 · 请求被拒绝${hintZh}${latencyNote}`,
        valueEn: `HTTP 403 · Blocked${hintEn}${latencyNote}`,
        detailZh: 'api.anthropic.com/v1/models 返回 403，当前出口地区或 IP 已被接口侧直接拦截。',
        detailEn: 'api.anthropic.com/v1/models returned HTTP 403; current egress is blocked at the API gateway.',
      },
    };
  }

  if (probe.status === 429) {
    return {
      measured: true,
      item: {
        id: 'api_auth_probe',
        group: 'service',
        status: 'warn',
        labelZh: 'Anthropic API 鉴权层探测',
        labelEn: 'Anthropic API Auth Probe',
        valueZh: `HTTP 429 · 触发速率限制${latencyNote}`,
        valueEn: `HTTP 429 · Rate limited${latencyNote}`,
        detailZh: '接口网关可达，但当前共享出口触发了 429 速率限制。',
        detailEn: 'API gateway is reachable, but shared egress hit HTTP 429 rate limiting.',
      },
    };
  }

  if (probe.status === 0 || probe.ok === false) {
    return {
      measured: true,
      item: {
        id: 'api_auth_probe',
        group: 'service',
        status: 'fail',
        labelZh: 'Anthropic API 鉴权层探测',
        labelEn: 'Anthropic API Auth Probe',
        valueZh: `不可达（${probe.error || `HTTP ${probe.status || 0}`}）${latencyNote}`,
        valueEn: `Unreachable (${probe.error || `HTTP ${probe.status || 0}`})${latencyNote}`,
        detailZh: '无法与 api.anthropic.com 建立正常 HTTPS 连接，请排查本地 DNS、代理或网络连通性。',
        detailEn: 'Failed to establish HTTPS connection to api.anthropic.com; check DNS, proxy, or network path.',
      },
    };
  }

  return {
    measured: true,
    item: {
      id: 'api_auth_probe',
      group: 'service',
      status: 'warn',
      labelZh: 'Anthropic API 鉴权层探测',
      labelEn: 'Anthropic API Auth Probe',
      valueZh: `HTTP ${probe.status} (${probe.verdict || 'other'})${latencyNote}`,
      valueEn: `HTTP ${probe.status} (${probe.verdict || 'other'})${latencyNote}`,
      detailZh: `api.anthropic.com 返回非预期的 HTTP ${probe.status}。`,
      detailEn: `api.anthropic.com returned unexpected HTTP ${probe.status}.`,
    },
  };
}

function buildOfficialStatusItem(scan) {
  const cs = scan?.probes?.claudeStatus;
  if (!cs || !cs.ok) {
    return {
      measured: false,
      item: {
        id: 'official_status',
        group: 'service',
        status: 'info',
        labelZh: 'Claude 官方服务状态',
        labelEn: 'Claude Official Service Status',
        valueZh: '暂未获取到官方状态',
        valueEn: 'Official status unavailable',
        detailZh: `未能读取 ipqc.cc/api/claude-status（${cs?.error || '未返回'}），不影响其余网络诊断。`,
        detailEn: `Could not fetch ipqc.cc/api/claude-status (${cs?.error || 'unavailable'}); local checks unaffected.`,
      },
    };
  }

  const indicator = typeof cs.indicator === 'string' ? cs.indicator.toLowerCase() : 'none';
  const desc = cs.description || 'All Systems Operational';

  if (!indicator || indicator === 'none' || indicator === 'operational') {
    return {
      measured: true,
      item: {
        id: 'official_status',
        group: 'service',
        status: 'pass',
        labelZh: 'Claude 官方服务状态',
        labelEn: 'Claude Official Service Status',
        valueZh: `正常（${desc}）`,
        valueEn: `Operational (${desc})`,
        detailZh: 'status.claude.com 当前无全网故障通报，如遇报错可优先排查本地网络与账号状态。',
        detailEn: 'status.claude.com reports no active outage; investigate local network or account state if errors occur.',
      },
    };
  }

  if (indicator === 'minor' || indicator === 'maintenance') {
    return {
      measured: true,
      item: {
        id: 'official_status',
        group: 'service',
        status: 'warn',
        labelZh: 'Claude 官方服务状态',
        labelEn: 'Claude Official Service Status',
        valueZh: `轻度波动 · ${cs.indicator}（${desc}）`,
        valueEn: `Degraded · ${cs.indicator} (${desc})`,
        detailZh: 'Anthropic 官方状态页正报告部分性能下降或维护，连接波动可能源于官方侧。',
        detailEn: 'status.claude.com reports minor degradation or maintenance; instability may be upstream.',
      },
    };
  }

  return {
    measured: true,
    item: {
      id: 'official_status',
      group: 'service',
      status: 'fail',
      labelZh: 'Claude 官方服务状态',
      labelEn: 'Claude Official Service Status',
      valueZh: `官方服务故障 · ${cs.indicator}（${desc}）`,
      valueEn: `Service outage · ${cs.indicator} (${desc})`,
      detailZh: 'status.claude.com 正在报告较严重的服务中断，建议等待官方恢复后再重试请求。',
      detailEn: 'status.claude.com reports a major/critical outage; wait for upstream recovery.',
    },
  };
}

function buildBrowserPairingItem() {
  return {
    measured: false,
    item: {
      id: 'browser_pairing',
      group: 'service',
      status: 'info',
      labelZh: '网页端 21 项环境与泄露补全',
      labelEn: 'Web 21-Item Browser & Leak Pairing',
      valueZh: '待网页联动（WebRTC / DNS / Canvas 需浏览器实测）',
      valueEn: 'Pending web pairing (WebRTC / DNS / Canvas)',
      detailZh: '访问 https://ipqc.cc/claude 生成联动令牌并运行 ipqc --link <token>，可将本终端核对与网页端 WebRTC/DNS 泄露检测拼合为完整报告。',
      detailEn: 'Open https://ipqc.cc/en/claude for a pairing token and run ipqc --link <token> to combine terminal checks with browser WebRTC/DNS/Canvas checks.',
    },
  };
}

export function buildClaudeDoctorReport(scan, options = {}) {
  void options;
  const ctx = resolvePrimaryExit(scan);

  const built = [
    buildAnthropicExitItem(ctx),
    buildDualIspItem(ctx.primaryReport),
    buildRadarNeighborItem(ctx.primaryReport),
    buildDomainParityItem(scan),
    buildTunTakeoverItem(scan, ctx),
    buildIpv6StackItem(scan, ctx),
    buildEnvRelayItem(scan),
    buildOauthNoProxyItem(scan),
    buildTimezoneClockItem(scan, ctx),
    buildApiAuthProbeItem(scan),
    buildOfficialStatusItem(scan),
    buildBrowserPairingItem(),
  ];

  const items = built.map((entry) => entry.item);
  const measuredCount = built.filter((entry) => entry.measured).length;
  const failCount = items.filter((item) => item.status === 'fail').length;
  const warnCount = items.filter((item) => item.status === 'warn').length;

  return {
    totalChecks: 12,
    measuredCount,
    issueCount: failCount + warnCount,
    failCount,
    warnCount,
    primaryExitIp: ctx.primaryExitIp,
    primaryExitSource: ctx.primaryExitSource,
    items,
  };
}
