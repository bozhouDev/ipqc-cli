import { CLI_VERSION } from './probes.mjs';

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

function maybeMask(ip, mask) {
  if (!ip) return 'unknown';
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

function formatScoreText(report) {
  if (!report?.score) return 'N/A';
  const { value, label } = report.score;
  return `${value}/100${label ? ` (${label})` : ''}`;
}

function formatAsnText(report) {
  if (!report?.asn?.asn) return 'Unknown';
  const org = report.asn.org ? ` ${report.asn.org}` : '';
  return `AS${report.asn.asn}${org}`;
}

function formatGeoText(report) {
  const primary = report?.geo?.primary;
  if (!primary) return 'Unknown';
  return [primary.countryCode, primary.countryName, primary.city].filter(Boolean).join(' · ');
}

function collectActiveFlags(report) {
  const f = report?.flags;
  if (!f) return [];
  const active = [];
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
  if (Array.isArray(f.effectiveDnsblHits) && f.effectiveDnsblHits.length > 0) {
    active.push(`DNSBL(${f.effectiveDnsblHits.join(',')})`);
  }
  if (typeof f.ipsumHits === 'number' && f.ipsumHits > 0) {
    active.push(`IPsum(${f.ipsumHits})`);
  }
  return active;
}

function reportPageUrl(scan, mask) {
  if (scan?.mode === 'claude' || scan?.mode === 'hook') {
    return 'https://ipqc.cc/claude';
  }
  const ip = scan?.targetIp || scan?.report?.ip;
  if (ip && !mask) {
    return `https://ipqc.cc/?ip=${encodeURIComponent(ip)}`;
  }
  return 'https://ipqc.cc/';
}

export function formatHookLine(scan, guard, options = {}) {
  const mask = Boolean(options.mask);
  const report = scan?.claudeReport || scan?.report;
  const displayIp = maybeMask(scan?.splitRouting?.detected ? scan.splitRouting.claudeIp : scan?.targetIp || report?.ip, mask);
  const asnShort = report?.asn?.asn ? `AS${report.asn.asn}` : 'AS?';
  const country = report?.geo?.primary?.countryCode || '??';
  const score = report?.score?.value !== undefined ? `${report.score.value}/100` : 'N/A';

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
  const primaryLine = `[ipqc] ${displayIp} (${asnShort}, ${country}) | score ${score} | ${claudePart} | ${apiPart}${splitPart} | guard: ${verdict}${cachePart} | ${reportPageUrl(scan, mask)}`;

  const details = [...(guard?.reasons || []), ...(guard?.warnings || [])];
  if (guard?.blocked && details.length > 0) {
    return `${primaryLine}\n[ipqc-guard] ${details.join('; ')}`;
  }
  return primaryLine;
}

export function formatTextReport(scan, guard, options = {}) {
  const mask = Boolean(options.mask);
  const color = useAnsiColor(options);
  const report = scan?.report;
  const claudeReport = scan?.claudeReport;
  const activeReport = claudeReport || report;

  const lines = [];
  const headerTag = scan?.cacheHit ? ' (cached)' : '';
  lines.push(paint(`ipqc-cli v${CLI_VERSION} — ${scan?.mode || 'check'}${headerTag}`, '1;36', color));
  lines.push('');

  if (scan?.targetIp || report?.ip) {
    lines.push(`  Target IP   : ${maybeMask(scan.targetIp || report?.ip, mask)}`);
  }
  if (report) {
    lines.push(`  Purity Score: ${formatScoreText(report)}`);
    lines.push(`  IP Type     : ${report.ipTypeLabel || report.ipType || 'Unknown'}`);
    lines.push(`  ASN         : ${formatAsnText(report)}`);
    lines.push(`  Geo         : ${formatGeoText(report)}`);
    if (report.nativeCheck?.label) {
      lines.push(`  Native Check: ${report.nativeCheck.label}`);
    }
    if (report.neighbor?.summary) {
      lines.push(`  Neighbors   : ${report.neighbor.summary}`);
    }
  } else if (scan?.reportError) {
    lines.push(`  ipqc.cc API : unavailable (${scan.reportError})`);
  }

  if (scan?.splitRouting?.detected) {
    lines.push('');
    lines.push(paint('  [!] Split-Routing Detected', '1;33', color));
    lines.push(`      Default Egress : ${maybeMask(scan.splitRouting.defaultIp, mask)}`);
    lines.push(`      claude.ai Edge : ${maybeMask(scan.splitRouting.claudeIp, mask)}`);
    if (claudeReport) {
      lines.push(`      Claude IP Score: ${formatScoreText(claudeReport)} (${formatAsnText(claudeReport)})`);
    }
  }

  const activeFlags = collectActiveFlags(activeReport);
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
        `    claude.ai trace   : ${t.ok ? `OK (${maybeMask(t.ip, mask)}, ${t.loc || '?'} / ${t.colo || '?'})` : `FAIL (${t.error})`}`
      );
    }
    if (scan.probes?.anthropic) {
      const p = scan.probes.anthropic;
      lines.push(`    api.anthropic.com : ${p.verdict} (HTTP ${p.status})`);
    }
    if (scan.traces?.chatgpt) {
      const t = scan.traces.chatgpt;
      lines.push(
        `    chatgpt.com trace : ${t.ok ? `OK (${maybeMask(t.ip, mask)}, ${t.loc || '?'} / ${t.colo || '?'})` : `FAIL (${t.error})`}`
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
      lines.push(`    - [BLOCK] ${r}`);
    }
    for (const w of guard.warnings) {
      lines.push(`    - [WARN]  ${w}`);
    }
  }

  lines.push('');
  lines.push(`  More details: ${reportPageUrl(scan, mask)}`);
  lines.push('  Note: Network/IP signals only; account history and billing are separate.');
  return lines.join('\n');
}

export function formatMarkdownReport(scan, guard, options = {}) {
  const mask = Boolean(options.mask);
  const report = scan?.claudeReport || scan?.report;
  const displayIp = maybeMask(
    scan?.splitRouting?.detected ? scan.splitRouting.claudeIp : scan?.targetIp || report?.ip,
    mask
  );
  const flags = collectActiveFlags(report);

  const rows = [
    `| Dimension | Result |`,
    `| --- | --- |`,
    `| Egress IP | \`${displayIp}\` |`,
    `| Purity Score | ${formatScoreText(report)} |`,
    `| IP Type | ${report?.ipTypeLabel || report?.ipType || 'Unknown'} |`,
    `| ASN | ${formatAsnText(report)} |`,
    `| Geo (Primary) | ${formatGeoText(report)} |`,
    `| Native Check | ${report?.nativeCheck?.label || 'N/A'} |`,
    `| Risk Flags | ${flags.length > 0 ? flags.join(', ') : 'None'} |`,
  ];

  if (scan?.splitRouting?.detected) {
    rows.push(
      `| Split Routing | Detected (default \`${maybeMask(scan.splitRouting.defaultIp, mask)}\` vs claude \`${maybeMask(scan.splitRouting.claudeIp, mask)}\`) |`
    );
  }
  if (scan?.traces?.claude) {
    const t = scan.traces.claude;
    rows.push(`| claude.ai Trace | ${t.ok ? `OK (${t.loc || '?'} / ${t.colo || '?'})` : `FAIL (${t.error})`} |`);
  }
  if (scan?.probes?.anthropic) {
    rows.push(`| api.anthropic.com | ${scan.probes.anthropic.verdict} (HTTP ${scan.probes.anthropic.status}) |`);
  }
  if (scan?.probes?.openai) {
    rows.push(`| api.openai.com | ${scan.probes.openai.verdict} (HTTP ${scan.probes.openai.status}) |`);
  }
  if (scan?.probes?.gemini) {
    rows.push(`| Gemini API | ${scan.probes.gemini.verdict} (HTTP ${scan.probes.gemini.status}) |`);
  }
  if (guard) {
    rows.push(`| Guard Verdict | **${guard.level.toUpperCase()}** |`);
  }

  const linkLabel =
    scan?.mode === 'claude' || scan?.mode === 'hook'
      ? '[Claude IP 诊断与环境排查 · ipqc.cc/claude](https://ipqc.cc/claude)'
      : `[IP 纯净度完整报告 · ipqc.cc](${reportPageUrl(scan, mask)})`;

  return [
    `### IP Purity & Egress Report (\`${displayIp}\`)`,
    '',
    ...rows,
    '',
    `> Generated by [ipqc-cli](https://github.com/bozhouDev/ipqc-cli) · ${linkLabel} · Network-layer signals only (account & billing state are separate).`,
  ].join('\n');
}

export function formatJsonReport(scan, guard, options = {}) {
  const mask = Boolean(options.mask);
  const clone = structuredClone(scan);

  if (mask) {
    if (clone.targetIp) clone.targetIp = maskIp(clone.targetIp);
    if (clone.whoami?.ip) clone.whoami.ip = maskIp(clone.whoami.ip);
    if (clone.report?.ip) clone.report.ip = maskIp(clone.report.ip);
    if (clone.claudeReport?.ip) clone.claudeReport.ip = maskIp(clone.claudeReport.ip);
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
