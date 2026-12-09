export function evaluateClaudeGuard(scan, options = {}) {
  const strict = Boolean(options.strict || options.blockOnUnsupported);
  const minScore =
    typeof options.minScore === 'number' && !Number.isNaN(options.minScore)
      ? options.minScore
      : null;

  const report = scan?.claudeReport || scan?.report || null;
  const flags = report?.flags || {};
  const scoreValue = typeof report?.score?.value === 'number' ? report.score.value : null;

  const reasons = [];
  const warnings = [];

  const anthropic = scan?.probes?.anthropic;
  if (anthropic && (anthropic.status === 403 || anthropic.blocked)) {
    reasons.push('api.anthropic.com returned HTTP 403');
  } else if (anthropic && anthropic.ok === false) {
    warnings.push(`api.anthropic.com unreachable (${anthropic.error || `HTTP ${anthropic.status}`})`);
  }

  if (flags.isTor) {
    reasons.push('Egress IP is flagged as a Tor exit node');
  }
  if (flags.inSpamhausDrop) {
    reasons.push('Egress IP matches Spamhaus DROP list');
  }
  if (flags.inAsnDrop) {
    reasons.push('Egress ASN matches Spamhaus ASN-DROP list');
  }

  const dnsblHits = Array.isArray(flags.effectiveDnsblHits) ? flags.effectiveDnsblHits.length : 0;
  const ipsumHits = typeof flags.ipsumHits === 'number' ? flags.ipsumHits : 0;
  if (dnsblHits >= 2 || ipsumHits >= 3) {
    reasons.push(`Multiple blacklist hits (DNSBL=${dnsblHits}, IPsum=${ipsumHits})`);
  } else if (dnsblHits === 1 || ipsumHits > 0) {
    warnings.push(`Blacklist feed hit present (DNSBL=${dnsblHits}, IPsum=${ipsumHits})`);
  }

  if (minScore !== null && scoreValue !== null && scoreValue < minScore) {
    reasons.push(`Purity score ${scoreValue} is below --min-score ${minScore}`);
  } else if (scoreValue !== null && scoreValue < 60) {
    warnings.push(`Low purity score (${scoreValue}/100)`);
  }

  if (scan?.splitRouting?.detected) {
    warnings.push('Split routing detected: default egress IP differs from claude.ai egress IP');
  }
  if (flags.isDatacenter) {
    warnings.push('Datacenter / cloud ASN detected');
  }
  if (flags.isVpn || flags.isProxy || flags.isRelay || flags.isBotProxy) {
    warnings.push('Proxy / VPN / Relay signal present');
  }
  if (!report && scan?.reportError) {
    warnings.push(`ipqc.cc lookup unavailable (${scan.reportError})`);
  }

  const blocked = strict && reasons.length > 0;
  const level = reasons.length > 0 ? (strict ? 'block' : 'risk') : warnings.length > 0 ? 'warn' : 'pass';

  return {
    ok: !blocked,
    blocked,
    exitCode: blocked ? 2 : 0,
    level,
    reasons,
    warnings,
  };
}
