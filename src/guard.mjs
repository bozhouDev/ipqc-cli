function isBackboneTransitReport(report) {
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

function isIspUnverifiedReport(report) {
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

export function evaluateClaudeGuard(scan, options = {}) {
  const strict = Boolean(options.strict || options.blockOnUnsupported);
  const minScore =
    typeof options.minScore === 'number' && !Number.isNaN(options.minScore)
      ? options.minScore
      : null;

  const report = scan?.claudeReport || scan?.report || null;
  const flags = report?.flags || {};
  const scoreValue =
    typeof report?.score?.value === 'number' && Number.isFinite(report.score.value)
      ? report.score.value
      : null;
  const isPrivateOrBogon = Boolean(report?.isPrivate || flags.isBogon);
  const isInsufficientScore = Boolean(
    report && !isPrivateOrBogon && (report.score?.insufficientEvidence || scoreValue === null)
  );
  const isBackboneTransit = isBackboneTransitReport(report);
  const isIspUnverified = isIspUnverifiedReport(report);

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

  if (isPrivateOrBogon) {
    if (minScore !== null) {
      reasons.push(`Private/reserved IP has no public purity score (--min-score ${minScore} required)`);
    } else {
      warnings.push('Private or reserved IP address; public purity score is not applicable');
    }
  } else if (isInsufficientScore) {
    if (minScore !== null) {
      reasons.push(`Purity score unavailable (insufficient evidence) while --min-score ${minScore} is required`);
    } else {
      warnings.push('Purity score unavailable (insufficient evidence); treat egress cautiously');
    }
  } else if (minScore !== null && scoreValue !== null && scoreValue < minScore) {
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
  if (isBackboneTransit) {
    warnings.push('Backbone / transit ASN detected (non-residential wholesale network)');
  }
  if (isIspUnverified) {
    warnings.push('ISP network without verified residential access evidence (isp_unverified)');
  }
  if (flags.isVpn || flags.isProxy || flags.isRelay || flags.isBotProxy) {
    warnings.push('Proxy / VPN / Relay signal present');
  }
  if (!report && scan?.reportError) {
    warnings.push(`ipqc.cc lookup unavailable (${scan.reportError})`);
  }

  const localEnv = scan?.deep?.localEnv;
  if (localEnv?.baseUrlStatus === 'custom') {
    warnings.push('Custom ANTHROPIC_BASE_URL set; API traffic routes via non-official endpoint');
  }
  if (localEnv?.hasProxyEnv && localEnv?.noProxyHasLocalhost === false) {
    warnings.push('NO_PROXY misses localhost/127.0.0.1 (OAuth loopback callbacks may route via proxy)');
  }

  const doctorItems = Array.isArray(scan?.doctor?.items) ? scan.doctor.items : [];
  const findDoctorItem = (id) => doctorItems.find((item) => item?.id === id);
  const domainParity = findDoctorItem('domain_parity');
  if (
    domainParity &&
    (domainParity.status === 'warn' || domainParity.status === 'fail') &&
    !scan?.splitRouting?.detected
  ) {
    warnings.push('Anthropic domain parity warning: endpoints resolved via differing exits or partial failure');
  }
  const tunTakeover = findDoctorItem('tun_takeover');
  if (tunTakeover && (tunTakeover.status === 'warn' || tunTakeover.status === 'fail')) {
    warnings.push('Env-only proxy or routing split detected: direct baseline differs from API exit');
  }
  const ipv6Stack = findDoctorItem('ipv6_stack');
  if (ipv6Stack && (ipv6Stack.status === 'warn' || ipv6Stack.status === 'fail')) {
    warnings.push('Terminal IPv6 egress differs in country or carries risk signals');
  }
  const timezoneClock = findDoctorItem('timezone_clock');
  if (timezoneClock && (timezoneClock.status === 'warn' || timezoneClock.status === 'fail')) {
    warnings.push('System clock skew exceeds 120s relative to server time');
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
