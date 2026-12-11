import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { makeCacheKey, readCacheEntry, writeCacheEntry } from '../src/cache.mjs';
import { HELP_TEXT, parseArgs, runCli } from '../src/cli.mjs';
import {
  CLAUDE_UNSUPPORTED_COUNTRIES,
  buildClaudeDoctorReport,
  classifyDualIspReport,
} from '../src/doctor.mjs';
import {
  formatHookLine,
  formatJsonReport,
  formatLinkJsonReport,
  formatLinkMarkdownReport,
  formatLinkTextReport,
  formatMarkdownReport,
  formatPtrText,
  formatScoreText,
  formatTextReport,
  maskIp,
  maskPtrHostname,
  reportPageUrl,
} from '../src/format.mjs';
import { evaluateClaudeGuard } from '../src/guard.mjs';
import {
  ALLOWED_PROXY_ENV_NAMES,
  assertSafeDirectProbeUrl,
  createEnvAwareFetch,
  inspectLocalClaudeEnv,
  probeDirectNoProxyWhoami,
  probeIpv6Whoami,
} from '../src/net-env.mjs';
import {
  CLI_VERSION,
  collectCliDeepPayload,
  fetchClaudeServiceStatus,
  linkCliSession,
  normalizeLinkToken,
  parseCloudflareTrace,
  probeAnthropicModels,
  runEgressScan,
  runTargetIpScan,
} from '../src/probes.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function makeReport(overrides = {}) {
  return {
    ip: '198.51.100.42',
    version: 4,
    isPrivate: false,
    score: {
      value: 85,
      label: '纯净',
      insufficientEvidence: false,
      breakdown: [
        {
          id: 'datacenter_type',
          label: '数据中心 / 云机房段（Example Cloud）',
          delta: -15,
          source: '离线云厂商/机房库',
        },
      ],
    },
    ipType: 'datacenter',
    ipTypeLabel: '数据中心/机房',
    ipTypeReasonCode: 'known_datacenter',
    ipTypeEvidence: 'AS64512 Example Cloud Inc. · 离线云厂商库命中',
    ptr: {
      status: 'found',
      hostname: 'c-198-51-100-42.edge.example-cloud.net',
      forwardConfirmed: true,
      ownershipVerified: false,
    },
    asn: { asn: 64512, org: 'Example Cloud Inc.' },
    geo: { primary: { countryCode: 'US', countryName: '美国', city: 'Los Angeles' } },
    nativeCheck: { label: '疑似原生', registeredCountry: 'US', locatedCountry: 'US' },
    neighbor: {
      cidr24: '198.51.100.0/24',
      flaggedCount: 0,
      summary: '同 /24 网段内未发现命中公开高置信黑名单的异常邻居',
    },
    flags: {
      isTor: false,
      inSpamhausDrop: false,
      inAsnDrop: false,
      ipsumHits: 0,
      inBitwire: false,
      isBotProxy: false,
      effectiveDnsblHits: [],
      isVpn: false,
      isProxy: false,
      isRelay: false,
      isAbuser: false,
      isDatacenter: false,
      isBogon: false,
    },
    ...overrides,
  };
}

test('parseCloudflareTrace parses key=value fields and rejects empty payloads', () => {
  const sample = [
    'fl=21f108',
    'h=claude.ai',
    'ip=198.51.100.42',
    'ts=1733731200.123',
    'loc=US',
    'colo=LAX',
    'warp=off',
  ].join('\n');

  const parsed = parseCloudflareTrace(sample);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.ip, '198.51.100.42');
  assert.equal(parsed.loc, 'US');
  assert.equal(parsed.colo, 'LAX');
  assert.equal(parsed.warp, 'off');

  const invalid = parseCloudflareTrace('foo=bar\n');
  assert.equal(invalid.ok, false);
});

test('maskIp and maskPtrHostname mask IPv4, IPv6, and PTR hostnames safely', () => {
  assert.equal(maskIp('198.51.100.42'), '198.51.x.x');
  assert.equal(maskIp('1.1.1.1'), '1.1.x.x');
  assert.equal(maskIp('2001:db8:85a3::8a2e:370:7334'), '2001:db8::xxxx');
  assert.equal(maskIp('2001:db8::1'), '2001:db8::xxxx');
  assert.equal(maskIp('::1'), '::xxxx');
  assert.equal(maskIp(''), 'unknown');

  assert.equal(maskPtrHostname('c-198-51-100-42.hsd1.ca.comcast.net', true), '***.comcast.net');
  assert.equal(maskPtrHostname('p1234.ipngn.ocn.ne.jp', true), '***.ocn.ne.jp');
  assert.equal(maskPtrHostname('x.ns.gin.ntt.net', false), 'x.ns.gin.ntt.net');
  assert.equal(maskPtrHostname('198.51.100.42', true), '***');
});

test('evaluateClaudeGuard distinguishes pass, warn, risk, strict block, backbone_transit, isp_unverified, and null score', () => {
  const cleanResidentialScan = {
    report: makeReport({
      ipType: 'residential',
      ipTypeLabel: '住宅家宽',
      ipTypeReasonCode: 'known_residential_whitelist',
      score: { value: 94, label: '极度纯净', insufficientEvidence: false, breakdown: [] },
    }),
    splitRouting: { detected: false },
    probes: { anthropic: { ok: true, status: 401, blocked: false } },
  };
  assert.equal(evaluateClaudeGuard(cleanResidentialScan).level, 'pass');
  assert.equal(evaluateClaudeGuard(cleanResidentialScan).exitCode, 0);

  // Pure backbone transit (e.g. NTT / Cogent / Level 3) MUST NOT pass
  const backboneScan = {
    report: makeReport({
      ipType: 'business',
      ipTypeLabel: '骨干网 · 非家宽',
      ipTypeReasonCode: 'backbone_transit',
      score: {
        value: 85,
        label: '纯净',
        insufficientEvidence: false,
        breakdown: [{ id: 'backbone_transit', label: '骨干转接 / 批发网络', delta: -15 }],
      },
      flags: { ...makeReport().flags, isDatacenter: false },
    }),
    splitRouting: { detected: false },
    probes: { anthropic: { ok: true, status: 401, blocked: false } },
  };
  const backboneGuard = evaluateClaudeGuard(backboneScan);
  assert.notEqual(backboneGuard.level, 'pass');
  assert.equal(backboneGuard.level, 'warn');
  assert.ok(backboneGuard.warnings.some((w) => /backbone|transit/i.test(w)));

  // isp_unverified MUST emit a cautious warning rather than silent pass
  const unverifiedIspScan = {
    report: makeReport({
      ipType: 'isp_unverified',
      ipTypeLabel: '运营商网络 · 未确认家宽',
      ipTypeReasonCode: 'isp_unverified',
      score: {
        value: 92,
        label: '极度纯净',
        insufficientEvidence: false,
        breakdown: [{ id: 'isp_unverified', label: '运营商网络 · 未确认家宽', delta: -8 }],
      },
      flags: { ...makeReport().flags, isDatacenter: false },
    }),
    splitRouting: { detected: false },
  };
  const unverifiedGuard = evaluateClaudeGuard(unverifiedIspScan);
  assert.equal(unverifiedGuard.level, 'warn');
  assert.ok(unverifiedGuard.warnings.some((w) => /isp_unverified/i.test(w)));

  // Insufficient evidence (score.value === null) warns by default and blocks under --strict --min-score
  const insufficientScan = {
    report: makeReport({
      ipType: 'unknown',
      ipTypeLabel: '未知类型',
      ipTypeReasonCode: 'unknown',
      score: {
        value: null,
        grade: 'insufficient',
        label: '证据不足',
        insufficientEvidence: true,
        breakdown: [{ id: 'insufficient_evidence', label: '有效信号源不足', delta: 0 }],
      },
    }),
    splitRouting: { detected: false },
  };
  const insufficientGuard = evaluateClaudeGuard(insufficientScan);
  assert.equal(insufficientGuard.level, 'warn');
  assert.ok(insufficientGuard.warnings.some((w) => /insufficient evidence/i.test(w)));

  const strictInsufficientGuard = evaluateClaudeGuard(insufficientScan, {
    strict: true,
    minScore: 60,
  });
  assert.equal(strictInsufficientGuard.level, 'block');
  assert.equal(strictInsufficientGuard.blocked, true);
  assert.equal(strictInsufficientGuard.exitCode, 2);

  // Anthropic 403 / Tor / low score checks
  const nonStrict403 = {
    ...cleanResidentialScan,
    probes: { anthropic: { ok: true, status: 403, blocked: true } },
  };
  const softGuard = evaluateClaudeGuard(nonStrict403, { strict: false });
  assert.equal(softGuard.level, 'risk');
  assert.equal(softGuard.blocked, false);
  assert.equal(softGuard.exitCode, 0);

  const strict403 = evaluateClaudeGuard(nonStrict403, { strict: true });
  assert.equal(strict403.level, 'block');
  assert.equal(strict403.blocked, true);
  assert.equal(strict403.exitCode, 2);

  const torScan = {
    ...cleanResidentialScan,
    report: makeReport({
      flags: { ...makeReport().flags, isTor: true },
    }),
  };
  assert.equal(evaluateClaudeGuard(torScan, { blockOnUnsupported: true }).exitCode, 2);

  const lowScoreScan = {
    ...cleanResidentialScan,
    report: makeReport({ score: { value: 48, label: '风险偏高', breakdown: [] } }),
  };
  assert.equal(evaluateClaudeGuard(lowScoreScan, { strict: true, minScore: 60 }).exitCode, 2);
});

test('score.value === null never renders null/100 across all formatters', () => {
  const nullReport = makeReport({
    score: {
      value: null,
      grade: 'insufficient',
      label: '证据不足',
      insufficientEvidence: true,
      breakdown: [{ id: 'insufficient_evidence', label: '有效信号源不足', delta: 0, source: 'IPQC 评分规则' }],
    },
  });
  const scan = {
    mode: 'ip',
    targetIp: '198.51.100.42',
    report: nullReport,
    claudeReport: null,
    splitRouting: { detected: false },
    traces: {},
    probes: {},
  };
  const guard = evaluateClaudeGuard(scan);

  assert.equal(formatScoreText(nullReport), '—（证据不足）');
  assert.equal(formatScoreText(nullReport, { lang: 'en' }), 'N/A (insufficient evidence)');

  const textZh = formatTextReport(scan, guard, { color: false });
  const textEn = formatTextReport(scan, guard, { color: false, lang: 'en' });
  const mdZh = formatMarkdownReport(scan, guard);
  const mdEn = formatMarkdownReport(scan, guard, { lang: 'en' });
  const hookZh = formatHookLine(scan, guard);
  const hookEn = formatHookLine(scan, guard, { lang: 'en' });

  for (const output of [textZh, textEn, mdZh, mdEn, hookZh, hookEn]) {
    assert.equal(output.includes('null/100'), false, `Unexpected null/100 in output:\n${output}`);
    assert.equal(output.includes('null / 100'), false, `Unexpected null / 100 in output:\n${output}`);
  }
  assert.ok(textZh.includes('—（证据不足）'));
  assert.ok(textEn.includes('N/A (insufficient evidence)'));
  assert.ok(mdZh.includes('—（证据不足）'));
  assert.ok(mdEn.includes('N/A (insufficient evidence)'));
  assert.ok(hookZh.includes('—（证据不足）'));
  assert.ok(hookEn.includes('N/A (insufficient evidence)'));
});

test('formatters output unified Chinese --md card with PTR/breakdown, canonical links, and full --mask redaction', () => {
  const scan = {
    mode: 'ip',
    targetIp: '198.51.100.42',
    cacheHit: false,
    whoami: null,
    report: makeReport({ ip: '198.51.100.42' }),
    claudeReport: null,
    splitRouting: { detected: false, defaultIp: null, claudeIp: null },
    traces: {},
    probes: {},
  };
  const guard = evaluateClaudeGuard(scan);

  // Even when mask is false, source URL MUST be canonical (never /?ip=...)
  assert.equal(reportPageUrl(scan), 'https://ipqc.cc/');
  assert.equal(reportPageUrl({ mode: 'claude', targetIp: '198.51.100.42' }), 'https://ipqc.cc/claude');
  assert.equal(reportPageUrl({ mode: 'link' }), 'https://ipqc.cc/cli');

  const mdUnmasked = formatMarkdownReport(scan, guard, { mask: false });
  assert.equal(mdUnmasked.includes('/?ip='), false);
  assert.ok(mdUnmasked.includes('https://ipqc.cc/'));
  assert.ok(mdUnmasked.includes('| 检测维度 | 结果 |'));
  assert.ok(mdUnmasked.includes('PTR 反向解析'));
  assert.ok(mdUnmasked.includes('扣分与证据明细'));
  assert.ok(mdUnmasked.includes('c-198-51-100-42.edge.example-cloud.net'));
  assert.equal(/\bv1\.[0-9]+\b/i.test(mdUnmasked), false);

  const textUnmasked = formatTextReport(scan, guard, { mask: false, color: false });
  assert.equal(textUnmasked.includes('/?ip='), false);
  assert.ok(textUnmasked.includes('https://ipqc.cc/'));

  const mdMasked = formatMarkdownReport(scan, guard, { mask: true });
  assert.ok(mdMasked.includes('198.51.x.x'));
  assert.ok(mdMasked.includes('***.example-cloud.net'));
  assert.equal(mdMasked.includes('198.51.100.42'), false);
  assert.equal(mdMasked.includes('c-198-51-100-42'), false);

  const claudeScan = {
    ...scan,
    mode: 'claude',
    traces: { claude: { ok: true, ip: '198.51.100.42', loc: 'US', colo: 'LAX' } },
    probes: { anthropic: { ok: true, status: 401, verdict: 'reachable' } },
  };
  const mdClaude = formatMarkdownReport(claudeScan, guard, { mask: true });
  assert.ok(mdClaude.includes('https://ipqc.cc/claude'));
  assert.equal(mdClaude.includes('/?ip='), false);

  const hookLine = formatHookLine(claudeScan, guard, { mask: true });
  assert.ok(hookLine.includes('198.51.x.x'));
  assert.equal(hookLine.includes('198.51.100.42'), false);
  assert.ok(hookLine.includes('https://ipqc.cc/claude'));

  const jsonStr = formatJsonReport(claudeScan, guard, { mask: true });
  assert.equal(jsonStr.includes('198.51.100.42'), false);
  assert.equal(jsonStr.includes('c-198-51-100-42'), false);
  assert.ok(jsonStr.includes('198.51.x.x'));
  assert.ok(jsonStr.includes('***.example-cloud.net'));

  assert.equal(formatPtrText({ status: 'nxdomain', hostname: null }, { lang: 'zh' }), '无 PTR 记录');
  assert.equal(formatPtrText({ status: 'not_queried', hostname: null }, { lang: 'en' }), 'Not queried');
});

test('cache stores, hits within TTL, expires after TTL, and isolates keys', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ipqc-cache-test-'));
  try {
    const k1 = makeCacheKey({ mode: 'claude', targetIp: '198.51.100.42', claudeIp: '198.51.100.42' });
    const k2 = makeCacheKey({ mode: 'ip', targetIp: '198.51.100.42' });
    assert.notEqual(k1, k2);

    const t0 = 1_700_000_000_000;
    const saved = await writeCacheEntry(k1, { score: 85 }, { cacheDir: tmpDir, now: t0 });
    assert.equal(saved, true);

    const hit = await readCacheEntry(k1, { cacheDir: tmpDir, now: t0 + 60_000 });
    assert.ok(hit);
    assert.equal(hit.data.score, 85);

    const missOther = await readCacheEntry(k2, { cacheDir: tmpDir, now: t0 + 60_000 });
    assert.equal(missOther, null);

    const expired = await readCacheEntry(k1, { cacheDir: tmpDir, now: t0 + 16 * 60_000 });
    assert.equal(expired, null);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('runEgressScan detects split routing and serves second run from cache', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ipqc-scan-test-'));
  const seenUrls = [];

  const mockFetch = async (url) => {
    seenUrls.push(String(url));
    const u = String(url);
    if (u.endsWith('/api/whoami')) {
      return new Response(JSON.stringify({ ip: '198.51.100.42', version: 4 }), { status: 200 });
    }
    if (u.includes('/api/ip?ip=198.51.100.42')) {
      return new Response(JSON.stringify(makeReport({ ip: '198.51.100.42' })), { status: 200 });
    }
    if (u.includes('/api/ip?ip=203.0.113.10')) {
      return new Response(
        JSON.stringify(
          makeReport({
            ip: '203.0.113.10',
            score: { value: 42, label: '风险偏高', breakdown: [] },
            flags: { ...makeReport().flags, inSpamhausDrop: true },
          })
        ),
        { status: 200 }
      );
    }
    if (u === 'https://claude.ai/cdn-cgi/trace') {
      return new Response('ip=203.0.113.10\nloc=US\ncolo=SJC\n', { status: 200 });
    }
    if (u === 'https://api.anthropic.com/v1/models') {
      return new Response('{"error":"unauthorized"}', { status: 401 });
    }
    return new Response('{}', { status: 200 });
  };

  try {
    const first = await runEgressScan({
      mode: 'hook',
      fetchImpl: mockFetch,
      cacheOptions: { cacheDir: tmpDir },
    });

    assert.equal(first.cacheHit, false);
    assert.equal(first.splitRouting.detected, true);
    assert.equal(first.splitRouting.defaultIp, '198.51.100.42');
    assert.equal(first.splitRouting.claudeIp, '203.0.113.10');
    assert.equal(first.claudeReport.ip, '203.0.113.10');

    const guard = evaluateClaudeGuard(first, { strict: true });
    assert.equal(guard.blocked, true);
    assert.equal(guard.exitCode, 2);

    const callsAfterFirst = seenUrls.length;
    const second = await runEgressScan({
      mode: 'hook',
      fetchImpl: mockFetch,
      cacheOptions: { cacheDir: tmpDir },
    });
    assert.equal(second.cacheHit, true);
    assert.equal(seenUrls.length - callsAfterFirst, 2);
    assert.equal(seenUrls.slice(callsAfterFirst).some((u) => u.includes('/api/ip')), false);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('runTargetIpScan caches explicit IP lookups without extra network hits', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ipqc-target-test-'));
  let calls = 0;
  const mockFetch = async () => {
    calls += 1;
    return new Response(JSON.stringify(makeReport({ ip: '1.1.1.1' })), { status: 200 });
  };

  try {
    const first = await runTargetIpScan('1.1.1.1', {
      fetchImpl: mockFetch,
      cacheOptions: { cacheDir: tmpDir },
    });
    const second = await runTargetIpScan('1.1.1.1', {
      fetchImpl: mockFetch,
      cacheOptions: { cacheDir: tmpDir },
    });
    assert.equal(calls, 1);
    assert.equal(first.cacheHit, false);
    assert.equal(second.cacheHit, true);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('--link token validation, API contract, timeout handling, and formatting work end-to-end', async () => {
  assert.equal(normalizeLinkToken('AbCd2345'), 'abcd2345');
  assert.equal(normalizeLinkToken('short'), null);
  assert.equal(normalizeLinkToken('has-dash!'), null);
  assert.equal(normalizeLinkToken(''), null);

  assert.equal(parseArgs(['--link', 'AbCd2345']).command, 'link');
  assert.equal(parseArgs(['--link', 'AbCd2345']).linkToken, 'abcd2345');
  assert.equal(parseArgs(['--link=abcd2345']).linkToken, 'abcd2345');
  assert.ok(parseArgs(['--link']).error);
  assert.ok(parseArgs(['--link', '--mask']).error);
  assert.ok(parseArgs(['--link', 'bad!']).error);
  assert.ok(parseArgs(['1.1.1.1', '--link', 'abcd2345']).error);

  const requested = [];
  const mockFetch = async (url) => {
    requested.push(String(url));
    if (String(url).includes('/api/cli-text?t=abcd2345')) {
      return new Response('IPQC report linked', { status: 200 });
    }
    if (String(url).includes('/api/cli-session?t=abcd2345')) {
      return new Response(
        JSON.stringify({
          token: 'abcd2345',
          status: 'matched',
          browserIp: '198.51.100.42',
          browserCountry: '美国',
          cliIp: '203.0.113.10',
          cliCountry: '日本',
          cliAsn: 'AS64512 Example Cloud',
          cliScore: null,
          cliIpType: '骨干网 · 非家宽',
          isSameEgress: false,
        }),
        { status: 200 }
      );
    }
    if (String(url).includes('/api/cli-text?t=expired1')) {
      return new Response('IPQC report', { status: 200 });
    }
    if (String(url).includes('/api/cli-session?t=expired1')) {
      return new Response(JSON.stringify({ error: '会话令牌不存在或已过期' }), { status: 404 });
    }
    return new Response('{}', { status: 500 });
  };

  const linked = await linkCliSession('AbCd2345', { fetchImpl: mockFetch });
  assert.equal(linked.ok, true);
  assert.equal(linked.deepLinked, false);
  assert.equal(linked.sameEgress, false);
  assert.equal(linked.session.cliScore, null);
  assert.deepEqual(requested, [
    'https://api.anthropic.com/cdn-cgi/trace',
    'https://ipqc.cc/api/cli-session/abcd2345',
    'https://ipqc.cc/api/cli-text?t=abcd2345',
    'https://ipqc.cc/api/cli-session?t=abcd2345',
  ]);

  // Verify null score never produces null/100 in link formatters and --mask hides IPs
  const linkText = formatLinkTextReport(linked, { mask: true, color: false });
  assert.ok(linkText.includes('—（证据不足）'));
  assert.equal(linkText.includes('null/100'), false);
  assert.ok(linkText.includes('198.51.x.x'));
  assert.ok(linkText.includes('203.0.x.x'));
  assert.equal(linkText.includes('198.51.100.42'), false);
  assert.equal(linkText.includes('203.0.113.10'), false);

  const linkMd = formatLinkMarkdownReport(linked, { mask: true });
  assert.ok(linkMd.includes('https://ipqc.cc/cli'));
  assert.ok(linkMd.includes('https://ipqc.cc/'));
  assert.equal(linkMd.includes('/?ip='), false);
  assert.equal(linkMd.includes('null/100'), false);

  // Expired token returns friendly Chinese error and exit code 1
  let out = '';
  let err = '';
  const expiredCode = await runCli(['--link', 'expired1'], {
    fetchImpl: mockFetch,
    color: false,
    stdout: { write: (s) => { out += s; } },
    stderr: { write: (s) => { err += s; } },
  });
  assert.equal(expiredCode, 1);
  assert.equal(out, '');
  assert.ok(err.includes('已过期'));

  // Strict mode exits with 2 when browser and terminal egress differ
  let outStrict = '';
  let errStrict = '';
  const mismatchStrictCode = await runCli(['--link', 'abcd2345', '--strict', '--mask'], {
    fetchImpl: mockFetch,
    color: false,
    stdout: { write: (s) => { outStrict += s; } },
    stderr: { write: (s) => { errStrict += s; } },
  });
  assert.equal(mismatchStrictCode, 2);
  assert.equal(errStrict, '');
  assert.ok(outStrict.includes('两边出口不同'));

  // Timeout handling returns clean timeout status
  const timeoutRes = await linkCliSession('abcd2345', {
    timeoutMs: 10,
    fetchImpl: (_url, init) =>
      new Promise((_, reject) => {
        init.signal.addEventListener('abort', () => {
          const e = new Error('aborted');
          e.name = 'AbortError';
          reject(e);
        });
      }),
  });
  assert.equal(timeoutRes.ok, false);
  assert.equal(timeoutRes.status, 'timeout');
  assert.ok(timeoutRes.error.includes('超时'));
});

test('parseArgs and runCli handle subcommands, strict exit code 2, and invalid flags', async () => {
  assert.equal(parseArgs([]).command, 'check');
  assert.equal(parseArgs(['claude', '--mask', '--md']).command, 'claude');
  assert.equal(parseArgs(['1.1.1.1']).targetIp, '1.1.1.1');
  assert.equal(parseArgs(['2001:db8::1']).command, 'ip');
  assert.equal(parseArgs(['--lang', 'en']).lang, 'en');
  assert.ok(parseArgs(['--lang', 'fr']).error);
  assert.ok(parseArgs(['--min-score', '120']).error);
  assert.ok(parseArgs(['not-an-ip']).error);

  let out = '';
  let err = '';
  const code = await runCli(['hook', '--mask', '--strict'], {
    stdout: { write: (s) => { out += s; } },
    stderr: { write: (s) => { err += s; } },
    runEgressScan: async () => ({
      mode: 'hook',
      targetIp: '198.51.100.42',
      report: makeReport({ ip: '198.51.100.42' }),
      splitRouting: { detected: false },
      traces: { claude: { ok: true, ip: '198.51.100.42', colo: 'LAX' } },
      probes: { anthropic: { ok: true, status: 403, blocked: true } },
    }),
  });
  assert.equal(code, 2);
  assert.equal(out, '');
  assert.ok(err.includes('BLOCK'));
  assert.ok(!err.includes('198.51.100.42'));
});

test('repository files satisfy privacy, D10 no-algo-version, and compliance hygiene checks', async () => {
  const files = [];
  async function walk(dir) {
    for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        await walk(full);
      } else {
        files.push(full);
      }
    }
  }
  await walk(REPO_ROOT);

  const bannedPhrases = [
    '\u4fdd\u8bc1\u4e0d\u5c01',
    '\u7edd\u5bf9\u4e0d\u5c01\u53f7',
    '\u4fdd\u6d3b',
    '\u80fd\u7528',
    'guarantee no ban',
    'bypass',
  ];
  const bannedProxyClients = [
    'clash',
    'sing-box',
    'v2ray',
    'xray',
    'shadowrocket',
    'surge',
    'loon',
    'quantumult',
    'hysteria',
    'tuic',
    'mihomo',
  ];
  const allowedIps = new Set(['1.1.1.1', '198.51.100.42', '203.0.113.10', '127.0.0.1', '0.0.0.0']);
  const ipv4Re = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/g;
  const bannedAlgoVersionRe = /\b(?:v1\.[0-9]+|ai-v\d+\.\d+)\b/i;

  for (const file of files) {
    if (file === fileURLToPath(import.meta.url)) continue;
    const content = await fs.readFile(file, 'utf8');
    const lowerContent = content.toLowerCase();
    const rel = path.relative(REPO_ROOT, file);

    assert.equal(/\/Users\/bozhou/i.test(content), false, `Local path leaked in ${rel}`);
    assert.equal(
      bannedAlgoVersionRe.test(content),
      false,
      `Deprecated scoring algorithm version found in ${rel}`
    );
    assert.equal(
      content.includes('ipqc.cc/?ip='),
      false,
      `Non-canonical noindex /?ip= link found in ${rel}`
    );
    for (const phrase of bannedPhrases) {
      assert.equal(lowerContent.includes(phrase.toLowerCase()), false, `Forbidden compliance phrase "${phrase}" in ${rel}`);
    }
    for (const client of bannedProxyClients) {
      assert.equal(
        new RegExp(`\\b${client}\\b`, 'i').test(content),
        false,
        `Forbidden proxy client name "${client}" in ${rel}`
      );
    }
    for (const match of content.matchAll(ipv4Re)) {
      const ip = match[1];
      assert.ok(allowedIps.has(ip), `Unexpected hardcoded IP ${ip} in ${rel}`);
    }
  }
});

test('inspectLocalClaudeEnv detects names/booleans safely and NEVER leaks secrets anywhere', async () => {
  const fakeSecrets = {
    HTTPS_PROXY: 'http://alice:top_secret_pw@127.0.0.1:7890',
    http_proxy: 'socks5h://bob:another_secret@127.0.0.1:7891',
    NO_PROXY: 'example.com,10.0.0.0/8',
    ANTHROPIC_API_KEY: 'sk-ant-topsecret999',
    ANTHROPIC_AUTH_TOKEN: 'tok-secret-888',
    ANTHROPIC_BASE_URL: 'https://relay.example.com/v1/secret',
  };

  assert.deepEqual(ALLOWED_PROXY_ENV_NAMES, [
    'HTTP_PROXY',
    'HTTPS_PROXY',
    'ALL_PROXY',
    'NO_PROXY',
    'ANTHROPIC_BASE_URL',
  ]);

  const inspected = inspectLocalClaudeEnv(fakeSecrets);
  assert.deepEqual(inspected.proxyEnvNames, [
    'HTTP_PROXY',
    'HTTPS_PROXY',
    'NO_PROXY',
    'ANTHROPIC_BASE_URL',
  ]);
  assert.equal(inspected.hasProxyEnv, true);
  assert.equal(inspected.proxyScheme, 'http');
  assert.equal(inspected.noProxyHasLocalhost, false);
  assert.equal(inspected.baseUrlStatus, 'custom');
  assert.equal(inspected.baseUrlIsOfficial, false);
  assert.equal(inspected.hasAnthropicApiKey, true);
  assert.equal(inspected.hasAnthropicAuthToken, true);
  assert.equal(typeof inspected.utcOffsetMinutes, 'number');

  const secretTokens = [
    'top_secret_pw',
    'alice',
    'another_secret',
    'bob',
    '7890',
    '7891',
    'sk-ant-topsecret999',
    'tok-secret-888',
    'relay.example.com',
    '/v1/secret',
    'example.com',
  ];

  const inspectedJson = JSON.stringify(inspected);
  for (const secret of secretTokens) {
    assert.equal(inspectedJson.includes(secret), false, `Secret "${secret}" leaked in inspectLocalClaudeEnv`);
  }

  // Verify NO_PROXY localhost / ::1 / * detection and official vs unset ANTHROPIC_BASE_URL
  assert.equal(
    inspectLocalClaudeEnv({ HTTPS_PROXY: 'socks5h://127.0.0.1:1080', NO_PROXY: 'localhost:8080,internal' })
      .noProxyHasLocalhost,
    true
  );
  assert.equal(
    inspectLocalClaudeEnv({ ALL_PROXY: 'socks5://127.0.0.1:1080', no_proxy: '[::1],foo.local' })
      .noProxyHasLocalhost,
    true
  );
  assert.equal(
    inspectLocalClaudeEnv({ HTTP_PROXY: 'http://127.0.0.1:8080', NO_PROXY: '*' }).noProxyHasLocalhost,
    true
  );
  assert.equal(inspectLocalClaudeEnv({}).noProxyHasLocalhost, null);
  assert.equal(inspectLocalClaudeEnv({}).baseUrlStatus, 'unset');
  assert.equal(inspectLocalClaudeEnv({}).baseUrlIsOfficial, true);
  assert.equal(
    inspectLocalClaudeEnv({ ANTHROPIC_BASE_URL: 'https://api.anthropic.com/v1' }).baseUrlStatus,
    'official'
  );
  assert.equal(
    inspectLocalClaudeEnv({ ANTHROPIC_BASE_URL: 'https://api.anthropic.com' }).baseUrlIsOfficial,
    true
  );

  // Run full scan + all formatters with fakeSecrets injected and assert ZERO secret leakage
  const mockFetch = async (url) => {
    const u = String(url);
    if (u.endsWith('/api/whoami')) {
      return new Response(
        JSON.stringify({ ip: '198.51.100.42', version: 4, timestamp: new Date().toISOString() }),
        { status: 200 }
      );
    }
    if (u.includes('/cdn-cgi/trace')) {
      return new Response('ip=198.51.100.42\nloc=US\ncolo=LAX\n', { status: 200 });
    }
    if (u.includes('/api/ip?')) {
      return new Response(JSON.stringify(makeReport({ ip: '198.51.100.42' })), { status: 200 });
    }
    if (u === 'https://api.anthropic.com/v1/models') {
      return new Response('{"error":{"type":"authentication_error"}}', { status: 401 });
    }
    if (u.endsWith('/api/claude-status')) {
      return new Response(JSON.stringify({ ok: true, indicator: 'none', description: 'All Systems Operational' }), {
        status: 200,
      });
    }
    return new Response('{}', { status: 200 });
  };

  const scan = await runEgressScan({
    mode: 'doctor',
    noCache: true,
    env: fakeSecrets,
    fetchImpl: mockFetch,
    directFetchImpl: async () => new Response('198.51.100.42', { status: 200 }),
    ipv6FetchImpl: async () => new Response('', { status: 503 }),
  });
  const guard = evaluateClaudeGuard(scan);

  const outputs = [
    formatTextReport(scan, guard, { mask: false, color: false, lang: 'zh' }),
    formatTextReport(scan, guard, { mask: true, color: false, lang: 'en' }),
    formatMarkdownReport(scan, guard, { mask: true, lang: 'zh' }),
    formatMarkdownReport(scan, guard, { mask: false, lang: 'en' }),
    formatJsonReport(scan, guard, { mask: false }),
    formatJsonReport(scan, guard, { mask: true }),
  ];

  for (const out of outputs) {
    for (const secret of secretTokens) {
      assert.equal(out.includes(secret), false, `Secret "${secret}" leaked in formatted output`);
    }
  }
});

test('assertSafeDirectProbeUrl unconditionally blocks Anthropic/Claude domains and enforces allowlist', async () => {
  const blockedUrls = [
    'https://api.anthropic.com/v1/models',
    'https://api.anthropic.com/cdn-cgi/trace',
    'https://claude.ai/cdn-cgi/trace',
    'https://console.anthropic.com/cdn-cgi/trace',
    'https://platform.claude.com/cdn-cgi/trace',
    'https://claude.com/',
    'https://anthropic.com/',
  ];

  for (const url of blockedUrls) {
    assert.throws(() => assertSafeDirectProbeUrl(url), /Anthropic\/Claude/i);
    assert.throws(
      () => assertSafeDirectProbeUrl(url, { allowCustomBaseHost: true }),
      /Anthropic\/Claude/i
    );
  }

  assert.throws(() => assertSafeDirectProbeUrl('https://example.com/api/whoami?f=ip'), /non-allowlisted/i);
  assert.doesNotThrow(() =>
    assertSafeDirectProbeUrl('https://example.com/api/whoami?f=ip', { allowCustomBaseHost: true })
  );
  assert.doesNotThrow(() => assertSafeDirectProbeUrl('https://ipqc.cc/api/whoami?f=ip'));
  assert.doesNotThrow(() => assertSafeDirectProbeUrl('https://v6.ipqc.cc/api/whoami?f=ip'));
  assert.doesNotThrow(() => assertSafeDirectProbeUrl('http://127.0.0.1:3000/api/whoami?f=ip'));

  await assert.rejects(
    () => probeDirectNoProxyWhoami('https://api.anthropic.com'),
    /Anthropic\/Claude/i
  );
  await assert.rejects(() => probeIpv6Whoami('https://claude.ai'), /Anthropic\/Claude/i);

  const skippedDirect = await probeDirectNoProxyWhoami('https://ipqc.cc', { fetchImpl: async () => new Response('') });
  assert.equal(skippedDirect.skipped, true);
  const skippedIpv6 = await probeIpv6Whoami('https://ipqc.cc', { fetchImpl: async () => new Response('') });
  assert.equal(skippedIpv6.skipped, true);

  // Fallback to JSON {"ip": "..."} from /api/whoami?f=ip while rejecting HTML/non-IP bodies
  const directJson = await probeDirectNoProxyWhoami('https://ipqc.cc', {
    directFetchImpl: async () =>
      new Response(JSON.stringify({ ip: '198.51.100.42', version: 4 }), { status: 200 }),
  });
  assert.equal(directJson.ok, true);
  assert.equal(directJson.ip, '198.51.100.42');

  const directHtml = await probeDirectNoProxyWhoami('https://ipqc.cc', {
    directFetchImpl: async () => new Response('<html>bad</html>', { status: 200 }),
  });
  assert.equal(directHtml.ok, false);
  assert.equal(directHtml.error, 'Invalid IP response');

  const ipv6Json = await probeIpv6Whoami('https://ipqc.cc', {
    ipv6FetchImpl: async () =>
      new Response(JSON.stringify({ ip: '2001:db8:1::1', version: 6 }), { status: 200 }),
  });
  assert.equal(ipv6Json.ok, true);
  assert.equal(ipv6Json.hasIpv6, true);
  assert.equal(ipv6Json.ip, '2001:db8:1::1');
});

test('createEnvAwareFetch routes via HTTP proxy with NO_PROXY exclusion and passes through fetchImpl', async () => {
  const customFetch = async () => new Response('ok');
  assert.equal(createEnvAwareFetch({ fetchImpl: customFetch }), customFetch);

  const proxyRequests = [];
  const directRequests = [];

  const proxyServer = http.createServer((req, res) => {
    proxyRequests.push({
      url: req.url,
      proxyAuth: req.headers['proxy-authorization'] || null,
    });
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('via-proxy');
  });

  const directServer = http.createServer((req, res) => {
    directRequests.push(req.url);
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('direct-local');
  });

  await Promise.all([
    new Promise((resolve) => proxyServer.listen(0, '127.0.0.1', resolve)),
    new Promise((resolve) => directServer.listen(0, '127.0.0.1', resolve)),
  ]);

  try {
    const proxyPort = proxyServer.address().port;
    const directPort = directServer.address().port;

    const envFetch = createEnvAwareFetch({
      env: {
        HTTP_PROXY: `http://demo:pw123@127.0.0.1:${proxyPort}`,
        NO_PROXY: 'localhost',
      },
      timeoutMs: 3000,
    });

    const proxiedRes = await envFetch('http://example.invalid/ping');
    assert.equal(proxiedRes.status, 200);
    assert.equal(await proxiedRes.text(), 'via-proxy');
    assert.equal(proxyRequests.length, 1);
    assert.equal(proxyRequests[0].url, 'http://example.invalid/ping');
    assert.ok(proxyRequests[0].proxyAuth?.startsWith('Basic '));

    const localRes = await envFetch(`http://localhost:${directPort}/health`);
    assert.equal(localRes.status, 200);
    assert.equal(await localRes.text(), 'direct-local');
    assert.deepEqual(directRequests, ['/health']);
    assert.equal(proxyRequests.length, 1);
  } finally {
    await Promise.all([
      new Promise((resolve) => proxyServer.close(resolve)),
      new Promise((resolve) => directServer.close(resolve)),
    ]);
  }
});

test('buildClaudeDoctorReport, classifyDualIspReport, and doctor CLI cover 12 items, Dual-ISP, Radar, 4-domain split, TUN/env, IPv6, NO_PROXY, clock skew, --mask, and --lang en', async () => {
  assert.equal(CLI_VERSION, '0.2.0');
  assert.ok(CLAUDE_UNSUPPORTED_COUNTRIES.has('CN'));
  assert.ok(CLAUDE_UNSUPPORTED_COUNTRIES.has('RU'));

  assert.equal(classifyDualIspReport({ subleaseInfo: { status: 'subleased_hosting' } }), 'pseudo');
  assert.equal(
    classifyDualIspReport({
      ipType: 'residential',
      flags: { isSubleased: true },
      subleaseInfo: { status: 'subleased_org' },
    }),
    'standard'
  );
  assert.equal(
    classifyDualIspReport({ ipType: 'residential', subleaseInfo: { status: 'native_isp' } }),
    'verified'
  );
  assert.equal(classifyDualIspReport({ ipTypeReasonCode: 'backbone_transit' }), 'backbone');
  assert.equal(classifyDualIspReport({ flags: { isDatacenter: true } }), 'datacenter');
  assert.equal(classifyDualIspReport({ ipType: 'isp_unverified' }), 'isp_unverified');

  assert.equal(parseArgs(['doctor', '--mask']).command, 'doctor');
  assert.equal(parseArgs(['doctor', '--link', 'AbCd2345']).command, 'link');
  assert.equal(parseArgs(['claude', '--link', 'AbCd2345']).command, 'link');
  assert.ok(HELP_TEXT.includes('ipqc doctor'));
  assert.equal(reportPageUrl({ mode: 'doctor' }), 'https://ipqc.cc/claude');
  assert.equal(reportPageUrl({ mode: 'doctor' }, { lang: 'en' }), 'https://ipqc.cc/en/claude');

  // 1) Verified Dual-ISP + TUN takeover + Radar humanRatio + clean 4-domain parity
  const nowMs = 1_750_000_000_000;
  const cleanFetch = async (url) => {
    const u = String(url);
    if (u.endsWith('/api/whoami')) {
      return new Response(
        JSON.stringify({ ip: '198.51.100.42', version: 4, timestamp: new Date(nowMs).toISOString() }),
        { status: 200 }
      );
    }
    if (u.includes('/cdn-cgi/trace')) {
      return new Response('ip=198.51.100.42\nloc=US\ncolo=LAX\n', { status: 200 });
    }
    if (u.includes('/api/ip?ip=198.51.100.42')) {
      return new Response(
        JSON.stringify(
          makeReport({
            ip: '198.51.100.42',
            ipType: 'residential',
            ipTypeLabel: '住宅家宽',
            subleaseInfo: { status: 'native_isp', registrantOrg: 'Example Fiber ISP' },
            asnTraffic: { humanRatio: 0.88, windowDays: 30 },
            score: { value: 96, label: '极度纯净', insufficientEvidence: false, breakdown: [] },
            flags: { ...makeReport().flags, isDatacenter: false },
          })
        ),
        { status: 200 }
      );
    }
    if (u === 'https://api.anthropic.com/v1/models') {
      return new Response('{"error":{"type":"authentication_error"}}', { status: 401 });
    }
    if (u.endsWith('/api/claude-status')) {
      return new Response(
        JSON.stringify({ ok: true, indicator: 'none', description: 'All Systems Operational' }),
        { status: 200 }
      );
    }
    return new Response('{}', { status: 200 });
  };

  const cleanScan = await runEgressScan({
    mode: 'doctor',
    noCache: true,
    nowMs,
    env: { HTTPS_PROXY: 'http://127.0.0.1:7890', NO_PROXY: 'localhost,127.0.0.1' },
    fetchImpl: cleanFetch,
    directFetchImpl: async () => new Response('198.51.100.42', { status: 200 }),
    ipv6FetchImpl: async () => new Response('', { status: 503 }),
  });

  assert.equal(cleanScan.doctor.totalChecks, 12);
  assert.equal(cleanScan.doctor.items.length, 12);
  assert.equal(cleanScan.doctor.issueCount, 0);
  const byIdClean = Object.fromEntries(cleanScan.doctor.items.map((i) => [i.id, i]));
  assert.equal(byIdClean.anthropic_exit.status, 'pass');
  assert.equal(byIdClean.dual_isp_rdap.status, 'pass');
  assert.ok(byIdClean.radar_neighbor.valueEn.includes('88%'));
  assert.equal(byIdClean.domain_parity.status, 'pass');
  assert.equal(byIdClean.tun_takeover.status, 'pass');
  assert.equal(byIdClean.ipv6_stack.status, 'pass');
  assert.equal(byIdClean.env_relay.status, 'pass');
  assert.equal(byIdClean.oauth_noproxy.status, 'pass');
  assert.equal(byIdClean.timezone_clock.status, 'pass');
  assert.equal(byIdClean.api_auth_probe.status, 'pass');
  assert.equal(byIdClean.official_status.status, 'pass');
  assert.equal(byIdClean.browser_pairing.status, 'info');

  // 2) Issue-heavy scenario: Pseudo Dual-ISP, Radar missing, 4-domain split, env-only proxy, unsupported IPv6, custom relay, NO_PROXY missing localhost, clock skew > 120s, 403 block, degraded status
  const issueFetch = async (url) => {
    const u = String(url);
    if (u.endsWith('/api/whoami')) {
      return new Response(
        JSON.stringify({
          ip: '198.51.100.42',
          version: 4,
          timestamp: new Date(nowMs - 180_000).toISOString(),
        }),
        { status: 200 }
      );
    }
    if (u === 'https://api.anthropic.com/cdn-cgi/trace') {
      return new Response('ip=198.51.100.42\nloc=US\ncolo=LAX\n', { status: 200 });
    }
    if (u === 'https://claude.ai/cdn-cgi/trace') {
      return new Response('ip=203.0.113.10\nloc=JP\ncolo=NRT\n', { status: 200 });
    }
    if (u === 'https://console.anthropic.com/cdn-cgi/trace' || u === 'https://platform.claude.com/cdn-cgi/trace') {
      return new Response('ip=198.51.100.42\nloc=US\ncolo=LAX\n', { status: 200 });
    }
    if (u.includes('/api/ip?ip=198.51.100.42')) {
      return new Response(
        JSON.stringify(
          makeReport({
            ip: '198.51.100.42',
            ipType: 'isp_unverified',
            ipTypeLabel: '运营商网络 · 疑似转租',
            asn: { asn: 64512, org: 'Example Cloud Inc.', route: '198.51.100.0/24' },
            registry: {
              name: 'ARIN (198.51.100.42)',
              officialUrl: 'https://search.arin.net/rdap/?query=198.51.100.42',
              range: { start: '198.51.100.0', end: '198.51.100.255' },
            },
            nativeCheck: {
              label: '疑似原生',
              registeredCountry: 'US',
              locatedCountry: 'US',
              note: 'RDAP net 198.51.100.0/24',
            },
            geo: {
              primary: { countryCode: 'US', countryName: '美国', city: 'Los Angeles' },
              discrepancyNote: '198.51.100.42 geo note',
            },
            signals: [{ id: 'rdap', value: '198.51.100.42', reason: 'Range 198.51.100.0/24' }],
            subleaseInfo: { status: 'subleased_hosting', registrantOrg: 'Host Lease LLC' },
            flags: { ...makeReport().flags, isSubleased: true, isDatacenter: false },
            neighbor: { cidr24: '198.51.100.0/24', level: 'unknown', summary: '暂缺' },
          })
        ),
        { status: 200 }
      );
    }
    if (u.includes('/api/ip?ip=2001%3Adb8%3A1%3A%3A1') || u.includes('/api/ip?ip=2001:db8:1::1')) {
      return new Response(
        JSON.stringify(
          makeReport({
            ip: '2001:db8:1::1',
            version: 6,
            geo: { primary: { countryCode: 'CN', countryName: '中国', city: 'Shanghai' } },
            ptr: { status: 'found', hostname: 'v6-host.example-isp.cn', forwardConfirmed: true },
          })
        ),
        { status: 200 }
      );
    }
    if (u === 'https://api.anthropic.com/v1/models') {
      return new Response(
        JSON.stringify({ error: { type: 'permission_error', message: 'Request not allowed in your region' } }),
        { status: 403 }
      );
    }
    if (u.endsWith('/api/claude-status')) {
      return new Response(
        JSON.stringify({ ok: true, indicator: 'minor', description: 'Elevated API Errors' }),
        { status: 200 }
      );
    }
    return new Response('{}', { status: 200 });
  };

  const issueScan = await runEgressScan({
    mode: 'claude',
    noCache: true,
    nowMs,
    env: {
      HTTPS_PROXY: 'http://alice:pw@127.0.0.1:7890',
      NO_PROXY: 'example.com',
      ANTHROPIC_BASE_URL: 'https://relay.example.com/v1',
    },
    fetchImpl: issueFetch,
    directFetchImpl: async () => new Response('203.0.113.10', { status: 200 }),
    ipv6FetchImpl: async () => new Response('2001:db8:1::1', { status: 200 }),
  });

  const byIdIssue = Object.fromEntries(issueScan.doctor.items.map((i) => [i.id, i]));
  assert.equal(issueScan.doctor.totalChecks, 12);
  assert.equal(byIdIssue.dual_isp_rdap.status, 'fail');
  assert.ok(byIdIssue.radar_neighbor.valueZh.includes('Radar 暂缺'));
  assert.ok(byIdIssue.radar_neighbor.valueEn.includes('Radar N/A'));
  assert.equal(byIdIssue.domain_parity.status, 'fail');
  assert.equal(byIdIssue.tun_takeover.status, 'warn');
  assert.equal(byIdIssue.ipv6_stack.status, 'fail');
  assert.equal(byIdIssue.env_relay.status, 'warn');
  assert.equal(byIdIssue.oauth_noproxy.status, 'warn');
  assert.equal(byIdIssue.timezone_clock.status, 'warn');
  assert.equal(byIdIssue.api_auth_probe.status, 'fail');
  assert.equal(byIdIssue.api_auth_probe.valueEn.includes('region/access restriction hint'), true);
  assert.equal(byIdIssue.official_status.status, 'warn');

  const issueGuard = evaluateClaudeGuard(issueScan);
  assert.equal(issueGuard.level, 'risk');

  // Verify --mask scrubs ALL IPs and PTR hostnames across Text, Markdown, and JSON (deep, doctor, traces)
  const maskedTextZh = formatTextReport(issueScan, issueGuard, { mask: true, color: false, lang: 'zh' });
  const maskedTextEn = formatTextReport(issueScan, issueGuard, { mask: true, color: false, lang: 'en' });
  const maskedMdZh = formatMarkdownReport(issueScan, issueGuard, { mask: true, lang: 'zh' });
  const maskedMdEn = formatMarkdownReport(issueScan, issueGuard, { mask: true, lang: 'en' });
  const maskedJson = formatJsonReport(issueScan, issueGuard, { mask: true });

  for (const out of [maskedTextZh, maskedTextEn, maskedMdZh, maskedMdEn, maskedJson]) {
    assert.equal(out.includes('198.51.100.42'), false, 'Unmasked primary IPv4 leaked');
    assert.equal(out.includes('198.51.100.0'), false, 'Unmasked CIDR/range IPv4 leaked');
    assert.equal(out.includes('198.51.100.255'), false, 'Unmasked range end IPv4 leaked');
    assert.equal(out.includes('203.0.113.10'), false, 'Unmasked secondary IPv4 leaked');
    assert.equal(out.includes('2001:db8:1::1'), false, 'Unmasked IPv6 leaked');
    assert.equal(out.includes('c-198-51-100-42'), false, 'Unmasked PTR prefix leaked');
    assert.equal(out.includes('relay.example.com'), false, 'Custom ANTHROPIC_BASE_URL leaked');
    assert.equal(out.includes('alice'), false, 'Proxy username leaked');
    assert.equal(out.includes('127.0.x.x'), false, 'Loopback 127.0.0.1 must stay unmasked');
    assert.equal(out.includes(':::xxxx'), false, 'Broken :::xxxx mask must not appear');
  }

  // Loopback 127.0.0.1 and ::1 stay readable inside NO_PROXY warnings under --mask
  assert.ok(maskedTextZh.includes('localhost / 127.0.0.1'));
  assert.ok(maskedTextEn.includes('localhost, 127.0.0.1'));
  assert.ok(maskedJson.includes('localhost/127.0.0.1/::1'));

  // Verify --lang en emits zero CJK characters in Text and Markdown
  const CJK_RE = /[\u4e00-\u9fff]/;
  assert.equal(CJK_RE.test(maskedTextEn), false, `Unexpected CJK in --lang en text:\n${maskedTextEn}`);
  assert.equal(CJK_RE.test(maskedMdEn), false, `Unexpected CJK in --lang en markdown:\n${maskedMdEn}`);

  const parsedJson = JSON.parse(maskedJson);
  assert.equal(parsedJson.report.asn.route, '198.51.x.x/24');
  assert.equal(parsedJson.report.registry.officialUrl, 'https://search.arin.net/rdap/?query=198.51.x.x');
  assert.deepEqual(parsedJson.report.registry.range, { start: '198.51.x.x', end: '198.51.x.x' });
  assert.equal(parsedJson.report.signals[0].value, '198.51.x.x');
  assert.equal(parsedJson.doctor.primaryExitIp, '198.51.x.x');
  assert.equal(parsedJson.deep.directNoProxy.ip, '203.0.x.x');
  assert.equal(parsedJson.deep.ipv6Probe.ip, '2001:db8::xxxx');
  assert.equal(parsedJson.traces.claude.ip, '203.0.x.x');
  assert.equal(parsedJson.traces.anthropicApi.ip, '198.51.x.x');

  // Run via CLI runCli(['doctor', '--mask', '--lang', 'en'])
  let cliOut = '';
  let cliErr = '';
  const exitCode = await runCli(['doctor', '--mask', '--lang', 'en', '--no-cache'], {
    fetchImpl: cleanFetch,
    env: { HTTPS_PROXY: 'http://127.0.0.1:7890', NO_PROXY: 'localhost,127.0.0.1' },
    color: false,
    stdout: { write: (s) => { cliOut += s; } },
    stderr: { write: (s) => { cliErr += s; } },
  });
  assert.equal(exitCode, 0);
  assert.equal(cliErr, '');
  assert.ok(cliOut.includes('Claude Code 12-Item Terminal Checkup'));
  assert.ok(cliOut.includes('198.51.x.x'));
  assert.equal(cliOut.includes('198.51.100.42'), false);
  assert.equal(CJK_RE.test(cliOut), false);
});

test('linkCliSession deep POST /api/cli-session/<token> sync, formatting with --mask, and 404/500 legacy fallback', async () => {
  const secretEnv = {
    HTTPS_PROXY: 'http://alice:top_secret_pw@127.0.0.1:7890',
    NO_PROXY: 'example.com',
    ANTHROPIC_API_KEY: 'sk-ant-topsecret999',
    ANTHROPIC_BASE_URL: 'https://relay.example.com/v1/secret',
  };

  let capturedPostBody = null;
  const calledPaths = [];

  const upgradedFetch = async (url, init = {}) => {
    const u = String(url);
    calledPaths.push(`${init.method || 'GET'} ${u}`);
    if (u === 'https://api.anthropic.com/cdn-cgi/trace') {
      return new Response('ip=198.51.100.42\nloc=US\ncolo=LAX\n', { status: 200 });
    }
    if (u === 'https://ipqc.cc/api/cli-session/abcd2345' && init.method === 'POST') {
      capturedPostBody = JSON.parse(init.body);
      return new Response(
        JSON.stringify({
          ok: true,
          session: {
            token: 'abcd2345',
            status: 'matched',
            browserIp: '203.0.113.10',
            browserCountry: '美国',
            browserCountryCode: 'US',
            cliIp: '198.51.100.42',
            cliCountry: '美国',
            cliCountryCode: 'US',
            cliAsn: 'AS64512 Example ISP',
            cliScore: 95,
            cliIpType: '住宅家宽',
            isSameEgress: false,
            cliDeep: {
              anthropicIp: '198.51.100.42',
              anthropicLoc: 'US',
              anthropicColo: 'LAX',
              noproxyIp: '203.0.113.10',
              noproxyCountryName: '美国',
              noproxyCountryCode: 'US',
              cliIpv6: '2001:db8:2::1',
              proxyEnvNames: ['HTTPS_PROXY', 'NO_PROXY', 'ANTHROPIC_BASE_URL'],
              noProxyHasLocalhost: false,
              baseUrlIsOfficial: false,
            },
          },
        }),
        { status: 200 }
      );
    }
    return new Response('{}', { status: 500 });
  };

  const payloadCheck = await collectCliDeepPayload({
    env: secretEnv,
    fetchImpl: upgradedFetch,
    directFetchImpl: async () => new Response('203.0.113.10', { status: 200 }),
    ipv6FetchImpl: async () => new Response('2001:db8:2::1', { status: 200 }),
  });
  assert.equal(payloadCheck.a, 'ip=198.51.100.42&loc=US&colo=LAX');
  assert.equal(payloadCheck.b, '203.0.113.10');
  assert.equal(payloadCheck.c, '2001:db8:2::1');
  assert.equal(payloadCheck.d, 'HTTPS_PROXY,NO_PROXY,ANTHROPIC_BASE_URL');
  assert.equal(payloadCheck.e1, '0');
  assert.equal(payloadCheck.e2, '0');

  calledPaths.length = 0;
  const linked = await linkCliSession('AbCd2345', {
    env: secretEnv,
    fetchImpl: upgradedFetch,
    directFetchImpl: async () => new Response('203.0.113.10', { status: 200 }),
    ipv6FetchImpl: async () => new Response('2001:db8:2::1', { status: 200 }),
  });

  assert.equal(linked.ok, true);
  assert.equal(linked.deepLinked, true);
  assert.equal(calledPaths.some((p) => p.includes('/api/cli-text')), false);
  assert.deepEqual(capturedPostBody, {
    a: 'ip=198.51.100.42&loc=US&colo=LAX',
    b: '203.0.113.10',
    c: '2001:db8:2::1',
    d: 'HTTPS_PROXY,NO_PROXY,ANTHROPIC_BASE_URL',
    e1: '0',
    e2: '0',
  });
  const bodyStr = JSON.stringify(capturedPostBody);
  assert.equal(bodyStr.includes('top_secret_pw'), false);
  assert.equal(bodyStr.includes('sk-ant-topsecret999'), false);
  assert.equal(bodyStr.includes('relay.example.com'), false);

  const linkTextZh = formatLinkTextReport(linked, { mask: true, color: false, lang: 'zh' });
  const linkTextEn = formatLinkTextReport(linked, { mask: true, color: false, lang: 'en' });
  const linkMdZh = formatLinkMarkdownReport(linked, { mask: true, lang: 'zh' });
  const linkMdEn = formatLinkMarkdownReport(linked, { mask: true, lang: 'en' });
  const linkJson = formatLinkJsonReport(linked, { mask: true });

  for (const out of [linkTextZh, linkTextEn, linkMdZh, linkMdEn, linkJson]) {
    assert.equal(out.includes('198.51.100.42'), false);
    assert.equal(out.includes('203.0.113.10'), false);
    assert.equal(out.includes('2001:db8:2::1'), false);
    assert.ok(out.includes('198.51.x.x'));
    assert.ok(out.includes('203.0.x.x'));
    assert.ok(out.includes('2001:db8::xxxx'));
    assert.ok(out.includes('HTTPS_PROXY'));
  }
  const CJK_RE = /[\u4e00-\u9fff]/;
  assert.equal(CJK_RE.test(linkTextEn), false, `Unexpected CJK in link EN text:\n${linkTextEn}`);
  assert.equal(CJK_RE.test(linkMdEn), false, `Unexpected CJK in link EN markdown:\n${linkMdEn}`);

  // Un-upgraded server returns 404 without { error } on POST -> falls back to legacy GET /api/cli-text & GET /api/cli-session
  const fallbackFetch = async (url, init = {}) => {
    const u = String(url);
    if (u === 'https://api.anthropic.com/cdn-cgi/trace') {
      return new Response('', { status: 500 });
    }
    if (u === 'https://ipqc.cc/api/cli-session/abcd2345' && init.method === 'POST') {
      return new Response('Not Found', { status: 404 });
    }
    if (u === 'https://ipqc.cc/api/cli-text?t=abcd2345') {
      return new Response('IPQC report linked', { status: 200 });
    }
    if (u === 'https://ipqc.cc/api/cli-session?t=abcd2345') {
      return new Response(
        JSON.stringify({
          token: 'abcd2345',
          status: 'matched',
          browserIp: '198.51.100.42',
          cliIp: '198.51.100.42',
          cliScore: 90,
          isSameEgress: true,
        }),
        { status: 200 }
      );
    }
    return new Response('{}', { status: 500 });
  };

  const fallbackResult = await linkCliSession('abcd2345', { fetchImpl: fallbackFetch });
  assert.equal(fallbackResult.ok, true);
  assert.equal(fallbackResult.deepLinked, false);
  assert.equal(fallbackResult.sameEgress, true);

  // POST returning 404 WITH { error } returns friendly expired error directly without calling legacy GET
  let legacyCalledOnExpired = false;
  const expiredPostFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.includes('/api/cli-text')) legacyCalledOnExpired = true;
    if (u === 'https://ipqc.cc/api/cli-session/expired1' && init.method === 'POST') {
      return new Response(JSON.stringify({ error: '会话令牌不存在或已过期' }), { status: 404 });
    }
    return new Response('{}', { status: 500 });
  };
  const expiredRes = await linkCliSession('expired1', { fetchImpl: expiredPostFetch });
  assert.equal(expiredRes.ok, false);
  assert.equal(expiredRes.status, 'expired');
  assert.ok(expiredRes.error.includes('已过期'));
  assert.equal(legacyCalledOnExpired, false);

  // Explicit check of probeAnthropicModels + fetchClaudeServiceStatus
  const modelsRes = await probeAnthropicModels({
    fetchImpl: async () =>
      new Response(JSON.stringify({ error: { type: 'permission_error', message: 'Region blocked' } }), {
        status: 403,
        headers: { date: 'Fri, 11 Dec 2026 08:00:00 GMT' },
      }),
  });
  assert.equal(modelsRes.blocked, true);
  assert.equal(modelsRes.errorType, 'permission_error');
  assert.equal(modelsRes.isRegionBlockHint, true);
  assert.equal(modelsRes.dateHeader, 'Fri, 11 Dec 2026 08:00:00 GMT');

  const statusRes = await fetchClaudeServiceStatus({
    fetchImpl: async () =>
      new Response(JSON.stringify({ ok: true, indicator: 'none', description: 'Operational' }), {
        status: 200,
      }),
  });
  assert.equal(statusRes.ok, true);
  assert.equal(statusRes.indicator, 'none');
});
