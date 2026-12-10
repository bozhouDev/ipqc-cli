import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { makeCacheKey, readCacheEntry, writeCacheEntry } from '../src/cache.mjs';
import { parseArgs, runCli } from '../src/cli.mjs';
import {
  formatHookLine,
  formatJsonReport,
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
  linkCliSession,
  normalizeLinkToken,
  parseCloudflareTrace,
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
  assert.equal(linked.sameEgress, false);
  assert.equal(linked.session.cliScore, null);
  assert.deepEqual(requested, [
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
  ];
  const allowedIps = new Set(['1.1.1.1', '198.51.100.42', '203.0.113.10', '127.0.0.1', '0.0.0.0']);
  const ipv4Re = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/g;
  const bannedAlgoVersionRe = /\b(?:v1\.[0-9]+|ai-v\d+\.\d+)\b/i;

  for (const file of files) {
    if (file === fileURLToPath(import.meta.url)) continue;
    const content = await fs.readFile(file, 'utf8');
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
      assert.equal(content.includes(phrase), false, `Forbidden compliance phrase in ${rel}`);
    }
    for (const match of content.matchAll(ipv4Re)) {
      const ip = match[1];
      assert.ok(allowedIps.has(ip), `Unexpected hardcoded IP ${ip} in ${rel}`);
    }
  }
});
