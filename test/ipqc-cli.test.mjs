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
  formatMarkdownReport,
  maskIp,
} from '../src/format.mjs';
import { evaluateClaudeGuard } from '../src/guard.mjs';
import { parseCloudflareTrace, runEgressScan, runTargetIpScan } from '../src/probes.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function makeReport(overrides = {}) {
  return {
    ip: '198.51.100.42',
    version: 4,
    isPrivate: false,
    score: { value: 85, label: '纯净' },
    ipType: 'datacenter',
    ipTypeLabel: '数据中心/机房',
    asn: { asn: 64512, org: 'Example Cloud Inc.' },
    geo: { primary: { countryCode: 'US', countryName: '美国', city: 'Los Angeles' } },
    nativeCheck: { label: '原生/注册地一致' },
    neighbor: { summary: '无集中风险' },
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

test('maskIp masks IPv4 and IPv6 addresses consistently', () => {
  assert.equal(maskIp('198.51.100.42'), '198.51.x.x');
  assert.equal(maskIp('1.1.1.1'), '1.1.x.x');
  assert.equal(maskIp('2001:db8:85a3::8a2e:370:7334'), '2001:db8::xxxx');
  assert.equal(maskIp('2001:db8::1'), '2001:db8::xxxx');
  assert.equal(maskIp(''), 'unknown');
});

test('evaluateClaudeGuard distinguishes pass, warn, risk, and strict block', () => {
  const cleanScan = {
    report: makeReport({ score: { value: 94, label: '极佳' } }),
    splitRouting: { detected: false },
    probes: { anthropic: { ok: true, status: 401, blocked: false } },
  };
  assert.equal(evaluateClaudeGuard(cleanScan).level, 'pass');
  assert.equal(evaluateClaudeGuard(cleanScan).exitCode, 0);

  const nonStrict403 = {
    ...cleanScan,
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
    ...cleanScan,
    report: makeReport({
      flags: { ...makeReport().flags, isTor: true },
    }),
  };
  assert.equal(evaluateClaudeGuard(torScan, { blockOnUnsupported: true }).exitCode, 2);

  const lowScoreScan = {
    ...cleanScan,
    report: makeReport({ score: { value: 48, label: '高风险' } }),
  };
  assert.equal(evaluateClaudeGuard(lowScoreScan, { strict: true, minScore: 60 }).exitCode, 2);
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
            score: { value: 42, label: '高风险' },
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
    // Only lightweight identity check (whoami + claude trace) runs on cache hit, zero /api/ip calls.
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

test('formatters link correctly and redact IPs under --mask', () => {
  const scan = {
    mode: 'claude',
    targetIp: '198.51.100.42',
    cacheHit: false,
    whoami: { ip: '198.51.100.42' },
    report: makeReport({ ip: '198.51.100.42' }),
    claudeReport: null,
    splitRouting: { detected: false, defaultIp: '198.51.100.42', claudeIp: '198.51.100.42' },
    traces: { claude: { ok: true, ip: '198.51.100.42', loc: 'US', colo: 'LAX' } },
    probes: { anthropic: { ok: true, status: 401, verdict: 'reachable' } },
  };
  const guard = evaluateClaudeGuard(scan);

  const md = formatMarkdownReport(scan, guard, { mask: true });
  assert.ok(md.includes('198.51.x.x'));
  assert.ok(!md.includes('198.51.100.42'));
  assert.ok(md.includes('https://ipqc.cc/claude'));

  const hookLine = formatHookLine(scan, guard, { mask: true });
  assert.ok(hookLine.includes('198.51.x.x'));
  assert.ok(!hookLine.includes('198.51.100.42'));

  const jsonStr = formatJsonReport(scan, guard, { mask: true });
  assert.ok(!jsonStr.includes('198.51.100.42'));
  assert.ok(jsonStr.includes('198.51.x.x'));
});

test('parseArgs and runCli handle subcommands, strict exit code 2, and invalid flags', async () => {
  assert.equal(parseArgs([]).command, 'check');
  assert.equal(parseArgs(['claude', '--mask', '--md']).command, 'claude');
  assert.equal(parseArgs(['1.1.1.1']).targetIp, '1.1.1.1');
  assert.equal(parseArgs(['2001:db8::1']).command, 'ip');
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

test('repository files satisfy privacy and compliance hygiene checks', async () => {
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

  for (const file of files) {
    if (file === fileURLToPath(import.meta.url)) continue;
    const content = await fs.readFile(file, 'utf8');
    const rel = path.relative(REPO_ROOT, file);

    assert.equal(/\/Users\/bozhou/i.test(content), false, `Local path leaked in ${rel}`);
    for (const phrase of bannedPhrases) {
      assert.equal(content.includes(phrase), false, `Forbidden compliance phrase in ${rel}`);
    }
    for (const match of content.matchAll(ipv4Re)) {
      const ip = match[1];
      assert.ok(allowedIps.has(ip), `Unexpected hardcoded IP ${ip} in ${rel}`);
    }
  }
});
