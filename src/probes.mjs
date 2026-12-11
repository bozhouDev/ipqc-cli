import net from 'node:net';
import { makeCacheKey, readCacheEntry, writeCacheEntry } from './cache.mjs';
import { buildClaudeDoctorReport } from './doctor.mjs';
import {
  assertSafeDirectProbeUrl,
  createEnvAwareFetch,
  inspectLocalClaudeEnv,
  probeDirectNoProxyWhoami,
  probeIpv6Whoami,
} from './net-env.mjs';

export const CLI_VERSION = '0.2.0';
export const USER_AGENT = `ipqc-cli/${CLI_VERSION}`;
export const DEFAULT_BASE_URL = 'https://ipqc.cc';
export const DEFAULT_TIMEOUT_MS = 5000;
export const LINK_TOKEN_RE = /^[a-z0-9]{6,16}$/;

export function normalizeLinkToken(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().toLowerCase();
  if (!LINK_TOKEN_RE.test(trimmed)) return null;
  return trimmed;
}

export function parseCloudflareTrace(text) {
  if (!text || typeof text !== 'string') {
    return { ok: false, error: 'Empty trace response' };
  }
  const fields = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const eqIndex = line.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = line.slice(0, eqIndex).trim();
    const val = line.slice(eqIndex + 1).trim();
    fields[key] = val;
  }
  if (!fields.ip) {
    return { ok: false, error: 'Missing ip field in trace response', fields };
  }
  return {
    ok: true,
    ip: fields.ip,
    loc: fields.loc || null,
    colo: fields.colo || null,
    warp: fields.warp || null,
    ts: fields.ts || null,
    fields,
  };
}

async function fetchWithTimeout(url, options = {}) {
  const fetchImpl = options.fetchImpl || createEnvAwareFetch(options);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const headers = {
    'User-Agent': USER_AGENT,
    ...(options.headers || {}),
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, {
      method: options.method || 'GET',
      headers,
      ...(options.body !== undefined ? { body: options.body } : {}),
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchIpqcWhoami(options = {}) {
  const baseUrl = (options.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, '');
  try {
    const res = await fetchWithTimeout(`${baseUrl}/api/whoami`, {
      ...options,
      headers: { Accept: 'application/json' },
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data || !data.ip) {
      return {
        ok: false,
        status: res.status,
        error: data?.error || `HTTP ${res.status}`,
      };
    }
    return { ok: true, status: res.status, ...data };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error: err?.name === 'AbortError' ? 'Request timed out' : err?.message || 'Network error',
    };
  }
}

export async function fetchIpqcReport(ip, options = {}) {
  const baseUrl = (options.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, '');
  const params = new URLSearchParams();
  if (ip) params.set('ip', ip);
  if (options.offline) params.set('offline', '1');
  if (options.refresh) params.set('refresh', '1');
  const query = params.toString();
  const url = `${baseUrl}/api/ip${query ? `?${query}` : ''}`;

  try {
    const res = await fetchWithTimeout(url, {
      ...options,
      headers: { Accept: 'application/json' },
    });
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        retryAfterSec:
          data?.retryAfterSec ??
          (res.headers?.get('retry-after') ? Number(res.headers.get('retry-after')) : null),
        error: data?.error || `HTTP ${res.status}`,
      };
    }
    return { ok: true, status: res.status, data };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error: err?.name === 'AbortError' ? 'Request timed out' : err?.message || 'Network error',
    };
  }
}

export async function fetchTraceProbe(url, options = {}) {
  try {
    const res = await fetchWithTimeout(url, options);
    const text = await res.text();
    if (!res.ok) {
      return { ok: false, status: res.status, url, error: `HTTP ${res.status}` };
    }
    const parsed = parseCloudflareTrace(text);
    return { ...parsed, status: res.status, url };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      url,
      error: err?.name === 'AbortError' ? 'Request timed out' : err?.message || 'Network error',
    };
  }
}

function classify403Snippet(rawText) {
  const snippet = typeof rawText === 'string' ? rawText.slice(0, 4096) : '';
  let errorType = null;
  let hintTarget = snippet;

  try {
    const parsed = JSON.parse(snippet);
    if (parsed && typeof parsed === 'object') {
      if (typeof parsed.error?.type === 'string' && parsed.error.type.trim()) {
        errorType = parsed.error.type.trim().slice(0, 64);
      } else if (typeof parsed.type === 'string' && parsed.type.trim()) {
        errorType = parsed.type.trim().slice(0, 64);
      }
      hintTarget = `${parsed.error?.type || ''} ${parsed.error?.message || ''}`;
    }
  } catch {
    // Ignore non-JSON body; inspect bounded snippet only for classification.
  }

  const isRegionBlockHint =
    /(?:region|country|territory|unsupported|unavailable|forbidden|location|access_denied|not_available)/i.test(
      hintTarget
    );

  return { errorType, isRegionBlockHint };
}

export async function probeAnthropicModels(options = {}) {
  const url = 'https://api.anthropic.com/v1/models';
  const startedAt = Date.now();
  try {
    const res = await fetchWithTimeout(url, {
      ...options,
      headers: {
        'anthropic-version': '2023-06-01',
        Accept: 'application/json',
      },
    });
    const latencyMs = Math.max(0, Date.now() - startedAt);
    const dateHeader = res.headers?.get?.('date') || null;

    if (res.status === 403) {
      const bodyText = await res.text().catch(() => '');
      const { errorType, isRegionBlockHint } = classify403Snippet(bodyText);
      return {
        ok: true,
        reachable: false,
        blocked: true,
        status: 403,
        verdict: 'blocked_403',
        url,
        latencyMs,
        dateHeader,
        errorType,
        isRegionBlockHint,
      };
    }
    if (res.status === 401 || res.status === 200) {
      return {
        ok: true,
        reachable: true,
        blocked: false,
        status: res.status,
        verdict: 'reachable',
        url,
        latencyMs,
        dateHeader,
      };
    }
    if (res.status === 429) {
      return {
        ok: true,
        reachable: true,
        blocked: false,
        status: 429,
        verdict: 'rate_limited',
        url,
        latencyMs,
        dateHeader,
      };
    }
    return {
      ok: res.status < 500,
      reachable: res.status < 500,
      blocked: false,
      status: res.status,
      verdict: `http_${res.status}`,
      url,
      latencyMs,
      dateHeader,
    };
  } catch (err) {
    return {
      ok: false,
      reachable: false,
      blocked: false,
      status: 0,
      verdict: 'unreachable',
      error: err?.name === 'AbortError' ? 'Request timed out' : err?.message || 'Network error',
      url,
      latencyMs: Math.max(0, Date.now() - startedAt),
      dateHeader: null,
    };
  }
}

export async function fetchClaudeServiceStatus(options = {}) {
  const baseUrl = (options.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, '');
  const timeoutMs = Math.min(options.timeoutMs ?? 4000, 4000);
  try {
    const res = await fetchWithTimeout(`${baseUrl}/api/claude-status`, {
      ...options,
      timeoutMs,
      headers: { Accept: 'application/json' },
    });
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      return {
        ok: false,
        indicator: null,
        description: null,
        status: res.status,
        error: data?.error || `HTTP ${res.status}`,
      };
    }
    const ok = Boolean(data?.ok);
    return {
      ok,
      indicator: typeof data?.indicator === 'string' && data.indicator ? data.indicator : null,
      description: typeof data?.description === 'string' && data.description ? data.description : null,
      status: res.status,
      ...(ok ? {} : { error: data?.error || 'Status unavailable' }),
    };
  } catch (err) {
    return {
      ok: false,
      indicator: null,
      description: null,
      status: 0,
      error: err?.name === 'AbortError' ? 'Request timed out' : err?.message || 'Network error',
    };
  }
}

export async function probeOpenAICompliance(options = {}) {
  const url = 'https://api.openai.com/compliance/cookie_requirements';
  try {
    const res = await fetchWithTimeout(url, {
      ...options,
      headers: { Accept: 'application/json' },
    });
    if (res.status === 403) {
      return { ok: true, reachable: false, blocked: true, status: 403, verdict: 'blocked_403', url };
    }
    return {
      ok: res.status === 200,
      reachable: res.status === 200,
      blocked: false,
      status: res.status,
      verdict: res.status === 200 ? 'reachable' : `http_${res.status}`,
      url,
    };
  } catch (err) {
    return {
      ok: false,
      reachable: false,
      blocked: false,
      status: 0,
      verdict: 'unreachable',
      error: err?.name === 'AbortError' ? 'Request timed out' : err?.message || 'Network error',
      url,
    };
  }
}

export async function probeGeminiApi(options = {}) {
  const url = 'https://generativelanguage.googleapis.com/v1beta/models?key=invalid-probe';
  try {
    const res = await fetchWithTimeout(url, {
      ...options,
      headers: { Accept: 'application/json' },
    });
    if (res.status === 403) {
      return { ok: true, reachable: false, blocked: true, status: 403, verdict: 'blocked_403', url };
    }
    const reachable = res.status === 400 || res.status === 200;
    return {
      ok: reachable,
      reachable,
      blocked: false,
      status: res.status,
      verdict: reachable ? 'reachable' : `http_${res.status}`,
      url,
    };
  } catch (err) {
    return {
      ok: false,
      reachable: false,
      blocked: false,
      status: 0,
      verdict: 'unreachable',
      error: err?.name === 'AbortError' ? 'Request timed out' : err?.message || 'Network error',
      url,
    };
  }
}

function buildSplitRouting(defaultIp, claudeIp) {
  if (!defaultIp || !claudeIp) {
    return { detected: false, defaultIp: defaultIp || null, claudeIp: claudeIp || null };
  }
  return {
    detected: defaultIp !== claudeIp,
    defaultIp,
    claudeIp,
  };
}

function isPublicIpv6(ip) {
  if (!ip || net.isIP(ip) !== 6) return false;
  const lower = ip.trim().toLowerCase();
  if (lower === '::' || lower === '::1') return false;
  if (/^(?:fe[89ab][0-9a-f]:|fc[0-9a-f]{2}:|fd[0-9a-f]{2}:|ff[0-9a-f]{2}:)/i.test(lower)) {
    return false;
  }
  return true;
}

function computeClockSkewSec(whoami, anthropic, options = {}) {
  const candidates = [whoami?.timestamp, anthropic?.dateHeader];
  let serverMs = null;
  for (const raw of candidates) {
    if (typeof raw !== 'string' || !raw.trim()) continue;
    const parsed = Date.parse(raw);
    if (Number.isFinite(parsed)) {
      serverMs = parsed;
      break;
    }
  }
  if (serverMs === null) return null;
  const nowMs =
    typeof options.nowMs === 'function'
      ? options.nowMs()
      : typeof options.nowMs === 'number'
        ? options.nowMs
        : Date.now();
  const skew = Math.round((nowMs - serverMs) / 1000);
  return skew === 0 ? 0 : skew;
}

async function safeProbeDirectNoProxy(baseUrl, options) {
  const targetUrl = `${baseUrl}/api/whoami?f=ip`;
  try {
    assertSafeDirectProbeUrl(targetUrl, options);
    return await probeDirectNoProxyWhoami(baseUrl, {
      ...options,
      userAgent: USER_AGENT,
    });
  } catch (err) {
    if (/Anthropic|Claude/i.test(err?.message || '')) {
      throw err;
    }
    return {
      ok: false,
      skipped: Boolean(options.fetchImpl),
      ip: null,
      latencyMs: null,
      error: err?.message || 'Direct probe skipped',
    };
  }
}

async function fetchIpqcReportCached(ip, options = {}) {
  const useCache = !options.noCache && !options.refresh;
  const cacheKey = ip
    ? makeCacheKey({
        mode: 'ip-report',
        targetIp: ip,
        offline: Boolean(options.offline),
      })
    : null;

  if (useCache && cacheKey) {
    const cached = await readCacheEntry(cacheKey, options.cacheOptions);
    if (cached && cached.data?.ok && cached.data?.data) {
      return { ...cached.data, cacheHit: true };
    }
  }

  const res = await fetchIpqcReport(ip, options);
  if (res.ok && cacheKey && !options.noCache) {
    await writeCacheEntry(cacheKey, res, options.cacheOptions);
  }
  return res;
}

export async function runTargetIpScan(targetIp, options = {}) {
  const useCache = !options.noCache && !options.refresh;
  const cacheKey = makeCacheKey({
    mode: 'ip',
    targetIp,
    offline: Boolean(options.offline),
  });

  if (useCache) {
    const cached = await readCacheEntry(cacheKey, options.cacheOptions);
    if (cached) {
      return { ...cached.data, cacheHit: true, cachedAt: cached.savedAt };
    }
  }

  const reportRes = await fetchIpqcReport(targetIp, options);
  const scan = {
    mode: 'ip',
    checkedAt: new Date().toISOString(),
    targetIp,
    cacheHit: false,
    whoami: null,
    reportOk: reportRes.ok,
    reportError: reportRes.ok ? null : reportRes.error,
    reportStatus: reportRes.status,
    report: reportRes.ok ? reportRes.data : null,
    claudeReport: null,
    splitRouting: { detected: false, defaultIp: null, claudeIp: null },
    traces: {},
    probes: {},
  };

  if (reportRes.ok && !options.noCache) {
    await writeCacheEntry(cacheKey, scan, options.cacheOptions);
  }
  return scan;
}

async function runClaudeDoctorScan(mode, options = {}) {
  const baseUrl = (options.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, '');
  const localEnv = inspectLocalClaudeEnv(options.env || process.env);

  const [
    anthropicApiTrace,
    claudeTrace,
    claudeConsoleTrace,
    claudePlatformTrace,
    whoami,
    anthropic,
    claudeStatus,
    directNoProxy,
    ipv6Probe,
  ] = await Promise.all([
    fetchTraceProbe('https://api.anthropic.com/cdn-cgi/trace', options),
    fetchTraceProbe('https://claude.ai/cdn-cgi/trace', options),
    fetchTraceProbe('https://console.anthropic.com/cdn-cgi/trace', options),
    fetchTraceProbe('https://platform.claude.com/cdn-cgi/trace', options),
    fetchIpqcWhoami(options),
    probeAnthropicModels(options),
    fetchClaudeServiceStatus(options),
    safeProbeDirectNoProxy(baseUrl, options),
    probeIpv6Whoami(baseUrl, { ...options, userAgent: USER_AGENT }),
  ]);

  const defaultIp = whoami.ok ? whoami.ip : null;
  const claudeIp = claudeTrace.ok ? claudeTrace.ip : null;
  const anthropicApiIp = anthropicApiTrace.ok ? anthropicApiTrace.ip : null;
  const primaryExitIp = anthropicApiIp || claudeIp || defaultIp || null;

  const shouldFetchPrimaryClaudeReport = Boolean(
    primaryExitIp && defaultIp && primaryExitIp !== defaultIp
  );
  const shouldFetchIpv6Report = Boolean(
    ipv6Probe?.ok &&
      ipv6Probe.hasIpv6 &&
      isPublicIpv6(ipv6Probe.ip) &&
      ipv6Probe.ip !== defaultIp &&
      ipv6Probe.ip !== primaryExitIp
  );

  const [reportRes, claudeReportRes, ipv6ReportRes] = await Promise.all([
    defaultIp
      ? fetchIpqcReportCached(defaultIp, options)
      : primaryExitIp
        ? fetchIpqcReportCached(primaryExitIp, options)
        : fetchIpqcReport('', options),
    shouldFetchPrimaryClaudeReport
      ? fetchIpqcReportCached(primaryExitIp, options)
      : Promise.resolve(null),
    shouldFetchIpv6Report
      ? fetchIpqcReportCached(ipv6Probe.ip, { ...options, offline: true })
      : Promise.resolve(null),
  ]);

  const report = reportRes.ok ? reportRes.data : null;
  const resolvedDefaultIp = defaultIp || report?.ip || null;
  const compareClaudeIp =
    primaryExitIp && resolvedDefaultIp && primaryExitIp !== resolvedDefaultIp
      ? primaryExitIp
      : claudeIp || anthropicApiIp;
  const finalSplitRouting = buildSplitRouting(resolvedDefaultIp, compareClaudeIp);
  const clockSkewSec = computeClockSkewSec(whoami, anthropic, options);

  const scan = {
    mode,
    checkedAt: new Date().toISOString(),
    targetIp: resolvedDefaultIp,
    cacheHit: false,
    whoami: whoami.ok ? whoami : null,
    whoamiError: whoami.ok ? null : whoami.error,
    reportOk: reportRes.ok,
    reportError: reportRes.ok ? null : reportRes.error,
    reportStatus: reportRes.status,
    report,
    claudeReport: claudeReportRes && claudeReportRes.ok ? claudeReportRes.data : null,
    claudeReportError: claudeReportRes && !claudeReportRes.ok ? claudeReportRes.error : null,
    splitRouting: finalSplitRouting,
    traces: {
      claude: claudeTrace,
      anthropicApi: anthropicApiTrace,
      claudeConsole: claudeConsoleTrace,
      claudePlatform: claudePlatformTrace,
    },
    probes: {
      anthropic,
      claudeStatus,
    },
    deep: {
      localEnv,
      directNoProxy,
      ipv6Probe,
      ipv6Report: ipv6ReportRes && ipv6ReportRes.ok ? ipv6ReportRes.data : null,
      clockSkewSec,
    },
  };

  scan.doctor = buildClaudeDoctorReport(scan, options);
  return scan;
}

export async function runEgressScan(options = {}) {
  const mode = options.mode || 'check';
  if (mode === 'claude' || mode === 'doctor') {
    return runClaudeDoctorScan(mode, options);
  }

  const includeAllAi = mode === 'check';
  const useCache = !options.noCache && !options.refresh;

  const [whoami, claudeTrace] = await Promise.all([
    fetchIpqcWhoami(options),
    fetchTraceProbe('https://claude.ai/cdn-cgi/trace', options),
  ]);

  const defaultIp = whoami.ok ? whoami.ip : null;
  const claudeIp = claudeTrace.ok ? claudeTrace.ip : null;
  const splitRouting = buildSplitRouting(defaultIp, claudeIp);

  const cacheKey = makeCacheKey({
    mode,
    targetIp: defaultIp || 'unknown',
    claudeIp: claudeIp || '-',
    offline: Boolean(options.offline),
  });

  if (useCache && defaultIp) {
    const cached = await readCacheEntry(cacheKey, options.cacheOptions);
    if (cached) {
      return { ...cached.data, cacheHit: true, cachedAt: cached.savedAt };
    }
  }

  const tasks = {
    reportRes: fetchIpqcReport(defaultIp || '', options),
    anthropic: probeAnthropicModels(options),
    claudeReportRes:
      splitRouting.detected && claudeIp
        ? fetchIpqcReport(claudeIp, options)
        : Promise.resolve(null),
    chatgptTrace: includeAllAi
      ? fetchTraceProbe('https://chatgpt.com/cdn-cgi/trace', options)
      : Promise.resolve(null),
    openai: includeAllAi ? probeOpenAICompliance(options) : Promise.resolve(null),
    gemini: includeAllAi ? probeGeminiApi(options) : Promise.resolve(null),
  };

  const [reportRes, anthropic, claudeReportRes, chatgptTrace, openai, gemini] = await Promise.all([
    tasks.reportRes,
    tasks.anthropic,
    tasks.claudeReportRes,
    tasks.chatgptTrace,
    tasks.openai,
    tasks.gemini,
  ]);

  const report = reportRes.ok ? reportRes.data : null;
  const resolvedDefaultIp = defaultIp || report?.ip || null;
  const finalSplitRouting = buildSplitRouting(resolvedDefaultIp, claudeIp);

  const scan = {
    mode,
    checkedAt: new Date().toISOString(),
    targetIp: resolvedDefaultIp,
    cacheHit: false,
    whoami: whoami.ok ? whoami : null,
    whoamiError: whoami.ok ? null : whoami.error,
    reportOk: reportRes.ok,
    reportError: reportRes.ok ? null : reportRes.error,
    reportStatus: reportRes.status,
    report,
    claudeReport: claudeReportRes && claudeReportRes.ok ? claudeReportRes.data : null,
    claudeReportError: claudeReportRes && !claudeReportRes.ok ? claudeReportRes.error : null,
    splitRouting: finalSplitRouting,
    traces: {
      claude: claudeTrace,
      ...(chatgptTrace ? { chatgpt: chatgptTrace } : {}),
    },
    probes: {
      anthropic,
      ...(openai ? { openai } : {}),
      ...(gemini ? { gemini } : {}),
    },
  };

  if (reportRes.ok && resolvedDefaultIp && !options.noCache) {
    await writeCacheEntry(cacheKey, scan, options.cacheOptions);
  }
  return scan;
}

export async function collectCliDeepPayload(options = {}) {
  const baseUrl = (options.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, '');
  const probeTimeout = Math.min(options.timeoutMs ?? DEFAULT_TIMEOUT_MS, 3500);
  const probeOpts = { ...options, timeoutMs: probeTimeout };
  const localEnv = inspectLocalClaudeEnv(options.env || process.env);

  const [anthropicApiTrace, directNoProxy, ipv6Probe] = await Promise.all([
    fetchTraceProbe('https://api.anthropic.com/cdn-cgi/trace', probeOpts),
    safeProbeDirectNoProxy(baseUrl, probeOpts),
    probeIpv6Whoami(baseUrl, { ...probeOpts, userAgent: USER_AGENT }),
  ]);

  let a;
  if (anthropicApiTrace?.ok && anthropicApiTrace.ip && net.isIP(anthropicApiTrace.ip) !== 0) {
    const parts = [`ip=${anthropicApiTrace.ip}`];
    if (anthropicApiTrace.loc) parts.push(`loc=${anthropicApiTrace.loc}`);
    if (anthropicApiTrace.colo) parts.push(`colo=${anthropicApiTrace.colo}`);
    a = parts.join('&');
  }

  const b =
    directNoProxy?.ok && directNoProxy.ip && net.isIP(directNoProxy.ip) !== 0
      ? directNoProxy.ip
      : undefined;
  const c =
    ipv6Probe?.hasIpv6 && ipv6Probe.ip && net.isIP(ipv6Probe.ip) === 6
      ? ipv6Probe.ip
      : 'none';
  const d = localEnv.proxyEnvNames.join(',');
  const e1 =
    localEnv.noProxyHasLocalhost === null
      ? undefined
      : localEnv.noProxyHasLocalhost
        ? '1'
        : '0';
  const e2 = localEnv.baseUrlIsOfficial ? '1' : '0';

  const payload = {
    ...(a !== undefined ? { a } : {}),
    ...(b !== undefined ? { b } : {}),
    c,
    d,
    ...(e1 !== undefined ? { e1 } : {}),
    e2,
  };

  return {
    ...payload,
    payload,
    localEnv,
    anthropicApiTrace,
    directNoProxy,
    ipv6Probe,
  };
}

export async function linkCliSession(rawToken, options = {}) {
  const token = normalizeLinkToken(rawToken);
  if (!token) {
    return {
      ok: false,
      mode: 'link',
      status: 'invalid_token',
      token: typeof rawToken === 'string' ? rawToken.trim() : '',
      error: '无效的联动令牌：令牌应为 6-16 位字母或数字，请前往 https://ipqc.cc/cli 复制最新令牌。',
    };
  }

  const baseUrl = (options.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, '');
  const collected =
    options.deep === false
      ? {
          payload: {},
          localEnv: inspectLocalClaudeEnv(options.env || process.env),
        }
      : await collectCliDeepPayload(options);

  const postUrl = `${baseUrl}/api/cli-session/${encodeURIComponent(token)}`;
  try {
    const postRes = await fetchWithTimeout(postUrl, {
      ...options,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(collected.payload),
    });
    const postData = await postRes.json().catch(() => null);

    if (postRes.ok && postData?.ok && postData?.session) {
      const sess = postData.session;
      const sameEgress =
        typeof sess.isSameEgress === 'boolean'
          ? sess.isSameEgress
          : sess.browserIp && sess.cliIp
            ? sess.browserIp === sess.cliIp
            : null;
      return {
        ok: true,
        mode: 'link',
        deepLinked: true,
        status: 'matched',
        token: sess.token || token,
        checkedAt: new Date().toISOString(),
        sameEgress,
        cliDeep: sess.cliDeep || null,
        localEnv: collected.localEnv,
        session: {
          ...sess,
          token: sess.token || token,
          cliScore:
            typeof sess.cliScore === 'number' && Number.isFinite(sess.cliScore)
              ? sess.cliScore
              : null,
          isSameEgress: sameEgress,
        },
      };
    }

    if (
      (postRes.status === 404 || postRes.status === 410 || postRes.status === 400) &&
      typeof postData?.error === 'string' &&
      postData.error.trim()
    ) {
      if (postRes.status === 400) {
        return {
          ok: false,
          mode: 'link',
          status: 'invalid_token',
          httpStatus: 400,
          token,
          error: postData.error,
        };
      }
      const errMsg = postData.error.includes('已过期')
        ? postData.error
        : `${postData.error}（已过期）`;
      return {
        ok: false,
        mode: 'link',
        status: 'expired',
        httpStatus: postRes.status,
        token,
        error: errMsg,
      };
    }

    if (postRes.status === 429 && typeof postData?.error === 'string') {
      return {
        ok: false,
        mode: 'link',
        status: 'http_error',
        httpStatus: 429,
        token,
        error: postData.error,
      };
    }
  } catch (err) {
    if (err?.name === 'AbortError') {
      return {
        ok: false,
        mode: 'link',
        status: 'timeout',
        httpStatus: 0,
        token,
        error: '上报终端出口超时（请检查网络连接后重试）。',
      };
    }
    // Otherwise fall through cleanly to legacy GET /api/cli-text + GET /api/cli-session.
  }

  const reportUrl = `${baseUrl}/api/cli-text?t=${encodeURIComponent(token)}`;
  const sessionUrl = `${baseUrl}/api/cli-session?t=${encodeURIComponent(token)}`;

  try {
    const reportRes = await fetchWithTimeout(reportUrl, {
      ...options,
      headers: { Accept: 'text/plain' },
    });
    if (!reportRes.ok) {
      return {
        ok: false,
        mode: 'link',
        status: 'http_error',
        httpStatus: reportRes.status,
        token,
        error: `上报终端出口失败（HTTP ${reportRes.status}），请稍后重试。`,
      };
    }
    await reportRes.text().catch(() => '');
  } catch (err) {
    const isTimeout = err?.name === 'AbortError';
    return {
      ok: false,
      mode: 'link',
      status: isTimeout ? 'timeout' : 'network_error',
      httpStatus: 0,
      token,
      error: isTimeout
        ? '上报终端出口超时（请检查网络连接后重试）。'
        : `上报终端出口失败：${err?.message || '网络异常'}`,
    };
  }

  try {
    const sessionRes = await fetchWithTimeout(sessionUrl, {
      ...options,
      headers: { Accept: 'application/json' },
    });
    const data = await sessionRes.json().catch(() => null);

    if (sessionRes.status === 404) {
      return {
        ok: false,
        mode: 'link',
        status: 'expired',
        httpStatus: 404,
        token,
        error: '联动令牌不存在或已过期（令牌有效期 2 分钟），请前往 https://ipqc.cc/cli 重新生成后重试。',
      };
    }
    if (sessionRes.status === 400) {
      return {
        ok: false,
        mode: 'link',
        status: 'invalid_token',
        httpStatus: 400,
        token,
        error: data?.error || '无效的联动令牌，请前往 https://ipqc.cc/cli 重新复制。',
      };
    }
    if (!sessionRes.ok || !data) {
      return {
        ok: false,
        mode: 'link',
        status: 'http_error',
        httpStatus: sessionRes.status,
        token,
        error: data?.error || `查询联动结果失败（HTTP ${sessionRes.status}）。`,
      };
    }

    if (data.status === 'expired') {
      return {
        ok: false,
        mode: 'link',
        status: 'expired',
        httpStatus: sessionRes.status,
        token,
        session: data,
        error: '联动令牌已过期（有效期 2 分钟），请前往 https://ipqc.cc/cli 重新生成。',
      };
    }

    if (data.status !== 'matched') {
      return {
        ok: false,
        mode: 'link',
        status: data.status || 'waiting',
        httpStatus: sessionRes.status,
        token,
        session: data,
        error: '终端出口尚未完成写入，请稍后重试或前往 https://ipqc.cc/cli 刷新令牌。',
      };
    }

    const sameEgress =
      typeof data.isSameEgress === 'boolean'
        ? data.isSameEgress
        : data.browserIp && data.cliIp
          ? data.browserIp === data.cliIp
          : null;

    return {
      ok: true,
      mode: 'link',
      deepLinked: false,
      status: 'matched',
      token: data.token || token,
      checkedAt: new Date().toISOString(),
      sameEgress,
      cliDeep: data.cliDeep || null,
      localEnv: collected.localEnv,
      session: {
        token: data.token || token,
        status: data.status,
        createdAt: data.createdAt || null,
        expiresAt: data.expiresAt || null,
        browserIp: data.browserIp || null,
        browserCountry: data.browserCountry || null,
        cliIp: data.cliIp || null,
        cliCountry: data.cliCountry || null,
        cliAsn: data.cliAsn || null,
        cliScore:
          typeof data.cliScore === 'number' && Number.isFinite(data.cliScore)
            ? data.cliScore
            : null,
        cliIpType: data.cliIpType || null,
        cliHitAt: data.cliHitAt || null,
        isSameEgress: sameEgress,
        ...(data.cliDeep ? { cliDeep: data.cliDeep } : {}),
      },
    };
  } catch (err) {
    const isTimeout = err?.name === 'AbortError';
    return {
      ok: false,
      mode: 'link',
      status: isTimeout ? 'timeout' : 'network_error',
      httpStatus: 0,
      token,
      error: isTimeout
        ? '获取联动结果超时（终端出口可能已上报，请切回 https://ipqc.cc/cli 查看）。'
        : `获取联动结果失败：${err?.message || '网络异常'}`,
    };
  }
}
