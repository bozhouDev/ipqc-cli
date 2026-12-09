import { makeCacheKey, readCacheEntry, writeCacheEntry } from './cache.mjs';

export const CLI_VERSION = '0.1.0';
export const USER_AGENT = `ipqc-cli/${CLI_VERSION}`;
export const DEFAULT_BASE_URL = 'https://ipqc.cc';
export const DEFAULT_TIMEOUT_MS = 5000;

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
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const headers = {
    'User-Agent': USER_AGENT,
    ...(options.headers || {}),
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, {
      method: 'GET',
      headers,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchIpqcWhoami(options = {}) {
  const baseUrl = options.baseUrl || DEFAULT_BASE_URL;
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
  const baseUrl = options.baseUrl || DEFAULT_BASE_URL;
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

export async function probeAnthropicModels(options = {}) {
  const url = 'https://api.anthropic.com/v1/models';
  try {
    const res = await fetchWithTimeout(url, {
      ...options,
      headers: {
        'anthropic-version': '2023-06-01',
        Accept: 'application/json',
      },
    });
    if (res.status === 403) {
      return { ok: true, reachable: false, blocked: true, status: 403, verdict: 'blocked_403', url };
    }
    if (res.status === 401 || res.status === 200) {
      return { ok: true, reachable: true, blocked: false, status: res.status, verdict: 'reachable', url };
    }
    if (res.status === 429) {
      return { ok: true, reachable: true, blocked: false, status: 429, verdict: 'rate_limited', url };
    }
    return {
      ok: res.status < 500,
      reachable: res.status < 500,
      blocked: false,
      status: res.status,
      verdict: `http_${res.status}`,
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

export async function runEgressScan(options = {}) {
  const mode = options.mode || 'check';
  const includeAllAi = mode === 'check' || mode === 'claude';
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
