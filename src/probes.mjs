import { makeCacheKey, readCacheEntry, writeCacheEntry } from './cache.mjs';

export const CLI_VERSION = '0.1.0';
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
      status: 'matched',
      token: data.token || token,
      checkedAt: new Date().toISOString(),
      sameEgress,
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
