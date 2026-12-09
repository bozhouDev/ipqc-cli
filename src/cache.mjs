import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_TTL_MS = 15 * 60 * 1000;
const CACHE_VERSION = 1;

export function getDefaultCacheFile(cacheDir) {
  const dir = cacheDir || path.join(os.homedir(), '.cache', 'ipqc-cli');
  return path.join(dir, 'cache.json');
}

export function makeCacheKey({ mode = 'check', targetIp = '', claudeIp = '', offline = false } = {}) {
  return [
    mode,
    targetIp || 'auto',
    claudeIp || '-',
    offline ? 'offline' : 'online',
  ].join(':');
}

async function loadCacheStore(cacheFile) {
  try {
    const raw = await fs.readFile(cacheFile, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || typeof parsed.entries !== 'object') {
      return { version: CACHE_VERSION, entries: {} };
    }
    return { version: CACHE_VERSION, entries: parsed.entries || {} };
  } catch {
    return { version: CACHE_VERSION, entries: {} };
  }
}

function pruneExpired(entries, ttlMs, now) {
  const next = {};
  for (const [key, item] of Object.entries(entries)) {
    if (!item || typeof item !== 'object') continue;
    if (typeof item.savedAt !== 'number') continue;
    if (now - item.savedAt < ttlMs && item.data !== undefined) {
      next[key] = item;
    }
  }
  return next;
}

export async function readCacheEntry(key, options = {}) {
  const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
  const now = options.now ?? Date.now();
  const cacheFile = options.cacheFile || getDefaultCacheFile(options.cacheDir);

  const store = await loadCacheStore(cacheFile);
  const entry = store.entries[key];
  if (!entry || typeof entry.savedAt !== 'number' || entry.data === undefined) {
    return null;
  }
  if (now - entry.savedAt >= ttlMs) {
    return null;
  }
  return {
    data: entry.data,
    savedAt: entry.savedAt,
    ageMs: Math.max(0, now - entry.savedAt),
  };
}

export async function writeCacheEntry(key, data, options = {}) {
  const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
  const now = options.now ?? Date.now();
  const cacheFile = options.cacheFile || getDefaultCacheFile(options.cacheDir);

  try {
    await fs.mkdir(path.dirname(cacheFile), { recursive: true });
    const store = await loadCacheStore(cacheFile);
    const cleaned = pruneExpired(store.entries, ttlMs, now);
    cleaned[key] = { savedAt: now, data };
    await fs.writeFile(
      cacheFile,
      JSON.stringify({ version: CACHE_VERSION, entries: cleaned }, null, 2),
      'utf8'
    );
    return true;
  } catch {
    return false;
  }
}
