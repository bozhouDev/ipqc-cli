import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { URL } from 'node:url';

export const ALLOWED_PROXY_ENV_NAMES = [
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
  'ANTHROPIC_BASE_URL',
];

const OFFICIAL_ANTHROPIC_BASE_URL_RE = /^https:\/\/api\.anthropic\.com(?:\/|$)/i;
const ANTHROPIC_OR_CLAUDE_HOST_RE = /(?:^|\.)(?:anthropic\.com|claude\.ai|claude\.com)$/i;
const KNOWN_PROXY_SCHEMES = new Set(['http', 'https', 'socks5', 'socks5h', 'socks4']);
const MAX_CONNECT_HEADER_BYTES = 64 * 1024;
const MAX_REDIRECTS = 5;

function getEnvCaseInsensitive(env, canonicalName) {
  if (!env || typeof env !== 'object') return '';
  const targetUpper = canonicalName.toUpperCase();
  const targetLower = canonicalName.toLowerCase();

  for (const candidate of [env[targetUpper], env[targetLower]]) {
    if (typeof candidate === 'string' && candidate.trim().length > 0) {
      return candidate.trim();
    }
  }
  for (const [key, val] of Object.entries(env)) {
    if (key.toUpperCase() === targetUpper && typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
  }
  return '';
}

function extractProxyScheme(rawProxyUrl) {
  if (!rawProxyUrl || typeof rawProxyUrl !== 'string') return null;
  const match = rawProxyUrl.trim().match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (!match) return 'other';
  const scheme = match[1].toLowerCase();
  return KNOWN_PROXY_SCHEMES.has(scheme) ? scheme : 'other';
}

function isLocalhostNoProxyToken(rawToken) {
  const token = rawToken.trim().toLowerCase();
  if (!token) return false;
  if (token === '*') return true;

  let host = token;
  if (host.startsWith('[')) {
    const endIdx = host.indexOf(']');
    if (endIdx !== -1) {
      host = host.slice(1, endIdx);
    }
  } else if (host.includes(':') && !host.includes('::') && host.indexOf(':') === host.lastIndexOf(':')) {
    host = host.slice(0, host.indexOf(':'));
  }

  host = host.replace(/\.$/, '');
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

function isNodeNativeEnvProxyActive(env) {
  const envVal = getEnvCaseInsensitive(env, 'NODE_USE_ENV_PROXY');
  if (envVal === '1') return true;
  return Array.isArray(process.execArgv) && process.execArgv.includes('--use-env-proxy');
}

export function inspectLocalClaudeEnv(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : {};
  const proxyEnvNames = [];
  for (const name of ALLOWED_PROXY_ENV_NAMES) {
    if (getEnvCaseInsensitive(safeEnv, name)) {
      proxyEnvNames.push(name);
    }
  }

  const httpsProxy = getEnvCaseInsensitive(safeEnv, 'HTTPS_PROXY');
  const allProxy = getEnvCaseInsensitive(safeEnv, 'ALL_PROXY');
  const httpProxy = getEnvCaseInsensitive(safeEnv, 'HTTP_PROXY');
  const activeProxyRaw = httpsProxy || allProxy || httpProxy;
  const hasProxyEnv = Boolean(activeProxyRaw);
  const proxyScheme = hasProxyEnv ? extractProxyScheme(activeProxyRaw) : null;

  const noProxyRaw = getEnvCaseInsensitive(safeEnv, 'NO_PROXY');
  let noProxyHasLocalhost = null;
  if (hasProxyEnv || noProxyRaw.length > 0) {
    const tokens = noProxyRaw
      .split(/[\s,]+/)
      .map((t) => t.trim())
      .filter(Boolean);
    noProxyHasLocalhost = tokens.some(isLocalhostNoProxyToken);
  }

  const rawBaseUrl = getEnvCaseInsensitive(safeEnv, 'ANTHROPIC_BASE_URL');
  let baseUrlStatus = 'unset';
  if (rawBaseUrl) {
    baseUrlStatus = OFFICIAL_ANTHROPIC_BASE_URL_RE.test(rawBaseUrl) ? 'official' : 'custom';
  }
  const baseUrlIsOfficial = baseUrlStatus !== 'custom';

  const hasAnthropicApiKey = Boolean(getEnvCaseInsensitive(safeEnv, 'ANTHROPIC_API_KEY'));
  const hasAnthropicAuthToken = Boolean(getEnvCaseInsensitive(safeEnv, 'ANTHROPIC_AUTH_TOKEN'));

  let systemTimezone = null;
  try {
    systemTimezone = Intl.DateTimeFormat().resolvedOptions().timeZone || null;
  } catch {
    systemTimezone = null;
  }

  const rawOffset = -new Date().getTimezoneOffset();
  const utcOffsetMinutes = rawOffset === 0 ? 0 : rawOffset;

  return {
    proxyEnvNames,
    hasProxyEnv,
    proxyScheme,
    nodeNativeEnvProxyActive: isNodeNativeEnvProxyActive(safeEnv),
    noProxyHasLocalhost,
    baseUrlStatus,
    baseUrlIsOfficial,
    hasAnthropicApiKey,
    hasAnthropicAuthToken,
    systemTimezone,
    utcOffsetMinutes,
  };
}

export function assertSafeDirectProbeUrl(rawUrl, options = {}) {
  const parsed = new URL(String(rawUrl));
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');

  if (ANTHROPIC_OR_CLAUDE_HOST_RE.test(hostname)) {
    throw new Error('Refusing direct no-proxy probe to Anthropic/Claude domain');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported probe protocol: ${parsed.protocol}`);
  }

  if (options.allowCustomBaseHost === true) {
    return parsed;
  }

  const isAllowed =
    hostname === 'ipqc.cc' ||
    hostname.endsWith('.ipqc.cc') ||
    hostname === 'localhost' ||
    hostname === '127.0.0.1';

  if (!isAllowed) {
    throw new Error('Refusing direct no-proxy probe to non-allowlisted host');
  }

  return parsed;
}

function ipv4ToUint32(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    acc = acc * 256 + n;
  }
  return acc >>> 0;
}

function ipv6ToBuffer(rawIp) {
  let ip = rawIp.trim().toLowerCase();
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);

  let ipv4TailBytes = null;
  const lastColon = ip.lastIndexOf(':');
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes('.')) {
    const v4 = ip.slice(lastColon + 1);
    if (!net.isIPv4(v4)) return null;
    ipv4TailBytes = v4.split('.').map(Number);
    ip = ip[lastColon - 1] === ':' ? ip.slice(0, lastColon + 1) : ip.slice(0, lastColon);
  }

  const targetHextets = ipv4TailBytes ? 6 : 8;
  const halves = ip.split('::');
  if (halves.length > 2) return null;

  const parsePart = (part) => {
    if (!part) return [];
    const segs = part.split(':');
    const out = [];
    for (const seg of segs) {
      if (!/^[0-9a-f]{1,4}$/i.test(seg)) return null;
      out.push(parseInt(seg, 16));
    }
    return out;
  };

  let hextets;
  if (halves.length === 2) {
    const left = parsePart(halves[0]);
    const right = parsePart(halves[1]);
    if (!left || !right) return null;
    const missing = targetHextets - (left.length + right.length);
    if (missing < 1) return null;
    hextets = [...left, ...new Array(missing).fill(0), ...right];
  } else {
    hextets = parsePart(ip);
    if (!hextets || hextets.length !== targetHextets) return null;
  }

  const buf = Buffer.alloc(16);
  for (let i = 0; i < hextets.length; i++) {
    buf.writeUInt16BE(hextets[i], i * 2);
  }
  if (ipv4TailBytes) {
    for (let i = 0; i < 4; i++) {
      buf[12 + i] = ipv4TailBytes[i];
    }
  }
  return buf;
}

function ipv6ToBigInt(ip) {
  const buf = ipv6ToBuffer(ip);
  if (!buf) return null;
  return (buf.readBigUInt64BE(0) << 64n) | buf.readBigUInt64BE(8);
}

function parseTokenHostPort(rawToken) {
  let token = rawToken.trim().toLowerCase();
  if (!token) return null;

  let port = null;
  if (token.startsWith('[')) {
    const closeIdx = token.indexOf(']');
    if (closeIdx === -1) return null;
    const inside = token.slice(1, closeIdx);
    const rest = token.slice(closeIdx + 1);
    if (rest.startsWith(':')) {
      port = rest.slice(1);
    }
    token = inside;
  } else if (token.includes(':') && !token.includes('::') && token.indexOf(':') === token.lastIndexOf(':')) {
    const idx = token.indexOf(':');
    port = token.slice(idx + 1);
    token = token.slice(0, idx);
  }

  return { host: token.replace(/\.$/, ''), port };
}

function matchesNoProxy(targetUrl, noProxyRaw) {
  if (!noProxyRaw) return false;
  const targetHost = targetUrl.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  const targetPort = targetUrl.port || (targetUrl.protocol === 'https:' ? '443' : '80');
  const targetIsV4 = net.isIPv4(targetHost);
  const targetIsV6 = net.isIPv6(targetHost);

  const tokens = noProxyRaw
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  for (const rawToken of tokens) {
    if (rawToken === '*') return true;

    const slashIdx = rawToken.indexOf('/');
    if (slashIdx !== -1) {
      const netIp = rawToken.slice(0, slashIdx).replace(/^\[|\]$/g, '');
      const prefix = Number(rawToken.slice(slashIdx + 1));
      if (targetIsV4 && net.isIPv4(netIp) && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
        const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
        if ((ipv4ToUint32(targetHost) & mask) === (ipv4ToUint32(netIp) & mask)) {
          return true;
        }
      } else if (targetIsV6 && net.isIPv6(netIp) && Number.isInteger(prefix) && prefix >= 0 && prefix <= 128) {
        const targetVal = ipv6ToBigInt(targetHost);
        const netVal = ipv6ToBigInt(netIp);
        if (targetVal !== null && netVal !== null) {
          const shift = BigInt(128 - prefix);
          if ((targetVal >> shift) === (netVal >> shift)) {
            return true;
          }
        }
      }
      continue;
    }

    const parsedToken = parseTokenHostPort(rawToken);
    if (!parsedToken || !parsedToken.host) continue;
    if (parsedToken.port && parsedToken.port !== targetPort) continue;

    const pattern = parsedToken.host;
    if (net.isIP(pattern)) {
      if (net.isIPv6(pattern) && targetIsV6) {
        if (ipv6ToBigInt(pattern) === ipv6ToBigInt(targetHost)) return true;
      } else if (targetHost === pattern) {
        return true;
      }
      continue;
    }

    if (targetIsV4 || targetIsV6) continue;

    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1);
      if (targetHost.endsWith(suffix)) return true;
    } else if (pattern.startsWith('.')) {
      const bare = pattern.slice(1);
      if (targetHost === bare || targetHost.endsWith(pattern)) return true;
    } else if (targetHost === pattern || targetHost.endsWith(`.${pattern}`)) {
      return true;
    }
  }

  return false;
}

function resolveProxyForUrl(targetUrl, env) {
  const noProxyRaw = getEnvCaseInsensitive(env, 'NO_PROXY');
  if (matchesNoProxy(targetUrl, noProxyRaw)) {
    return null;
  }

  const httpsProxy = getEnvCaseInsensitive(env, 'HTTPS_PROXY');
  const httpProxy = getEnvCaseInsensitive(env, 'HTTP_PROXY');
  const allProxy = getEnvCaseInsensitive(env, 'ALL_PROXY');

  if (targetUrl.protocol === 'https:') {
    return httpsProxy || allProxy || httpProxy || null;
  }
  if (targetUrl.protocol === 'http:') {
    return httpProxy || allProxy || null;
  }
  return null;
}

function parseProxyUrl(rawProxy) {
  const trimmed = rawProxy.trim();
  const normalized = trimmed.includes('://') ? trimmed : `http://${trimmed}`;
  const url = new URL(normalized);
  const scheme = url.protocol.slice(0, -1).toLowerCase();
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const defaultPort =
    scheme === 'https' ? 443 : scheme === 'http' ? 80 : 1080;
  const port = Number(url.port) || defaultPort;
  const hasCreds = Boolean(url.username || url.password);
  const username = url.username ? decodeURIComponent(url.username) : '';
  const password = url.password ? decodeURIComponent(url.password) : '';

  return {
    scheme,
    host,
    port,
    hasCreds,
    username,
    password,
  };
}

function createAbortError(message = 'The operation was aborted') {
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

function createSocketReader(socket, signal) {
  let buffered = Buffer.alloc(0);
  let closed = false;
  let socketError = null;
  let waiter = null;

  const wake = () => {
    if (waiter) {
      const fn = waiter;
      waiter = null;
      fn();
    }
  };

  const onData = (chunk) => {
    buffered = buffered.length === 0 ? chunk : Buffer.concat([buffered, chunk]);
    wake();
  };

  const onError = (err) => {
    socketError = err;
    closed = true;
    wake();
  };

  const onClose = () => {
    closed = true;
    wake();
  };

  const onAbort = () => {
    socketError = createAbortError();
    closed = true;
    socket.destroy(socketError);
    wake();
  };

  socket.on('data', onData);
  socket.on('error', onError);
  socket.on('close', onClose);
  if (signal) {
    if (signal.aborted) {
      onAbort();
    } else {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  }

  async function waitMore() {
    if (socketError) throw socketError;
    if (closed) throw new Error('Proxy connection closed unexpectedly');
    await new Promise((resolve) => {
      waiter = resolve;
    });
    if (socketError) throw socketError;
  }

  async function readBytes(count) {
    while (buffered.length < count) {
      if (closed && buffered.length < count) {
        throw socketError || new Error('Proxy connection closed unexpectedly');
      }
      await waitMore();
    }
    const out = buffered.subarray(0, count);
    buffered = buffered.subarray(count);
    return out;
  }

  async function readUntil(delimiterBuf, maxBytes) {
    while (true) {
      const idx = buffered.indexOf(delimiterBuf);
      if (idx !== -1) {
        const endIdx = idx + delimiterBuf.length;
        const out = buffered.subarray(0, idx);
        buffered = buffered.subarray(endIdx);
        return out;
      }
      if (buffered.length > maxBytes) {
        throw new Error('Proxy CONNECT response header exceeded size limit');
      }
      if (closed) {
        throw socketError || new Error('Proxy connection closed during CONNECT');
      }
      await waitMore();
    }
  }

  function release() {
    socket.off('data', onData);
    socket.off('error', onError);
    socket.off('close', onClose);
    if (signal) {
      signal.removeEventListener('abort', onAbort);
    }
    if (buffered.length > 0) {
      const rest = buffered;
      buffered = Buffer.alloc(0);
      socket.unshift(rest);
    }
  }

  return { readBytes, readUntil, release };
}

function connectSocket({ host, port, useTls, signal }) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(createAbortError());
      return;
    }

    let settled = false;
    const socket = useTls
      ? tls.connect({
          host,
          port,
          servername: net.isIP(host) ? undefined : host,
          ALPNProtocols: ['http/1.1'],
        })
      : net.connect({ host, port });

    const cleanup = () => {
      socket.off(useTls ? 'secureConnect' : 'connect', onConnect);
      socket.off('error', onError);
      socket.off('close', onClose);
      if (signal) signal.removeEventListener('abort', onAbort);
    };

    const onConnect = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(socket);
    };

    const onError = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      socket.destroy();
      reject(new Error(`Proxy connection failed (${err?.code || 'network error'})`));
    };

    const onClose = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error('Proxy connection closed before ready'));
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      socket.on('error', () => {});
      socket.destroy();
      reject(createAbortError());
    };

    socket.once(useTls ? 'secureConnect' : 'connect', onConnect);
    socket.once('error', onError);
    socket.once('close', onClose);
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

function upgradeToTls(rawSocket, targetHost, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      rawSocket.destroy();
      reject(createAbortError());
      return;
    }

    let settled = false;
    const tlsSocket = tls.connect({
      socket: rawSocket,
      servername: net.isIP(targetHost) ? undefined : targetHost,
      ALPNProtocols: ['http/1.1'],
    });

    const cleanup = () => {
      tlsSocket.off('secureConnect', onSecure);
      tlsSocket.off('error', onError);
      tlsSocket.off('close', onClose);
      if (signal) signal.removeEventListener('abort', onAbort);
    };

    const onSecure = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(tlsSocket);
    };

    const onError = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      tlsSocket.destroy();
      reject(err);
    };

    const onClose = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error('TLS tunnel closed before handshake completed'));
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      tlsSocket.on('error', () => {});
      tlsSocket.destroy();
      reject(createAbortError());
    };

    tlsSocket.once('secureConnect', onSecure);
    tlsSocket.once('error', onError);
    tlsSocket.once('close', onClose);
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

async function openHttpProxyTunnel(proxyInfo, targetHost, targetPort, signal) {
  const socket = await connectSocket({
    host: proxyInfo.host,
    port: proxyInfo.port,
    useTls: proxyInfo.scheme === 'https',
    signal,
  });

  const reader = createSocketReader(socket, signal);
  try {
    const authority = targetHost.includes(':') ? `[${targetHost}]:${targetPort}` : `${targetHost}:${targetPort}`;
    const lines = [
      `CONNECT ${authority} HTTP/1.1`,
      `Host: ${authority}`,
      'Proxy-Connection: keep-alive',
    ];
    if (proxyInfo.hasCreds) {
      const token = Buffer.from(`${proxyInfo.username}:${proxyInfo.password}`, 'utf8').toString('base64');
      lines.push(`Proxy-Authorization: Basic ${token}`);
    }
    lines.push('', '');

    socket.write(lines.join('\r\n'));

    const headerRaw = await reader.readUntil(Buffer.from('\r\n\r\n'), MAX_CONNECT_HEADER_BYTES);
    const statusLine = headerRaw.toString('latin1').split('\r\n')[0] || '';
    const match = statusLine.match(/^HTTP\/1\.[01]\s+(\d{3})\b/i);
    const status = match ? Number(match[1]) : 0;
    if (status < 200 || status >= 300) {
      throw new Error(`Proxy CONNECT failed with HTTP ${status || 'invalid'}`);
    }

    reader.release();
    return socket;
  } catch (err) {
    reader.release();
    socket.on('error', () => {});
    socket.destroy();
    throw err;
  }
}

async function openSocks5Socket(proxyInfo, targetHost, targetPort, signal) {
  const socket = await connectSocket({
    host: proxyInfo.host,
    port: proxyInfo.port,
    useTls: false,
    signal,
  });

  const reader = createSocketReader(socket, signal);
  try {
    const greeting = proxyInfo.hasCreds
      ? Buffer.from([0x05, 0x02, 0x00, 0x02])
      : Buffer.from([0x05, 0x01, 0x00]);
    socket.write(greeting);

    const methodSel = await reader.readBytes(2);
    if (methodSel[0] !== 0x05) {
      throw new Error('Invalid SOCKS5 greeting version');
    }
    const chosenMethod = methodSel[1];
    if (chosenMethod === 0xff) {
      throw new Error('SOCKS5 proxy rejected authentication methods');
    }
    if (chosenMethod === 0x02) {
      if (!proxyInfo.hasCreds) {
        throw new Error('SOCKS5 proxy requires credentials');
      }
      const uBuf = Buffer.from(proxyInfo.username, 'utf8');
      const pBuf = Buffer.from(proxyInfo.password, 'utf8');
      if (uBuf.length > 255 || pBuf.length > 255) {
        throw new Error('SOCKS5 credentials exceed maximum length');
      }
      socket.write(
        Buffer.concat([Buffer.from([0x01, uBuf.length]), uBuf, Buffer.from([pBuf.length]), pBuf])
      );
      const authReply = await reader.readBytes(2);
      if (authReply[0] !== 0x01 || authReply[1] !== 0x00) {
        throw new Error('SOCKS5 authentication failed');
      }
    } else if (chosenMethod !== 0x00) {
      throw new Error(`Unsupported SOCKS5 auth method: ${chosenMethod}`);
    }

    let atyp;
    let addrBuf;
    if (net.isIPv4(targetHost)) {
      atyp = 0x01;
      addrBuf = Buffer.from(targetHost.split('.').map(Number));
    } else if (net.isIPv6(targetHost)) {
      atyp = 0x04;
      addrBuf = ipv6ToBuffer(targetHost);
      if (!addrBuf) throw new Error('Invalid IPv6 target address');
    } else {
      const hostBuf = Buffer.from(targetHost, 'utf8');
      if (hostBuf.length === 0 || hostBuf.length > 255) {
        throw new Error('Invalid SOCKS5 target hostname length');
      }
      atyp = 0x03;
      addrBuf = Buffer.concat([Buffer.from([hostBuf.length]), hostBuf]);
    }

    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);

    socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, atyp]), addrBuf, portBuf]));

    const replyHead = await reader.readBytes(4);
    if (replyHead[0] !== 0x05) {
      throw new Error('Invalid SOCKS5 reply version');
    }
    if (replyHead[1] !== 0x00) {
      throw new Error(`SOCKS5 CONNECT failed with reply code ${replyHead[1]}`);
    }

    const replyAtyp = replyHead[3];
    if (replyAtyp === 0x01) {
      await reader.readBytes(6);
    } else if (replyAtyp === 0x04) {
      await reader.readBytes(18);
    } else if (replyAtyp === 0x03) {
      const lenBuf = await reader.readBytes(1);
      await reader.readBytes(lenBuf[0] + 2);
    } else {
      throw new Error(`Unknown SOCKS5 reply address type: ${replyAtyp}`);
    }

    reader.release();
    return socket;
  } catch (err) {
    reader.release();
    socket.on('error', () => {});
    socket.destroy();
    throw err;
  }
}

function normalizeRequestBody(body) {
  if (body === undefined || body === null) return null;
  if (Buffer.isBuffer(body)) return body;
  if (typeof body === 'string') return Buffer.from(body, 'utf8');
  if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  return Buffer.from(String(body), 'utf8');
}

function buildFetchHeaders(nodeHeaders) {
  const headers = new Headers();
  for (const [key, value] of Object.entries(nodeHeaders || {})) {
    if (Array.isArray(value)) {
      for (const item of value) {
        headers.append(key, item);
      }
    } else if (value !== undefined) {
      headers.set(key, String(value));
    }
  }
  return headers;
}

function executeHttp1OverSocket({
  socket,
  reqHostname,
  reqPort,
  reqPath,
  targetUrl,
  method,
  headers,
  bodyBuf,
  signal,
}) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      socket.on('error', () => {});
      socket.destroy();
      reject(createAbortError());
      return;
    }

    let settled = false;
    const agent = new http.Agent({ keepAlive: false });
    agent.createConnection = () => socket;

    const req = http.request(
      {
        hostname: reqHostname,
        port: reqPort,
        path: reqPath,
        method,
        headers,
        agent,
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('error', (err) => {
          if (settled) return;
          settled = true;
          cleanup();
          socket.on('error', () => {});
          socket.destroy();
          reject(err);
        });
        res.on('end', () => {
          if (settled) return;
          settled = true;
          cleanup();
          socket.destroy();
          const buf = Buffer.concat(chunks);
          const status = res.statusCode || 0;
          resolve({
            ok: status >= 200 && status < 300,
            status,
            statusText: res.statusMessage || '',
            url: targetUrl.href,
            headers: buildFetchHeaders(res.headers),
            text: async () => buf.toString('utf8'),
            json: async () => JSON.parse(buf.toString('utf8')),
            arrayBuffer: async () =>
              buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
          });
        });
      }
    );

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      req.on('error', () => {});
      socket.on('error', () => {});
      req.destroy();
      socket.destroy();
      reject(createAbortError());
    };

    const onReqError = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      socket.on('error', () => {});
      socket.destroy();
      reject(err);
    };

    const cleanup = () => {
      req.off('error', onReqError);
      if (signal) signal.removeEventListener('abort', onAbort);
    };

    req.on('error', onReqError);
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    if (bodyBuf && bodyBuf.length > 0) {
      req.end(bodyBuf);
    } else {
      req.end();
    }
  });
}

async function fetchSingleViaProxy(targetUrl, rawProxyUrl, init, signal) {
  const proxyInfo = parseProxyUrl(rawProxyUrl);
  const targetHost = targetUrl.hostname.replace(/^\[|\]$/g, '');
  const targetPort = Number(targetUrl.port) || (targetUrl.protocol === 'https:' ? 443 : 80);

  const normalizedHeaders = new Headers(init.headers || undefined);
  if (!normalizedHeaders.has('host')) {
    normalizedHeaders.set('host', targetUrl.host);
  }
  if (!normalizedHeaders.has('accept-encoding')) {
    normalizedHeaders.set('accept-encoding', 'identity');
  }
  normalizedHeaders.set('connection', 'close');

  const bodyBuf = normalizeRequestBody(init.body);
  if (bodyBuf !== null && !normalizedHeaders.has('content-length')) {
    normalizedHeaders.set('content-length', String(bodyBuf.length));
  }

  const reqHeaders = {};
  normalizedHeaders.forEach((value, key) => {
    reqHeaders[key] = value;
  });

  const method = (init.method || 'GET').toUpperCase();

  if (proxyInfo.scheme === 'http' || proxyInfo.scheme === 'https') {
    if (targetUrl.protocol === 'https:') {
      const tunnelSocket = await openHttpProxyTunnel(proxyInfo, targetHost, targetPort, signal);
      let tlsSocket;
      try {
        tlsSocket = await upgradeToTls(tunnelSocket, targetHost, signal);
      } catch (err) {
        tunnelSocket.on('error', () => {});
        tunnelSocket.destroy();
        throw err;
      }
      return executeHttp1OverSocket({
        socket: tlsSocket,
        reqHostname: targetHost,
        reqPort: targetPort,
        reqPath: `${targetUrl.pathname}${targetUrl.search}`,
        targetUrl,
        method,
        headers: reqHeaders,
        bodyBuf,
        signal,
      });
    }

    const proxySocket = await connectSocket({
      host: proxyInfo.host,
      port: proxyInfo.port,
      useTls: proxyInfo.scheme === 'https',
      signal,
    });
    if (proxyInfo.hasCreds) {
      const token = Buffer.from(`${proxyInfo.username}:${proxyInfo.password}`, 'utf8').toString('base64');
      reqHeaders['proxy-authorization'] = `Basic ${token}`;
    }
    reqHeaders['proxy-connection'] = 'close';

    return executeHttp1OverSocket({
      socket: proxySocket,
      reqHostname: proxyInfo.host,
      reqPort: proxyInfo.port,
      reqPath: targetUrl.href,
      targetUrl,
      method,
      headers: reqHeaders,
      bodyBuf,
      signal,
    });
  }

  if (proxyInfo.scheme === 'socks5' || proxyInfo.scheme === 'socks5h') {
    const rawSocket = await openSocks5Socket(proxyInfo, targetHost, targetPort, signal);
    let activeSocket = rawSocket;
    if (targetUrl.protocol === 'https:') {
      try {
        activeSocket = await upgradeToTls(rawSocket, targetHost, signal);
      } catch (err) {
        rawSocket.on('error', () => {});
        rawSocket.destroy();
        throw err;
      }
    }
    return executeHttp1OverSocket({
      socket: activeSocket,
      reqHostname: targetHost,
      reqPort: targetPort,
      reqPath: `${targetUrl.pathname}${targetUrl.search}`,
      targetUrl,
      method,
      headers: reqHeaders,
      bodyBuf,
      signal,
    });
  }

  throw new Error(`Unsupported proxy scheme: ${proxyInfo.scheme}`);
}

function buildCombinedSignal(externalSignal, timeoutMs) {
  if (!externalSignal && !(typeof timeoutMs === 'number' && timeoutMs > 0)) {
    return { signal: undefined, cleanup: () => {} };
  }
  const controller = new AbortController();
  let timer = null;

  const onExternalAbort = () => {
    controller.abort(externalSignal?.reason || createAbortError());
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason || createAbortError());
      return { signal: controller.signal, cleanup: () => {} };
    }
    externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }

  if (typeof timeoutMs === 'number' && timeoutMs > 0) {
    timer = setTimeout(() => {
      controller.abort(createAbortError('Request timed out'));
    }, timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();
  }

  return {
    signal: controller.signal,
    cleanup: () => {
      if (timer) clearTimeout(timer);
      if (externalSignal) externalSignal.removeEventListener('abort', onExternalAbort);
    },
  };
}

export function createEnvAwareFetch(options = {}) {
  if (typeof options.fetchImpl === 'function') {
    return options.fetchImpl;
  }

  const env = options.env || process.env;
  if (isNodeNativeEnvProxyActive(env)) {
    return globalThis.fetch;
  }

  const hasAnyProxy = Boolean(
    getEnvCaseInsensitive(env, 'HTTPS_PROXY') ||
      getEnvCaseInsensitive(env, 'HTTP_PROXY') ||
      getEnvCaseInsensitive(env, 'ALL_PROXY')
  );
  if (!hasAnyProxy) {
    return globalThis.fetch;
  }

  return async function envAwareFetch(input, init = {}) {
    let currentUrl = input instanceof URL ? new URL(input.href) : new URL(String(input));
    let currentInit = { ...(init || {}) };
    const redirectMode = currentInit.redirect || 'follow';
    const defaultTimeoutMs = init?.signal ? undefined : options.timeoutMs;
    const { signal, cleanup } = buildCombinedSignal(init?.signal, defaultTimeoutMs);

    try {
      for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
        const proxyRaw = resolveProxyForUrl(currentUrl, env);
        const response = proxyRaw
          ? await fetchSingleViaProxy(currentUrl, proxyRaw, currentInit, signal)
          : await globalThis.fetch(currentUrl, { ...currentInit, signal });

        const location = response.headers?.get?.('location');
        const isRedirect =
          location &&
          (response.status === 301 ||
            response.status === 302 ||
            response.status === 303 ||
            response.status === 307 ||
            response.status === 308);

        if (!isRedirect || redirectMode === 'manual') {
          return response;
        }
        if (redirectMode === 'error') {
          throw new Error(`Unexpected redirect to ${location}`);
        }
        if (hop === MAX_REDIRECTS) {
          throw new Error('Too many redirects');
        }

        const nextUrl = new URL(location, currentUrl);
        if (
          response.status === 303 ||
          ((response.status === 301 || response.status === 302) &&
            (currentInit.method || 'GET').toUpperCase() === 'POST')
        ) {
          currentInit = { ...currentInit, method: 'GET', body: undefined };
        }
        currentUrl = nextUrl;
      }
      throw new Error('Too many redirects');
    } finally {
      cleanup();
    }
  };
}

function directHttpRequest(parsedUrl, { timeoutMs, family, userAgent, signal }) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(createAbortError());
      return;
    }

    const transport = parsedUrl.protocol === 'http:' ? http : https;
    let settled = false;
    let timer = null;

    const req = transport.request(
      parsedUrl,
      {
        method: 'GET',
        agent: false,
        ...(family ? { family } : {}),
        headers: {
          Accept: 'text/plain',
          'User-Agent': userAgent || 'ipqc-cli',
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('error', (err) => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(err);
        });
        res.on('end', () => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve({
            ok: (res.statusCode || 0) >= 200 && (res.statusCode || 0) < 300,
            status: res.statusCode || 0,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      req.on('error', () => {});
      req.destroy();
      reject(createAbortError('Request timed out'));
    };

    const onError = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      req.off('error', onError);
      if (signal) signal.removeEventListener('abort', onAbort);
    };

    if (typeof timeoutMs === 'number' && timeoutMs > 0) {
      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        req.on('error', () => {});
        req.destroy();
        reject(createAbortError('Request timed out'));
      }, timeoutMs);
      if (typeof timer.unref === 'function') timer.unref();
    }

    req.on('error', onError);
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
    req.end();
  });
}

function extractIpFromWhoamiBody(rawBody) {
  if (typeof rawBody !== 'string') return null;
  const trimmed = rawBody.trim();
  if (!trimmed) return null;
  if (net.isIP(trimmed) !== 0) return trimmed;
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed.ip === 'string') {
        const candidate = parsed.ip.trim();
        if (net.isIP(candidate) !== 0) return candidate;
      }
    } catch {
      return null;
    }
  }
  return null;
}

export async function probeDirectNoProxyWhoami(baseUrl = 'https://ipqc.cc', options = {}) {
  const resolvedBase = baseUrl || 'https://ipqc.cc';
  const targetUrl = `${String(resolvedBase).replace(/\/+$/, '')}/api/whoami?f=ip`;
  const parsedTarget = assertSafeDirectProbeUrl(targetUrl, options);

  if (typeof options.directFetchImpl === 'function') {
    const startedAt = Date.now();
    const timeoutMs = options.timeoutMs ?? 4500;
    const { signal, cleanup } = buildCombinedSignal(options.signal, timeoutMs);
    try {
      const res = await options.directFetchImpl(targetUrl, {
        ...options,
        method: 'GET',
        headers: {
          Accept: 'text/plain',
          ...(options.headers || {}),
        },
        signal,
      });
      const latencyMs = Math.max(0, Date.now() - startedAt);
      if (!res?.ok) {
        return { ok: false, ip: null, latencyMs, error: `HTTP ${res?.status ?? 0}` };
      }
      const ip = extractIpFromWhoamiBody(await res.text());
      if (!ip) {
        return { ok: false, ip: null, latencyMs, error: 'Invalid IP response' };
      }
      return { ok: true, ip, latencyMs };
    } catch (err) {
      const latencyMs = Math.max(0, Date.now() - startedAt);
      return {
        ok: false,
        ip: null,
        latencyMs,
        error: err?.name === 'AbortError' ? 'Request timed out' : err?.message || 'Network error',
      };
    } finally {
      cleanup();
    }
  }

  if (typeof options.fetchImpl === 'function') {
    return { ok: false, skipped: true, ip: null, latencyMs: null };
  }

  const startedAt = Date.now();
  const timeoutMs = options.timeoutMs ?? 4500;
  try {
    const res = await directHttpRequest(parsedTarget, {
      timeoutMs,
      userAgent: options.userAgent,
      signal: options.signal,
    });
    const latencyMs = Math.max(0, Date.now() - startedAt);
    if (!res.ok) {
      return { ok: false, ip: null, latencyMs, error: `HTTP ${res.status}` };
    }
    const ip = extractIpFromWhoamiBody(res.body);
    if (!ip) {
      return { ok: false, ip: null, latencyMs, error: 'Invalid IP response' };
    }
    return { ok: true, ip, latencyMs };
  } catch (err) {
    const latencyMs = Math.max(0, Date.now() - startedAt);
    return {
      ok: false,
      ip: null,
      latencyMs,
      error: err?.name === 'AbortError' ? 'Request timed out' : err?.message || 'Network error',
    };
  }
}

export async function probeIpv6Whoami(baseUrl = 'https://ipqc.cc', options = {}) {
  const resolvedBase = baseUrl || 'https://ipqc.cc';
  const parsedBase = new URL(String(resolvedBase));
  const baseHost = parsedBase.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (ANTHROPIC_OR_CLAUDE_HOST_RE.test(baseHost)) {
    throw new Error('Refusing IPv6 probe to Anthropic/Claude domain');
  }

  const targetUrl =
    baseHost === 'ipqc.cc' || baseHost === 'www.ipqc.cc'
      ? 'https://v6.ipqc.cc/api/whoami?f=ip'
      : `${String(resolvedBase).replace(/\/+$/, '')}/api/whoami?f=ip`;
  const timeoutMs = Math.min(options.timeoutMs ?? 3500, 3500);

  if (typeof options.ipv6FetchImpl === 'function') {
    const startedAt = Date.now();
    const { signal, cleanup } = buildCombinedSignal(options.signal, timeoutMs);
    try {
      const res = await options.ipv6FetchImpl(targetUrl, {
        ...options,
        method: 'GET',
        headers: {
          Accept: 'text/plain',
          ...(options.headers || {}),
        },
        signal,
      });
      const latencyMs = Math.max(0, Date.now() - startedAt);
      if (!res?.ok) {
        return { ok: true, hasIpv6: false, ip: null, latencyMs };
      }
      const ip = extractIpFromWhoamiBody(await res.text());
      if (ip && net.isIP(ip) === 6) {
        return { ok: true, hasIpv6: true, ip, latencyMs };
      }
      return { ok: true, hasIpv6: false, ip: null, latencyMs };
    } catch {
      const latencyMs = Math.max(0, Date.now() - startedAt);
      return { ok: true, hasIpv6: false, ip: null, latencyMs };
    } finally {
      cleanup();
    }
  }

  if (typeof options.fetchImpl === 'function') {
    return { ok: false, skipped: true, hasIpv6: false, ip: null, latencyMs: null };
  }

  const startedAt = Date.now();
  const env = options.env || process.env;
  const parsedTarget = new URL(targetUrl);
  const proxyRaw = resolveProxyForUrl(parsedTarget, env);

  if (proxyRaw) {
    const { signal, cleanup } = buildCombinedSignal(options.signal, timeoutMs);
    try {
      const proxyFetch = createEnvAwareFetch({ ...options, env, timeoutMs });
      const res = await proxyFetch(targetUrl, {
        method: 'GET',
        headers: {
          Accept: 'text/plain',
          'User-Agent': options.userAgent || 'ipqc-cli',
        },
        signal,
      });
      const latencyMs = Math.max(0, Date.now() - startedAt);
      if (!res?.ok) {
        return { ok: true, hasIpv6: false, ip: null, latencyMs };
      }
      const ip = extractIpFromWhoamiBody(await res.text());
      if (ip && net.isIP(ip) === 6) {
        return { ok: true, hasIpv6: true, ip, latencyMs };
      }
      return { ok: true, hasIpv6: false, ip: null, latencyMs };
    } catch {
      const latencyMs = Math.max(0, Date.now() - startedAt);
      return { ok: true, hasIpv6: false, ip: null, latencyMs };
    } finally {
      cleanup();
    }
  }

  try {
    const res = await directHttpRequest(parsedTarget, {
      timeoutMs,
      family: 6,
      userAgent: options.userAgent,
      signal: options.signal,
    });
    const latencyMs = Math.max(0, Date.now() - startedAt);
    if (!res.ok) {
      return { ok: true, hasIpv6: false, ip: null, latencyMs };
    }
    const ip = extractIpFromWhoamiBody(res.body);
    if (ip && net.isIP(ip) === 6) {
      return { ok: true, hasIpv6: true, ip, latencyMs };
    }
    return { ok: true, hasIpv6: false, ip: null, latencyMs };
  } catch {
    const latencyMs = Math.max(0, Date.now() - startedAt);
    return { ok: true, hasIpv6: false, ip: null, latencyMs };
  }
}
