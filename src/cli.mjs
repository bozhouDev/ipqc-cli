import net from 'node:net';
import {
  formatHookLine,
  formatJsonReport,
  formatLinkJsonReport,
  formatLinkMarkdownReport,
  formatLinkTextReport,
  formatMarkdownReport,
  formatTextReport,
} from './format.mjs';
import { evaluateClaudeGuard } from './guard.mjs';
import {
  CLI_VERSION,
  linkCliSession,
  normalizeLinkToken,
  runEgressScan,
  runTargetIpScan,
} from './probes.mjs';

export const HELP_TEXT = `ipqc-cli v${CLI_VERSION} — Terminal egress IP purity & Claude Code guard CLI
Powered by https://ipqc.cc/claude & https://ipqc.cc/

Usage:
  ipqc                     Check current terminal egress IP & AI endpoints
  ipqc check               Alias of default egress check
  ipqc claude              12-item Claude Code terminal environment checkup
  ipqc doctor              Alias of ipqc claude (12-item terminal checkup)
  ipqc hook                Compact 1-line check for Claude Code SessionStart hook
  ipqc <ip>                Inspect a specific IPv4 or IPv6 address (e.g. 1.1.1.1)
  ipqc --link <token>      Deep sync (exit, TUN, IPv6, proxy env vars, NO_PROXY) with ipqc.cc/claude & ipqc.cc/cli

Options:
  --link <token>           Deep sync terminal checkup with ipqc.cc/claude & ipqc.cc/cli (6-16 char token)
  --md                     Output Markdown table card (Chinese by default; great for NodeSeek / linux.do / issues)
  --json                   Output structured JSON
  --mask                   Mask IP addresses & PTR hostnames (e.g. 198.51.x.x)
  --lang <zh|en>           Output language for Markdown / link / score labels (default: zh)
  --strict                 Exit with code 2 on hard Claude risk signals (403/Tor/DROP/low score) or --link mismatch
  --block-on-unsupported   Alias of --strict
  --min-score <0-100>      Minimum purity score threshold used with --strict
  --no-cache               Skip reading/writing local cache (~/.cache/ipqc-cli/cache.json)
  --refresh                Force upstream refresh on ipqc.cc
  --offline                Query ipqc.cc offline database cache only
  -h, --help               Show this help text
  -v, --version            Show version

Disclaimer:
  Measures network/IP-layer signals only. Account history, payment, and usage
  compliance are independent and cannot be inferred from IP score alone.
`;

export function parseArgs(argv) {
  const opts = {
    command: null,
    targetIp: null,
    linkToken: null,
    lang: 'zh',
    md: false,
    json: false,
    mask: false,
    strict: false,
    blockOnUnsupported: false,
    minScore: null,
    noCache: false,
    refresh: false,
    offline: false,
    help: false,
    version: false,
    error: null,
  };

  const positionals = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--md') {
      opts.md = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--mask') {
      opts.mask = true;
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--block-on-unsupported') {
      opts.blockOnUnsupported = true;
      opts.strict = true;
    } else if (arg === '--no-cache') {
      opts.noCache = true;
    } else if (arg === '--refresh') {
      opts.refresh = true;
    } else if (arg === '--offline') {
      opts.offline = true;
    } else if (arg === '--link' || arg.startsWith('--link=')) {
      const hasEq = arg.includes('=');
      const nextVal = hasEq ? arg.slice(arg.indexOf('=') + 1) : argv[i + 1];
      if (!hasEq && (nextVal === undefined || nextVal.startsWith('-'))) {
        opts.error = '缺少联动令牌：请使用 ipqc --link <token>（从 https://ipqc.cc/cli 复制 6-16 位字母或数字令牌）';
        return opts;
      }
      if (!hasEq) i += 1;
      const normalized = normalizeLinkToken(nextVal);
      if (!normalized) {
        opts.error = `无效的联动令牌 "${nextVal ?? ''}"：令牌应为 6-16 位字母或数字，请前往 https://ipqc.cc/cli 复制最新令牌`;
        return opts;
      }
      opts.linkToken = normalized;
    } else if (arg === '--lang' || arg.startsWith('--lang=')) {
      const rawVal = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      const lower = typeof rawVal === 'string' ? rawVal.trim().toLowerCase() : '';
      if (lower !== 'zh' && lower !== 'en') {
        opts.error = `Invalid --lang value: ${rawVal ?? '(missing)'} (expected zh or en)`;
        return opts;
      }
      opts.lang = lower;
    } else if (arg === '--min-score' || arg.startsWith('--min-score=')) {
      const rawVal = arg.includes('=') ? arg.split('=', 2)[1] : argv[++i];
      const num = Number(rawVal);
      if (rawVal === undefined || rawVal === '' || Number.isNaN(num) || num < 0 || num > 100) {
        opts.error = `Invalid --min-score value: ${rawVal ?? '(missing)'} (expected 0-100)`;
        return opts;
      }
      opts.minScore = num;
    } else if (arg.startsWith('-')) {
      opts.error = `Unknown option: ${arg}`;
      return opts;
    } else {
      positionals.push(arg);
    }
  }

  if (positionals.length > 1) {
    opts.error = `Unexpected extra argument: ${positionals[1]}`;
    return opts;
  }

  const sub = positionals[0];
  if (opts.linkToken) {
    if (sub && sub !== 'check' && sub !== 'claude' && sub !== 'doctor' && sub !== 'link') {
      opts.error = '--link 仅用于上报当前终端出口 IP，不能与指定 IP 或其他子命令同时使用';
      return opts;
    }
    opts.command = 'link';
    return opts;
  }

  if (!sub || sub === 'check') {
    opts.command = 'check';
  } else if (sub === 'claude' || sub === 'doctor' || sub === 'hook') {
    opts.command = sub;
  } else if (net.isIP(sub) !== 0) {
    opts.command = 'ip';
    opts.targetIp = sub;
  } else {
    opts.error = `Unknown command or invalid IP address: ${sub}`;
  }
  return opts;
}

export async function runCli(argv, deps = {}) {
  const stdout = deps.stdout || process.stdout;
  const stderr = deps.stderr || process.stderr;
  const opts = parseArgs(argv);

  if (opts.help) {
    stdout.write(`${HELP_TEXT}\n`);
    return 0;
  }
  if (opts.version) {
    stdout.write(`${CLI_VERSION}\n`);
    return 0;
  }
  if (opts.error) {
    stderr.write(`Error: ${opts.error}\nRun "ipqc --help" for usage.\n`);
    return 1;
  }

  if (opts.command === 'link') {
    const result = await (deps.linkCliSession || linkCliSession)(opts.linkToken, {
      fetchImpl: deps.fetchImpl,
      baseUrl: deps.baseUrl,
      timeoutMs: deps.timeoutMs,
      ...(deps.env ? { env: deps.env } : {}),
    });

    const formatOpts = { mask: opts.mask, lang: opts.lang, color: deps.color };
    let rendered;
    if (opts.json) {
      rendered = formatLinkJsonReport(result, formatOpts);
    } else if (opts.md) {
      rendered = formatLinkMarkdownReport(result, formatOpts);
    } else {
      rendered = formatLinkTextReport(result, formatOpts);
    }

    if (!result.ok) {
      if (opts.json) {
        stdout.write(`${rendered}\n`);
      } else {
        stderr.write(`${rendered}\n`);
      }
      return 1;
    }

    stdout.write(`${rendered}\n`);
    return opts.strict && result.sameEgress === false ? 2 : 0;
  }

  const probeOptions = {
    mode: opts.command === 'doctor' ? 'doctor' : opts.command === 'claude' ? 'claude' : opts.command,
    noCache: opts.noCache,
    refresh: opts.refresh,
    offline: opts.offline,
    fetchImpl: deps.fetchImpl,
    baseUrl: deps.baseUrl,
    timeoutMs: deps.timeoutMs,
    cacheOptions: deps.cacheOptions,
    ...(deps.env ? { env: deps.env } : {}),
  };

  const scan =
    opts.command === 'ip'
      ? await (deps.runTargetIpScan || runTargetIpScan)(opts.targetIp, probeOptions)
      : await (deps.runEgressScan || runEgressScan)(probeOptions);

  const guard = evaluateClaudeGuard(scan, {
    strict: opts.strict,
    blockOnUnsupported: opts.blockOnUnsupported,
    minScore: opts.minScore,
  });

  const formatOpts = { mask: opts.mask, lang: opts.lang, color: deps.color };
  let rendered;
  if (opts.json) {
    rendered = formatJsonReport(scan, guard, formatOpts);
  } else if (opts.md) {
    rendered = formatMarkdownReport(scan, guard, formatOpts);
  } else if (opts.command === 'hook') {
    rendered = formatHookLine(scan, guard, formatOpts);
  } else {
    rendered = formatTextReport(scan, guard, formatOpts);
  }

  if (guard.blocked && opts.command === 'hook') {
    stderr.write(`${rendered}\n`);
  } else {
    stdout.write(`${rendered}\n`);
  }
  return guard.exitCode;
}
