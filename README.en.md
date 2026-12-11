# ipqc-cli — Claude IP Check & Claude Code Terminal Egress CLI

**English** · [简体中文](./README.md)

> `v0.2.0` · Zero-dependency CLI & Claude Code `SessionStart` hook featuring the **12-item Claude Code terminal checkup (`doctor`)**, terminal egress IP purity scoring, RDAP Dual-ISP verification, browser-vs-CLI split-routing detection, and 9 DNSBL blacklists.  
> Powered by **[ipqc.cc/en/claude — Claude IP Check & 9-Dimension Environment Audit](https://ipqc.cc/en/claude)** and **[ipqc.cc/en — Free IP Purity, Residential vs. Datacenter & Leak Test](https://ipqc.cc/en)**. Companion Agent Skill: **[ipqc-toolkit](https://github.com/bozhouDev/ipqc-toolkit)**.

---

## Browser Web Check vs. Terminal CLI Check

Browser dashboards and CLI processes like Claude Code often take different network egress paths. Checking both gives you the full 21-item picture (9 browser checks + 12 terminal checks):

| Dimension | Browser Web ([`ipqc.cc/en/claude`](https://ipqc.cc/en/claude) & [`ipqc.cc/en`](https://ipqc.cc/en)) | Terminal CLI (`ipqc-cli` / `curl -s https://ipqc.cc/en`) |
| :--- | :--- | :--- |
| **What It Measures** | Active browser session & web-side egress IP | Actual terminal / Claude Code / Node / `curl` process egress IP |
| **Environment & Leak Audit** | **9-dimension browser environment audit**, **WebRTC leak**, **DNS leak**, **IPv6 leak** | **12-item terminal checkup**: 4 Anthropic domains, TUN vs. env proxy, IPv6 dual-stack, `NO_PROXY`, clock skew |
| **Anthropic Domain Probes** | Checks reachability across **4 Anthropic domains** from the browser | Probes **4 Anthropic domains** (`cdn-cgi/trace`) + `api.anthropic.com/v1/models` latency & HTTP code |
| **Split-Routing Detection** | Displays browser egress & lights up all CLI checks via [`ipqc.cc/cli`](https://ipqc.cc/cli) / [`ipqc.cc/claude`](https://ipqc.cc/claude) | Compares direct (no-proxy) `ipqc.cc`, proxy-aware `ipqc.cc`, and `api.anthropic.com` exits, syncing via `--link <token>` |
| **ASN & Blacklist Signals** | Purity score, Dual-ISP vs. pseudo Dual-ISP, Radar human ratio, **9 live DNSBLs** + offline feeds | Same RDAP Dual-ISP classification, Radar human traffic ratio, PTR/FCrDNS, `/24` neighbors, and **9 DNSBLs** |
| **Automation** | Interactive visual report in browser | Native **Claude Code `SessionStart` Hook** with `--strict` exit code `2` guard |

**Why check both?** Use [`ipqc.cc/en/claude`](https://ipqc.cc/en/claude) in your browser to catch **WebRTC / DNS / IPv6 leaks** and run the **9-dimension browser audit**, then run `npx -y github:bozhouDev/ipqc-cli doctor --mask` (and sync with `--link <token>`) to complete the **21-item end-to-end checkup**.

---

## Why `ipqc-cli`?

Browser IP dashboards and terminal AI tools often see **different** egress traffic:

1. **Browser vs. Terminal & Per-Domain Split Routing**: Your browser passes `claude.ai`, yet terminal Node / `curl` / Claude Code hits a different exit across `api.anthropic.com` vs. `claude.ai`, or relies on an env-only proxy instead of system TUN routing. Use `ipqc doctor --mask` and `ipqc --link <token>` to diagnose both.
2. **Country Code Alone Is Not Enough**: Seeing the target country in `cdn-cgi/trace` does not tell you whether the IP sits on a Spamhaus DROP / 9-DNSBL / noisy `/24` block, a hosting-subleased pseudo Dual-ISP (`subleased_hosting`), a pure backbone transit ASN (`backbone_transit`), or an unverified ISP block (`isp_unverified`).
3. **Local Env Pitfalls (`ANTHROPIC_BASE_URL` / `NO_PROXY`)**: A custom `ANTHROPIC_BASE_URL` relay or `NO_PROXY` missing `localhost` / `127.0.0.1` can silently alter endpoints or block local OAuth callbacks. `ipqc-cli` reads variable names and safe booleans only—never secret values.
4. **Zero Dependencies**: Written in pure Node.js >= 18 ESM (with built-in zero-dependency HTTP/HTTPS/SOCKS5 proxy-aware `fetch`), **zero npm dependencies**, plus instant `curl -s https://ipqc.cc/en` and a portable POSIX `sh` + `curl` script.

Related web diagnostics & companion repo:
- [Claude IP Check & 9-Dimension Environment Audit (`ipqc.cc/en/claude`)](https://ipqc.cc/en/claude)
- [Free IP Purity, Residential vs. Datacenter & Leak Test (`ipqc.cc/en`)](https://ipqc.cc/en)
- [Web vs. Terminal Egress Comparison (`ipqc.cc/cli`)](https://ipqc.cc/cli)
- [Open Scoring Methodology & Data Sources (`ipqc.cc/methodology`)](https://ipqc.cc/methodology)
- [ipqc-toolkit — Zero-Dependency Agent Skill (4-Gate Residential Check + Purity + 9 DNSBLs)](https://github.com/bozhouDev/ipqc-toolkit)

---

## Quick Start

Requires Node.js >= 18 (zero packages installed). Runs directly from GitHub today, or via `npx ipqc-cli` once published to npm:

```bash
# 1. Run the 12-item Claude Code Terminal Checkup (works right now, masked)
npx -y github:bozhouDev/ipqc-cli claude --mask
npx -y github:bozhouDev/ipqc-cli doctor --mask

# (After npm publish)
npx ipqc-cli doctor --mask

# 2. Inspect default terminal egress IP & Claude/ChatGPT/Gemini reachability
npx -y github:bozhouDev/ipqc-cli

# 3. Inspect any specific IP (example uses RFC 5737 documentation IP)
npx -y github:bozhouDev/ipqc-cli 198.51.100.42

# 4. Export a clean masked Markdown report with the 12-item checkup table
npx -y github:bozhouDev/ipqc-cli doctor --mask --md --lang en

# 5. Deep-sync terminal diagnostics with ipqc.cc/claude and ipqc.cc/cli
npx -y github:bozhouDev/ipqc-cli --link <token>
```

No Node.js installed? Run a one-line `curl` report or the zero-dependency POSIX `sh` + `curl` script:

```bash
# Instant plain-text terminal egress report (English / Chinese)
curl -s https://ipqc.cc/en
curl -s https://ipqc.cc

# Full POSIX sh + curl deep probe (api.anthropic.com & claude.ai trace, direct comparison, env audit)
curl -fsSL https://raw.githubusercontent.com/bozhouDev/ipqc-cli/main/scripts/ipqc-curl.sh | sh -s -- --mask
```

---

## 12-Item Claude Code Terminal Checkup (`ipqc claude` / `ipqc doctor`)

Starting in `v0.2.0`, `ipqc claude` and `ipqc doctor` run **12 structured read-only terminal diagnostics across 4 groups** without reading or printing any API keys, tokens, or proxy credentials:

| Group | Check Item | What It Verifies |
| :--- | :--- | :--- |
| **A. Exit & Deep Evidence** | 1. **Anthropic API Real Exit** | Resolves actual outbound IP via `api.anthropic.com/cdn-cgi/trace`, checking supported-region status and purity score |
| | 2. **RDAP Dual-ISP Verification** | Distinguishes verified native Dual-ISP (`native_isp`) from hosting-subleased pseudo Dual-ISP (`subleased_hosting`), backbone transit, datacenter, and unverified ISP |
| | 3. **Radar Traffic & `/24` Neighbors** | Reports Cloudflare Radar `humanRatio` (or honest `N/A` when unavailable) plus flagged `/24` subnet neighbor count |
| **B. Terminal Routing & Dual-Stack** | 4. **4-Domain Exit Parity** | Concurrently probes `cdn-cgi/trace` on `api.anthropic.com`, `claude.ai`, `console.anthropic.com`, and `platform.claude.com` for split routing |
| | 5. **TUN Takeover vs. Env Proxy** | Compares a direct no-proxy check (**strictly against `ipqc.cc/api/whoami?f=ip` only—never Anthropic/Claude domains**) against the `api.anthropic.com` exit to distinguish TUN takeover from env-only proxies |
| | 6. **Terminal IPv6 Dual-Stack** | Probes `v6.ipqc.cc` to surface unexpected, cross-country, or restricted-region IPv6 terminal exits |
| **C. Local Environment & Clock** | 7. **Proxy & `ANTHROPIC_BASE_URL` Audit** | Inspects `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` / `ANTHROPIC_BASE_URL` **names and official boolean only** (never values); flags custom relay URLs and notes `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` presence |
| | 8. **`NO_PROXY` Local OAuth Safety** | Warns when proxy env vars are active without `localhost`, `127.0.0.1`, `::1`, or `*` in `NO_PROXY`, which can disrupt local OAuth callbacks |
| | 9. **System Timezone & Clock Skew** | Checks system IANA timezone and flags clock skew above 120 seconds against server headers/timestamps |
| **D. API, Service Status & Web Pairing** | 10. **`api.anthropic.com` Auth Probe** | Read-only `/v1/models` probe measuring latency and HTTP status (`401` reachable vs. `403` blocked/error hints) |
| | 11. **Official Claude Service Status** | Fetches `ipqc.cc/api/claude-status` to separate official incidents from local terminal issues |
| | 12. **21-Item Web Sync Guidance** | Points to `ipqc.cc/en/claude` (9 browser checks) + `ipqc --link <token>` (12 terminal checks) |

---

## Deep Web vs. Terminal Sync (`--link <token>`)

1. Open **[ipqc.cc/claude](https://ipqc.cc/claude)** or **[ipqc.cc/cli](https://ipqc.cc/cli)** in your browser to generate a 2-minute ephemeral session token (shown as `t=<token>`).
2. Run in your local terminal:

```bash
npx -y github:bozhouDev/ipqc-cli --link <token>
# Also supported from doctor / claude subcommands, with --mask / --md / --lang en:
npx -y github:bozhouDev/ipqc-cli doctor --link <token> --mask --md --lang en
```

3. In `v0.2.0`, `--link <token>` automatically syncs sanitized deep terminal telemetry via `POST /api/cli-session/<token>` (`api.anthropic.com` trace, direct no-proxy `ipqc.cc` exit, terminal IPv6 status, proxy env var **names**, `NO_PROXY` localhost boolean, and `ANTHROPIC_BASE_URL` official boolean)—lighting up every terminal checkup item on `ipqc.cc/claude` and `ipqc.cc/cli` without ever exposing secret values. If the target endpoint has not been upgraded yet, it falls back seamlessly to legacy `GET /api/cli-text?t=<token>` + `GET /api/cli-session?t=<token>`. Add `--strict` to exit with code `2` if browser and terminal egress differ.

---

## Companion Agent Skill: `ipqc-toolkit`

Want your AI coding assistant (Claude Code, Codex, Cursor, Gemini, or Antigravity) to run **4-gate residential IP verification** (combining `ipqc.cc` server gates with local direct 5-RIR RDAP lookups), detailed purity breakdowns, and **9 live DNSBL checks** in natural language? Pair `ipqc-cli` with our zero-dependency Agent Skill:

- **[bozhouDev/ipqc-toolkit](https://github.com/bozhouDev/ipqc-toolkit)**
- Install: `npx skills@latest add bozhouDev/ipqc-toolkit -g`
- Web counterparts: [ipqc.cc/en](https://ipqc.cc/en) · [ipqc.cc/en/claude](https://ipqc.cc/en/claude)

---

## Claude Code `SessionStart` Hook

Add this snippet to `~/.claude/settings.json` (see [`examples/claude-settings.json`](./examples/claude-settings.json)):

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "npx -y github:bozhouDev/ipqc-cli hook --mask"
          }
        ]
      }
    ]
  }
}
```

To fail-fast with exit code `2` when hard network risk signals appear:

```json
"command": "npx -y github:bozhouDev/ipqc-cli hook --mask --strict --min-score 60"
```

### Guard Levels & `--strict` Behavior

With `--strict` (or `--block-on-unsupported`), the CLI exits with code `2` when any hard network-layer trigger fires:

- `https://api.anthropic.com/v1/models` returns HTTP `403`
- Egress IP is flagged as Tor exit, Spamhaus DROP, or Spamhaus ASN-DROP
- High-confidence blacklist cluster (`effectiveDnsblHits >= 2` or `ipsumHits >= 3`)
- Purity score falls below `--min-score <n>` (or score is unavailable due to insufficient evidence when `--min-score` is enforced)

Cautionary network signals surface as `WARN` (never silently `PASS`, exit code `0` unless `--strict` hard trigger fires):

- Datacenter / cloud ASN (`isDatacenter`)
- Pure backbone / wholesale transit ASN (`backbone_transit`, non-residential)
- Unverified ISP network lacking residential access evidence (`isp_unverified`)
- Insufficient evidence to produce a score (`score.value === null`, rendered as `N/A (insufficient evidence)` / `—（证据不足）`)
- Split-routing mismatch or single moderate blacklist hit
- Custom `ANTHROPIC_BASE_URL` relay, active proxy env missing `localhost` in `NO_PROXY`, or clock skew > 120s

---

## CLI Options

| Command / Flag | Description |
| --- | --- |
| `ipqc` / `ipqc check` | Inspect default egress IP score & Claude/ChatGPT/Gemini reachability |
| `ipqc claude` / `ipqc doctor` | Run the 12-item Claude Code terminal checkup (4 groups + guard verdict) |
| `ipqc hook` | Compact 1-line summary tailored for Claude Code `SessionStart` |
| `ipqc <ip>` | Query purity report for a specific IPv4 or IPv6 address |
| `--link <token>` | Sync deep terminal diagnostics via `POST /api/cli-session/<token>` to `ipqc.cc/claude` & `ipqc.cc/cli` (with legacy fallback) |
| `--md` | Render a Markdown summary card including the 12-item checkup table |
| `--json` | Emit structured JSON (respects `--mask` across `report`, `deep`, `doctor`, and `traces`) |
| `--mask` | Redact IPs (`198.51.x.x`, `2001:db8::xxxx`) and PTR prefixes before printing |
| `--lang <zh\|en>` | Language for checkup items, Markdown cards, `--link` output, and score labels (default: `zh`) |
| `--strict` | Exit with code `2` on hard risk signals (`--block-on-unsupported` alias) or `--link` mismatch |
| `--min-score <0-100>` | Minimum purity score enforced when `--strict` is set |
| `--no-cache` | Skip `~/.cache/ipqc-cli/cache.json` (15-min TTL) |
| `--refresh` | Ask `ipqc.cc` for an upstream refresh (`?refresh=1`) |
| `--offline` | Query `ipqc.cc` offline feeds only (`?offline=1`) |

---

## Privacy, Caching & Scope Disclaimer

- **Local 15-Minute Cache**: Cached in `~/.cache/ipqc-cli/cache.json` keyed by `(mode, targetIp, claudeIp, offline)`. If your egress IP changes, a fresh scan runs automatically; repeated hook runs on the same IP reuse cached purity scores.
- **Zero Secret Leakage**: Local environment checks inspect variable **names** (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`), proxy scheme prefixes, and safe booleans only—raw credentials, tokens, passwords, and custom endpoint URLs are never stored, printed, or uploaded.
- **Safe Direct-Probe Boundary**: Direct no-proxy comparison (`--noproxy` / `agent: false`) is strictly restricted to `ipqc.cc/api/whoami?f=ip` and is hardcoded to refuse any `anthropic.com`, `claude.ai`, or `claude.com` host.
- **Network-Layer Boundary**: Reports reflect IP/ASN reputation, RDAP, PTR, local proxy/clock configuration, and network reachability signals only. Account history, billing status, and platform usage compliance are independent and cannot be inferred from IP score alone.
- **Attribution**: Powered by [ipqc.cc/en](https://ipqc.cc/en) ([open methodology](https://ipqc.cc/methodology)), which includes DB-IP Lite geolocation data licensed under CC BY 4.0.

---

## Testing

```bash
git clone https://github.com/bozhouDev/ipqc-cli.git
cd ipqc-cli
npm test
```

Runs `node --test` natively on Node.js 18, 20, and 22. MIT License.
