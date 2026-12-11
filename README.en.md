# ipqc-cli — Claude IP Check & Claude Code Terminal Egress CLI

**English** · [简体中文](./README.md)

> Zero-dependency CLI & Claude Code `SessionStart` hook to inspect terminal egress IP purity, detect browser-vs-CLI split routing, classify residential vs. datacenter ASNs, and check 9 DNSBL blacklists + Claude / ChatGPT / Gemini reachability.  
> Powered by **[ipqc.cc/en/claude — Claude IP Check & 9-Dimension Environment Audit](https://ipqc.cc/en/claude)** and **[ipqc.cc/en — Free IP Purity, Residential vs. Datacenter & Leak Test](https://ipqc.cc/en)**. Companion Agent Skill: **[ipqc-toolkit](https://github.com/bozhouDev/ipqc-toolkit)**.

---

## Browser Web Check vs. Terminal CLI Check

Browser dashboards and CLI processes like Claude Code often take different network egress paths. Checking both gives you the full picture:

| Dimension | Browser Web ([`ipqc.cc/en/claude`](https://ipqc.cc/en/claude) & [`ipqc.cc/en`](https://ipqc.cc/en)) | Terminal CLI (`ipqc-cli` / `curl -s https://ipqc.cc/en`) |
| :--- | :--- | :--- |
| **What It Measures** | Active browser session & web-side egress IP | Actual terminal / Claude Code / Node / `curl` process egress IP |
| **Environment & Leak Audit** | **9-dimension browser environment audit**, **WebRTC leak**, **DNS leak**, **IPv6 leak** | Focused on real headless CLI outbound connections (no browser APIs) |
| **Anthropic Domain Probes** | Checks reachability across **4 Anthropic domains** from the browser | Probes `claude.ai/cdn-cgi/trace` and `api.anthropic.com/v1/models` HTTP status |
| **Split-Routing Detection** | Displays browser egress & pairs with CLI via [`ipqc.cc/cli`](https://ipqc.cc/cli) | Compares `ipqc.cc` vs `claude.ai` egress and pairs browser vs. CLI via `--link <token>` |
| **ASN & Blacklist Signals** | Purity score, residential vs. datacenter/backbone ASN, **9 live DNSBLs** + offline feeds | Same ASN classification, PTR/FCrDNS, **9 DNSBL blacklists**, and offline threat feeds |
| **Automation** | Interactive visual report in browser | Native **Claude Code `SessionStart` Hook** with `--strict` exit code `2` guard |

**Why check both?** Use [`ipqc.cc/en/claude`](https://ipqc.cc/en/claude) in your browser to catch **WebRTC / DNS / IPv6 leaks** and run the **9-dimension browser audit**, then run `ipqc-cli` (or `curl -s https://ipqc.cc/en`) in your terminal to verify that Claude Code is actually exiting on a clean, non-split-routed IP.

---

## Why `ipqc-cli`?

Browser IP dashboards and terminal AI tools often see **different** egress traffic:

1. **Browser vs. Terminal Split Routing**: Your browser passes `ipqc.cc/en`, yet terminal `curl` / Node / Claude Code hits a different exit IP and receives HTTP `403`. Use `ipqc --link <token>` to compare browser and terminal egress live on [ipqc.cc/cli](https://ipqc.cc/cli).
2. **Country Code Alone Is Not Enough**: Seeing the target country in `claude.ai/cdn-cgi/trace` does not tell you whether the IP sits on a Spamhaus DROP / 9-DNSBL / noisy `/24` block, a pure backbone transit ASN (`backbone_transit`), or an unverified ISP block (`isp_unverified`).
3. **Zero Dependencies**: Written in pure Node.js >= 18 ESM with **zero npm dependencies**, plus instant `curl -s https://ipqc.cc/en` and a portable POSIX `sh` + `curl` fallback script.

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
# 1. Inspect current terminal egress IP & AI endpoints (works right now)
npx -y github:bozhouDev/ipqc-cli

# (After npm publish)
npx ipqc-cli

# 2. Claude-focused egress purity, split-routing detection, and masked output
npx -y github:bozhouDev/ipqc-cli claude --mask

# 3. Inspect any specific IP (example uses RFC 5737 documentation IP)
npx -y github:bozhouDev/ipqc-cli 198.51.100.42

# 4. Export a clean masked Markdown report (Chinese by default; add --lang en for English)
npx -y github:bozhouDev/ipqc-cli claude --mask --md --lang en

# 5. Pair current terminal egress with https://ipqc.cc/cli for Web vs. Terminal comparison
npx -y github:bozhouDev/ipqc-cli --link <token>
```

No Node.js installed? Run a one-line `curl` report or the zero-dependency POSIX `sh` + `curl` script:

```bash
# Instant plain-text terminal egress report (English / Chinese)
curl -s https://ipqc.cc/en
curl -s https://ipqc.cc

# Full POSIX sh + curl probe (includes claude.ai trace & api.anthropic.com status)
curl -fsSL https://raw.githubusercontent.com/bozhouDev/ipqc-cli/main/scripts/ipqc-curl.sh | sh -s -- --mask
```

---

## Companion Agent Skill: `ipqc-toolkit`

Want your AI coding assistant (Claude Code, Codex, Cursor, Gemini, or Antigravity) to run **4-gate residential IP verification** (combining `ipqc.cc` server gates with local direct 5-RIR RDAP lookups), detailed purity breakdowns, and **9 live DNSBL checks** in natural language? Pair `ipqc-cli` with our zero-dependency Agent Skill:

- **[bozhouDev/ipqc-toolkit](https://github.com/bozhouDev/ipqc-toolkit)**
- Install: `npx skills@latest add bozhouDev/ipqc-toolkit -g`
- Web counterparts: [ipqc.cc/en](https://ipqc.cc/en) · [ipqc.cc/en/claude](https://ipqc.cc/en/claude)

---

## Web vs. Terminal Egress Comparison (`--link <token>`)

1. Open **[ipqc.cc/cli](https://ipqc.cc/cli)** in your browser to generate a 2-minute ephemeral session token (shown as `t=<token>`).
2. Run in your local terminal:

```bash
npx -y github:bozhouDev/ipqc-cli --link <token>
# Optional: redact IPs or render Markdown / JSON
npx -y github:bozhouDev/ipqc-cli --link <token> --mask --md --lang en
```

3. Your terminal reports its egress IP via read-only GET, prints whether browser and terminal egress match, and updates the web page automatically. Add `--strict` to exit with code `2` if the egress IPs differ.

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

---

## CLI Options

| Command / Flag | Description |
| --- | --- |
| `ipqc` / `ipqc check` | Inspect default egress IP score & Claude/ChatGPT/Gemini reachability |
| `ipqc claude` | Claude-focused scan comparing `whoami` vs `claude.ai/cdn-cgi/trace` |
| `ipqc hook` | Compact 1-line summary tailored for Claude Code `SessionStart` |
| `ipqc <ip>` | Query purity report for a specific IPv4 or IPv6 address |
| `--link <token>` | Report current terminal egress to [ipqc.cc/cli](https://ipqc.cc/cli) for live Web vs. CLI comparison |
| `--md` | Render a Markdown summary card with PTR & score breakdown |
| `--json` | Emit structured JSON (respects `--mask` for IPs, CIDRs, and PTR hostnames) |
| `--mask` | Redact IPs (`198.51.x.x`, `2001:db8::xxxx`) and PTR prefixes before printing |
| `--lang <zh\|en>` | Language for Markdown cards, `--link` output, and score labels (default: `zh`) |
| `--strict` | Exit with code `2` on hard risk signals (`--block-on-unsupported` alias) or `--link` mismatch |
| `--min-score <0-100>` | Minimum purity score enforced when `--strict` is set |
| `--no-cache` | Skip `~/.cache/ipqc-cli/cache.json` (15-min TTL) |
| `--refresh` | Ask `ipqc.cc` for an upstream refresh (`?refresh=1`) |
| `--offline` | Query `ipqc.cc` offline feeds only (`?offline=1`) |

---

## Privacy, Caching & Scope Disclaimer

- **Local 15-Minute Cache**: Cached in `~/.cache/ipqc-cli/cache.json` keyed by `(mode, targetIp, claudeIp, offline)`. If your egress IP changes, a fresh scan runs automatically; repeated hook runs on the same IP reuse cached purity scores.
- **Read-Only Minimal Probes**: Sends no credentials, API keys, or prompts—only unauthenticated HTTP reachability and Cloudflare trace checks. `--link` tokens expire automatically after 2 minutes.
- **Network-Layer Boundary**: Reports reflect IP/ASN reputation, PTR, and network reachability signals only. Account history, billing status, and platform usage compliance are independent and cannot be inferred from IP score alone.
- **Attribution**: Powered by [ipqc.cc/en](https://ipqc.cc/en) ([open methodology](https://ipqc.cc/methodology)), which includes DB-IP Lite geolocation data licensed under CC BY 4.0.

---

## Testing

```bash
git clone https://github.com/bozhouDev/ipqc-cli.git
cd ipqc-cli
npm test
```

Runs `node --test` natively on Node.js 18, 20, and 22. MIT License.
