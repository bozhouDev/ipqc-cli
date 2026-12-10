# ipqc-cli

**English** · [简体中文](./README.md)

> Zero-dependency CLI & Claude Code `SessionStart` hook to inspect terminal egress IP purity, detect split routing, pair with `ipqc.cc/cli`, and check Claude / ChatGPT / Gemini network reachability.  
> Powered by **[ipqc.cc/claude — Claude IP & 9-Dimension Risk Check](https://ipqc.cc/claude)** and **[ipqc.cc — IP Purity Inspector](https://ipqc.cc/)**.

---

## Why `ipqc-cli`?

Browser IP dashboards and terminal AI tools often see **different** egress traffic:

1. **Browser vs. Terminal Split Routing**: Your browser passes `ipqc.cc`, yet terminal `curl` / Node / Claude Code hits a different exit IP and receives HTTP `403`. Use `ipqc --link <token>` to compare browser and terminal egress live on [ipqc.cc/cli](https://ipqc.cc/cli).
2. **Country Code Alone Is Not Enough**: Seeing the target country in `claude.ai/cdn-cgi/trace` does not tell you whether the IP sits on a Spamhaus DROP / DNSBL / noisy `/24` block, a pure backbone transit ASN (`backbone_transit`), or an unverified ISP block (`isp_unverified`).
3. **Zero Dependencies**: Written in pure Node.js >= 18 ESM with **zero npm dependencies**, plus a portable POSIX `sh` + `curl` fallback script.

Related web diagnostics:
- [Claude IP & 9-Dimension Environment Risk Check](https://ipqc.cc/claude)
- [IP Purity Inspector](https://ipqc.cc/)
- [Web vs. Terminal Egress Comparison](https://ipqc.cc/cli)
- [Open Scoring Methodology & Data Sources](https://ipqc.cc/methodology)

---

## Quick Start

Requires Node.js >= 18 (zero packages installed):

```bash
# 1. Inspect current terminal egress IP & AI endpoints
npx -y github:bozhouDev/ipqc-cli

# 2. Claude-focused egress purity, split-routing detection, and masked output
npx -y github:bozhouDev/ipqc-cli claude --mask

# 3. Inspect any specific IP (example uses RFC 5737 documentation IP)
npx -y github:bozhouDev/ipqc-cli 198.51.100.42

# 4. Export a clean masked Markdown report (Chinese by default; add --lang en for English)
npx -y github:bozhouDev/ipqc-cli claude --mask --md --lang en

# 5. Pair current terminal egress with https://ipqc.cc/cli for Web vs. Terminal comparison
npx -y github:bozhouDev/ipqc-cli --link <token>
```

No Node.js installed? Run the zero-dependency `curl` fallback:

```bash
curl -fsSL https://raw.githubusercontent.com/bozhouDev/ipqc-cli/main/scripts/ipqc-curl.sh | sh -s -- --mask
```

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
| `--no-cache` | Bypass `~/.cache/ipqc-cli/cache.json` (15-min TTL) |
| `--refresh` | Ask `ipqc.cc` for an upstream refresh (`?refresh=1`) |
| `--offline` | Query `ipqc.cc` offline feeds only (`?offline=1`) |

---

## Privacy, Caching & Scope Disclaimer

- **Local 15-Minute Cache**: Cached in `~/.cache/ipqc-cli/cache.json` keyed by `(mode, targetIp, claudeIp, offline)`. If your egress IP changes, a fresh scan runs automatically; repeated hook runs on the same IP reuse cached purity scores.
- **Read-Only Minimal Probes**: Sends no credentials, API keys, or prompts—only unauthenticated HTTP reachability and Cloudflare trace checks. `--link` tokens expire automatically after 2 minutes.
- **Network-Layer Boundary**: Reports reflect IP/ASN reputation, PTR, and network reachability signals only. Account history, billing status, and platform usage compliance are independent and cannot be inferred from IP score alone.
- **Attribution**: Powered by [ipqc.cc](https://ipqc.cc/) ([open methodology](https://ipqc.cc/methodology)), which includes DB-IP Lite geolocation data licensed under CC BY 4.0.

---

## Testing

```bash
git clone https://github.com/bozhouDev/ipqc-cli.git
cd ipqc-cli
npm test
```

Runs `node --test` natively on Node.js 18, 20, and 22. MIT License.
