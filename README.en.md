# ipqc-cli

**English** · [简体中文](./README.md)

> Zero-dependency CLI & Claude Code `SessionStart` hook to inspect terminal egress IP purity, detect split routing, and check Claude / ChatGPT / Gemini network reachability.  
> Powered by **[ipqc.cc/claude — Claude IP & 9-Dimension Risk Check](https://ipqc.cc/claude)** and **[ipqc.cc — IP Purity Inspector](https://ipqc.cc/)**.

---

## Why `ipqc-cli`?

Browser IP dashboards and terminal AI tools often see **different** egress traffic:

1. **Browser vs. Terminal Split Routing**: Your browser passes `ipqc.cc`, yet terminal `curl` / Node / Claude Code hits a different exit IP and receives HTTP `403`.
2. **Country Code Alone Is Not Enough**: Seeing the target country in `claude.ai/cdn-cgi/trace` does not tell you whether the IP sits on a Spamhaus DROP / DNSBL / noisy `/24` neighbor block.
3. **Zero Dependencies**: Written in pure Node.js >= 18 ESM with **zero npm dependencies**, plus a portable POSIX `sh` + `curl` fallback script.

Related web diagnostics:
- [Claude IP & 9-Dimension Environment Risk Check](https://ipqc.cc/claude)
- [Web vs. Terminal Egress Comparison Guide](https://ipqc.cc/cli)
- [Scoring Methodology v1.3 & Data Sources](https://ipqc.cc/methodology)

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

# 4. Export a clean masked Markdown report for issues or forums
npx -y github:bozhouDev/ipqc-cli claude --mask --md
```

No Node.js installed? Run the zero-dependency `curl` fallback:

```bash
curl -fsSL https://raw.githubusercontent.com/bozhouDev/ipqc-cli/main/scripts/ipqc-curl.sh | sh -s -- --mask
```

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

### When `--strict` Exits with Code `2`

With `--strict` (or `--block-on-unsupported`), the CLI blocks when any hard network-layer trigger fires:

- `https://api.anthropic.com/v1/models` returns HTTP `403`
- Egress IP is flagged as Tor exit, Spamhaus DROP, or Spamhaus ASN-DROP
- High-confidence blacklist cluster (`effectiveDnsblHits >= 2` or `ipsumHits >= 3`)
- Purity score falls below `--min-score <n>`

Softer signals (datacenter ASN, split-routing mismatch, single moderate blacklist hit) surface as `WARN` with exit code `0`.

---

## CLI Options

| Command / Flag | Description |
| --- | --- |
| `ipqc` / `ipqc check` | Inspect default egress IP score & Claude/ChatGPT/Gemini reachability |
| `ipqc claude` | Claude-focused scan comparing `whoami` vs `claude.ai/cdn-cgi/trace` |
| `ipqc hook` | Compact 1-line summary tailored for Claude Code `SessionStart` |
| `ipqc <ip>` | Query purity report for a specific IPv4 or IPv6 address |
| `--md` | Render a Markdown summary table |
| `--json` | Emit structured JSON (respects `--mask`) |
| `--mask` | Redact IPs (`198.51.x.x`, `2001:db8::xxxx`) before printing |
| `--strict` | Exit with code `2` on hard risk signals (`--block-on-unsupported` alias) |
| `--min-score <0-100>` | Minimum purity score enforced when `--strict` is set |
| `--no-cache` | Bypass `~/.cache/ipqc-cli/cache.json` (15-min TTL) |
| `--refresh` | Ask `ipqc.cc` for an upstream refresh (`?refresh=1`) |
| `--offline` | Query `ipqc.cc` offline feeds only (`?offline=1`) |

---

## Privacy, Caching & Scope Disclaimer

- **Local 15-Minute Cache**: Cached in `~/.cache/ipqc-cli/cache.json` keyed by `(mode, targetIp, claudeIp, offline)`. If your egress IP changes, a fresh scan runs automatically; repeated hook runs on the same IP reuse cached purity scores.
- **Read-Only Minimal Probes**: Sends no credentials, tokens, or prompts—only unauthenticated HTTP reachability and Cloudflare trace checks.
- **Network-Layer Boundary**: Reports reflect IP/ASN reputation and network reachability signals only. Account history, billing status, and platform usage compliance are independent and cannot be inferred from IP score alone.
- **Attribution**: Powered by [ipqc.cc](https://ipqc.cc/methodology), which includes DB-IP Lite geolocation data licensed under CC BY 4.0.

---

## Testing

```bash
git clone https://github.com/bozhouDev/ipqc-cli.git
cd ipqc-cli
npm test
```

Runs `node --test` natively on Node.js 18, 20, and 22. MIT License.
