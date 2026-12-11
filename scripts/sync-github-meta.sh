#!/usr/bin/env bash
set -euo pipefail

# Sync GitHub repository metadata for ipqc-cli and ipqc-toolkit.
# Requires authenticated `gh` CLI. Run manually when ready to update GitHub remote metadata.

gh repo edit bozhouDev/ipqc-cli --description "Claude IP 检测 & Claude Code 终端环境风控 CLI (Claude IP Check & SessionStart Hook) — 排查网页与终端出口分裂 | https://ipqc.cc/claude" --homepage "https://ipqc.cc/claude"
gh repo edit bozhouDev/ipqc-toolkit --description "IPQC 网络工具箱 · 真住宅 IP 四关核验、IP 纯净度检测与 9 家 DNSBL 黑名单开源 Agent Skill | https://ipqc.cc" --homepage "https://ipqc.cc/"
