#!/usr/bin/env sh
# Zero-Node fallback probe for terminal egress IP & Anthropic reachability.
# Powered by https://ipqc.cc/claude
set -eu

MASK=0
if [ "${1:-}" = "--mask" ]; then
  MASK=1
fi

UA="ipqc-cli-curl/0.1.0"
BASE_URL="${IPQC_BASE_URL:-https://ipqc.cc}"

WHOAMI_JSON=$(curl -fsSL -A "$UA" --max-time 5 "${BASE_URL}/api/whoami" 2>/dev/null || true)
CLAUDE_TRACE=$(curl -fsSL -A "$UA" --max-time 5 "https://claude.ai/cdn-cgi/trace" 2>/dev/null || true)
ANTHROPIC_CODE=$(curl -sS -o /dev/null -w "%{http_code}" -A "$UA" --max-time 5 -H "anthropic-version: 2023-06-01" "https://api.anthropic.com/v1/models" 2>/dev/null || printf "000")

WHOAMI_IP=$(printf "%s" "$WHOAMI_JSON" | sed -n 's/.*"ip"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
CLAUDE_IP=$(printf "%s\n" "$CLAUDE_TRACE" | sed -n 's/^ip=//p' | head -n 1)
CLAUDE_COLO=$(printf "%s\n" "$CLAUDE_TRACE" | sed -n 's/^colo=//p' | head -n 1)

mask_ip() {
  val="$1"
  if [ "$MASK" -eq 0 ] || [ -z "$val" ]; then
    printf "%s" "${val:-unknown}"
    return
  fi
  case "$val" in
    *.*.*.*)
      printf "%s.x.x" "$(printf "%s" "$val" | cut -d. -f1,2)"
      ;;
    *:*)
      printf "%s::xxxx" "$(printf "%s" "$val" | cut -d: -f1,2)"
      ;;
    *)
      printf "%s" "$val"
      ;;
  esac
}

TARGET_IP="${CLAUDE_IP:-$WHOAMI_IP}"
REPORT_JSON=""
if [ -n "$TARGET_IP" ]; then
  REPORT_JSON=$(curl -fsSL -A "$UA" --max-time 6 "${BASE_URL}/api/ip?ip=${TARGET_IP}" 2>/dev/null || true)
fi

SCORE=$(printf "%s" "$REPORT_JSON" | sed -n 's/.*"value"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -n 1)
if [ -n "$SCORE" ]; then
  SCORE_STR="${SCORE}/100"
else
  SCORE_STR="N/A"
fi
ASN=$(printf "%s" "$REPORT_JSON" | sed -n 's/.*"asn"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -n 1)
COUNTRY=$(printf "%s" "$REPORT_JSON" | sed -n 's/.*"countryCode"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)

printf "ipqc-curl | egress=%s | claude_trace=%s (%s) | score=%s | AS%s (%s) | anthropic_http=%s\n" \
  "$(mask_ip "$WHOAMI_IP")" \
  "$(mask_ip "$CLAUDE_IP")" \
  "${CLAUDE_COLO:-?}" \
  "$SCORE_STR" \
  "${ASN:-?}" \
  "${COUNTRY:-?}" \
  "$ANTHROPIC_CODE"

if [ -n "$WHOAMI_IP" ] && [ -n "$CLAUDE_IP" ] && [ "$WHOAMI_IP" != "$CLAUDE_IP" ]; then
  printf "warn: split routing detected (whoami != claude.ai/cdn-cgi/trace)\n"
fi
printf "details: https://ipqc.cc/claude (network-layer signals only)\n"
