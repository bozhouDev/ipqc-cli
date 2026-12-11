#!/usr/bin/env sh
# Zero-Node fallback probe for terminal egress IP, deep Claude Code env audit & Anthropic reachability.
# Powered by https://ipqc.cc/claude
set -eu

MASK=0
for arg in "$@"; do
  case "$arg" in
    --mask)
      MASK=1
      ;;
    -h|--help)
      printf "Usage: ipqc-curl.sh [--mask]\n"
      exit 0
      ;;
  esac
done

UA="ipqc-cli-curl/0.2.0"
BASE_URL="${IPQC_BASE_URL:-https://ipqc.cc}"
BASE_URL="${BASE_URL%/}"

is_trimmed_nonempty() {
  trimmed=$(printf "%s" "$1" | tr -d ' \t\r\n')
  [ -n "$trimmed" ]
}

is_valid_ip() {
  val="$1"
  [ -n "$val" ] || return 1
  case "$val" in
    *.*.*.*)
      printf "%s" "$val" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
      ;;
    *:*)
      printf "%s" "$val" | grep -Eq '^[0-9A-Fa-f:]+$'
      ;;
    *)
      return 1
      ;;
  esac
}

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

extract_first_json_string() {
  json="$1"
  key="$2"
  printf "%s" "$json" | grep -Eo "\"${key}\"[[:space:]]*:[[:space:]]*\"[^\"]+\"" 2>/dev/null | head -n 1 | sed 's/.*"\([^"]*\)"$/\1/' || true
}

extract_first_json_uint() {
  json="$1"
  key="$2"
  printf "%s" "$json" | grep -Eo "\"${key}\"[[:space:]]*:[[:space:]]*[0-9]+" 2>/dev/null | head -n 1 | sed 's/.*:[[:space:]]*//' || true
}

extract_score_value() {
  json="$1"
  direct=$(printf "%s" "$json" | grep -Eo '"score"[[:space:]]*:[[:space:]]*\{[^}\[]*"value"[[:space:]]*:[[:space:]]*[0-9]+' 2>/dev/null | head -n 1 | sed 's/.*:[[:space:]]*//' || true)
  if [ -n "$direct" ]; then
    printf "%s" "$direct"
    return
  fi
  if printf "%s" "$json" | grep -Eq '"score"[[:space:]]*:[[:space:]]*\{[^}\[]*"value"[[:space:]]*:[[:space:]]*null'; then
    return
  fi
  extract_first_json_uint "$json" "value"
}

# Inspect proxy/Claude environment variable NAMES ONLY — NEVER print or expose any value.
ENV_NAMES=""
append_env_name() {
  if [ -z "$ENV_NAMES" ]; then
    ENV_NAMES="$1"
  else
    ENV_NAMES="${ENV_NAMES},$1"
  fi
}

HAS_PROXY_ENV=0
if is_trimmed_nonempty "${HTTP_PROXY:-}" || is_trimmed_nonempty "${http_proxy:-}"; then
  append_env_name "HTTP_PROXY"
  HAS_PROXY_ENV=1
fi
if is_trimmed_nonempty "${HTTPS_PROXY:-}" || is_trimmed_nonempty "${https_proxy:-}"; then
  append_env_name "HTTPS_PROXY"
  HAS_PROXY_ENV=1
fi
if is_trimmed_nonempty "${ALL_PROXY:-}" || is_trimmed_nonempty "${all_proxy:-}"; then
  append_env_name "ALL_PROXY"
  HAS_PROXY_ENV=1
fi
HAS_NO_PROXY_ENV=0
if is_trimmed_nonempty "${NO_PROXY:-}" || is_trimmed_nonempty "${no_proxy:-}"; then
  append_env_name "NO_PROXY"
  HAS_NO_PROXY_ENV=1
fi
if is_trimmed_nonempty "${ANTHROPIC_BASE_URL:-}" || is_trimmed_nonempty "${anthropic_base_url:-}"; then
  append_env_name "ANTHROPIC_BASE_URL"
fi

# Evaluate NO_PROXY localhost coverage without ever storing or printing its raw string.
check_no_proxy_localhost() {
  (
    set -f
    raw="${NO_PROXY:-${no_proxy:-}}"
    [ -n "$raw" ] || exit 1
    normalized=$(printf "%s" "$raw" | tr ',\t\r' '   ' | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')
    for tok in $normalized; do
      case "$tok" in
        localhost|127.0.0.1|::1|'*')
          exit 0
          ;;
      esac
    done
    exit 1
  )
}

if [ "$HAS_PROXY_ENV" -eq 0 ] && [ "$HAS_NO_PROXY_ENV" -eq 0 ]; then
  NO_PROXY_LOCALHOST="n/a"
elif check_no_proxy_localhost; then
  NO_PROXY_LOCALHOST="true"
else
  NO_PROXY_LOCALHOST="false"
fi

# Evaluate whether ANTHROPIC_BASE_URL is unset or official without ever printing the URL.
check_anthropic_base_url_official() {
  (
    raw="${ANTHROPIC_BASE_URL:-${anthropic_base_url:-}}"
    trimmed=$(printf "%s" "$raw" | tr -d ' \t\r\n')
    [ -z "$trimmed" ] && exit 0
    lower=$(printf "%s" "$trimmed" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')
    case "$lower" in
      https://api.anthropic.com|https://api.anthropic.com/*)
        exit 0
        ;;
      *)
        exit 1
        ;;
    esac
  )
}

if check_anthropic_base_url_official; then
  BASE_URL_OFFICIAL="true"
else
  BASE_URL_OFFICIAL="false"
fi

WHOAMI_JSON=$(curl -fsSL -A "$UA" --max-time 5 "${BASE_URL}/api/whoami" 2>/dev/null || true)

# SAFETY: --noproxy '*' is ONLY used against ${BASE_URL}/api/whoami?f=ip
# (NEVER pass --noproxy '*' against Anthropic or Claude domains!).
DIRECT_NOPROXY_RAW=$(curl -fsSL --noproxy '*' -A "$UA" --max-time 4 "${BASE_URL}/api/whoami?f=ip" 2>/dev/null || true)
DIRECT_NOPROXY_IP=$(printf "%s" "$DIRECT_NOPROXY_RAW" | tr -d ' \t\r\n')
if ! is_valid_ip "$DIRECT_NOPROXY_IP"; then
  DIRECT_NOPROXY_IP=$(extract_first_json_string "$DIRECT_NOPROXY_RAW" "ip")
  if ! is_valid_ip "$DIRECT_NOPROXY_IP"; then
    DIRECT_NOPROXY_IP=""
  fi
fi

ANTHROPIC_TRACE=$(curl -fsSL -A "$UA" --max-time 5 "https://api.anthropic.com/cdn-cgi/trace" 2>/dev/null || true)
CLAUDE_TRACE=$(curl -fsSL -A "$UA" --max-time 5 "https://claude.ai/cdn-cgi/trace" 2>/dev/null || true)
ANTHROPIC_CODE=$(curl -sS -o /dev/null -w "%{http_code}" -A "$UA" --max-time 5 -H "anthropic-version: 2023-06-01" "https://api.anthropic.com/v1/models" 2>/dev/null || printf "000")

WHOAMI_IP=$(extract_first_json_string "$WHOAMI_JSON" "ip")
ANTHROPIC_IP=$(printf "%s\n" "$ANTHROPIC_TRACE" | sed -n 's/^ip=//p' | head -n 1)
ANTHROPIC_LOC=$(printf "%s\n" "$ANTHROPIC_TRACE" | sed -n 's/^loc=//p' | head -n 1)
ANTHROPIC_COLO=$(printf "%s\n" "$ANTHROPIC_TRACE" | sed -n 's/^colo=//p' | head -n 1)
CLAUDE_IP=$(printf "%s\n" "$CLAUDE_TRACE" | sed -n 's/^ip=//p' | head -n 1)
CLAUDE_COLO=$(printf "%s\n" "$CLAUDE_TRACE" | sed -n 's/^colo=//p' | head -n 1)

if ! is_valid_ip "$WHOAMI_IP"; then
  WHOAMI_IP=""
fi
if ! is_valid_ip "$ANTHROPIC_IP"; then
  ANTHROPIC_IP=""
fi
if ! is_valid_ip "$CLAUDE_IP"; then
  CLAUDE_IP=""
fi

TARGET_IP="${ANTHROPIC_IP:-${CLAUDE_IP:-$WHOAMI_IP}}"
REPORT_JSON=""
if [ -n "$TARGET_IP" ]; then
  REPORT_JSON=$(curl -fsSL -A "$UA" --max-time 6 "${BASE_URL}/api/ip?ip=${TARGET_IP}" 2>/dev/null || true)
fi

SCORE=$(extract_score_value "$REPORT_JSON")
if [ -n "$SCORE" ]; then
  SCORE_STR="${SCORE}/100"
else
  SCORE_STR="N/A"
fi
ASN=$(extract_first_json_uint "$REPORT_JSON" "asn")
COUNTRY=$(extract_first_json_string "$REPORT_JSON" "countryCode")

printf "ipqc-curl | egress=%s | claude_trace=%s (%s) | score=%s | AS%s (%s) | anthropic_http=%s\n" \
  "$(mask_ip "$WHOAMI_IP")" \
  "$(mask_ip "$CLAUDE_IP")" \
  "${CLAUDE_COLO:-?}" \
  "$SCORE_STR" \
  "${ASN:-?}" \
  "${COUNTRY:-?}" \
  "$ANTHROPIC_CODE"

printf "ipqc-curl-deep | anthropic_trace=%s (%s/%s) | direct_noproxy=%s | env_vars=%s | no_proxy_localhost=%s | base_url_official=%s\n" \
  "$(mask_ip "$ANTHROPIC_IP")" \
  "${ANTHROPIC_LOC:-?}" \
  "${ANTHROPIC_COLO:-?}" \
  "$(mask_ip "$DIRECT_NOPROXY_IP")" \
  "${ENV_NAMES:-none}" \
  "$NO_PROXY_LOCALHOST" \
  "$BASE_URL_OFFICIAL"

if [ -n "$WHOAMI_IP" ] && [ -n "$CLAUDE_IP" ] && [ "$WHOAMI_IP" != "$CLAUDE_IP" ]; then
  printf "warn: split routing detected (whoami != claude.ai/cdn-cgi/trace)\n"
fi
if [ -n "$ANTHROPIC_IP" ] && [ -n "$CLAUDE_IP" ] && [ "$ANTHROPIC_IP" != "$CLAUDE_IP" ]; then
  printf "warn: anthropic domain split routing detected (api.anthropic.com != claude.ai)\n"
fi
if [ "$HAS_PROXY_ENV" -eq 1 ] && [ -n "$DIRECT_NOPROXY_IP" ] && [ -n "$ANTHROPIC_IP" ]; then
  if [ "$DIRECT_NOPROXY_IP" = "$ANTHROPIC_IP" ]; then
    printf "info: direct_noproxy matches anthropic_trace (system/TUN routing likely active)\n"
  else
    printf "info: direct_noproxy differs from anthropic_trace (proxy env controls terminal traffic)\n"
  fi
fi
if [ "$HAS_PROXY_ENV" -eq 1 ] && [ "$NO_PROXY_LOCALHOST" = "false" ]; then
  printf "warn: proxy env is set without localhost/127.0.0.1 in NO_PROXY (may affect local OAuth callbacks)\n"
fi
if [ "$BASE_URL_OFFICIAL" = "false" ]; then
  printf "warn: custom ANTHROPIC_BASE_URL active (official endpoint overridden)\n"
fi
printf "details: https://ipqc.cc/claude (network-layer signals only)\n"
