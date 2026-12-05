#!/usr/bin/env bash
# Sign one request with HMAC-SHA256. Prints the lowercase hex signature.
#
# Usage:
#   samples/sign.sh METHOD PATH_AND_QUERY TIMESTAMP [BODY] [APP_VERSION]
#
# No APP_VERSION: four lines, HMAC_SECRET.
# APP_VERSION 1.0.0: five lines, HMAC_SECRET.
# APP_VERSION 1.0.1: five lines, HMAC_SECRET_1_0_1.
# Any other version: prints UNKNOWN_VERSION and exits 1.
#
# The query is sorted by the raw key, the text before the first =.
# The signature covers that sorted path. The server does not sort again.

set -euo pipefail

if [[ $# -lt 3 || $# -gt 5 ]]; then
  echo "Usage: sign.sh METHOD PATH_AND_QUERY TIMESTAMP [BODY] [APP_VERSION]" >&2
  exit 2
fi

method=$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')
raw_path=$2
timestamp=$3
body=${4-}
version=${5-}

original_default='00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'
v101_default='ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100'

if [[ "${HMAC_SECRET+x}" == x ]]; then
  original=$HMAC_SECRET
else
  original=$original_default
fi
if [[ "${HMAC_SECRET_1_0_1+x}" == x ]]; then
  v101=$HMAC_SECRET_1_0_1
else
  v101=$v101_default
fi

canonicalize_path() {
  local raw=$1
  local base query sorted
  case $raw in
    *\?*)
      base=${raw%%\?*}
      query=${raw#*\?}
      ;;
    *)
      printf '%s' "$raw"
      return
      ;;
  esac
  if [[ -z $query ]]; then
    printf '%s' "$base"
    return
  fi
  # bash 3.2 rejects `case` inside $( ), so split on '&' with tr.
  sorted=$(
    printf '%s\n' "$query" | tr '&' '\n' | while IFS= read -r pair; do
      key=${pair%%=*}
      printf '%s\037%s\n' "$key" "$pair"
    done | LC_ALL=C sort -t "$(printf '\037')" -k1,1 | cut -d "$(printf '\037')" -f2- | paste -sd '&' -
  )
  printf '%s?%s' "$base" "$sorted"
}

if [[ -z $version ]]; then
  secret=$original
  use_version=0
elif [[ $version == 1.0.0 ]]; then
  secret=$original
  use_version=1
elif [[ $version == 1.0.1 ]]; then
  secret=$v101
  use_version=1
else
  echo UNKNOWN_VERSION >&2
  exit 1
fi

if [[ -z $secret ]]; then
  echo HMAC_NOT_CONFIGURED >&2
  exit 1
fi

pathq=$(canonicalize_path "$raw_path")

if [[ $use_version -eq 1 ]]; then
  signature=$(printf '%s\n%s\n%s\n%s\n%s' "$method" "$pathq" "$timestamp" "$body" "$version" \
    | openssl dgst -sha256 -hmac "$secret" -hex | awk '{print $NF}')
else
  signature=$(printf '%s\n%s\n%s\n%s' "$method" "$pathq" "$timestamp" "$body" \
    | openssl dgst -sha256 -hmac "$secret" -hex | awk '{print $NF}')
fi

printf '%s\n' "$signature"
