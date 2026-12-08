#!/usr/bin/env bash
# Pre-compress embedded webui static assets (Brotli + Gzip) to match build.sh
# and server/webui_embed.go. Removes the uncompressed file once smaller
# compressed variants are written.
set -euo pipefail

DIST_DIR="${1:-server/webui/dist}"
[ -d "$DIST_DIR" ] || { echo "precompress-webui: directory not found: $DIST_DIR" >&2; exit 1; }

if ! command -v gzip >/dev/null 2>&1; then
  echo "precompress-webui: gzip not found; skipping pre-compression" >&2
  exit 0
fi

has_brotli=0
if command -v brotli >/dev/null 2>&1; then
  has_brotli=1
fi

while IFS= read -r -d '' asset; do
  raw_sz=$(wc -c < "$asset" | tr -d ' ')
  [ "$raw_sz" -ge 1024 ] || continue
  gzip -9 -k -f -- "$asset"
  gz_sz=$(wc -c < "${asset}.gz" | tr -d ' ')
  if [ "$gz_sz" -ge "$raw_sz" ]; then
    rm -f "${asset}.gz"
    continue
  fi
  if [ "$has_brotli" = "1" ]; then
    brotli -q 11 -k -f -- "$asset"
    br_sz=$(wc -c < "${asset}.br" | tr -d ' ')
    if [ "$br_sz" -ge "$raw_sz" ]; then
      rm -f "${asset}.br"
    fi
  fi
  rm -f "$asset"
done < <(find "$DIST_DIR" -type f \( -name '*.html' -o -name '*.js' -o -name '*.css' -o -name '*.svg' -o -name '*.json' -o -name '*.txt' -o -name '*.xml' \) -print0)
