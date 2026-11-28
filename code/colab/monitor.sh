#!/bin/bash
cd "$(dirname "$0")/.." || exit 1
set -a; . colab/.lab_remote; set +a
fails=0
while true; do
  if ! pgrep -f run_d.sh >/dev/null; then
    echo "$(date '+%H:%M') D campaign finished"; exit 0
  fi
  code=$(curl -s -o /dev/null -m 20 -w "%{http_code}" -H "X-Lab-Key: $LAB_OLLAMA_KEY" "$LAB_OLLAMA_URL/api/tags")
  if [ "$code" = "200" ]; then fails=0; else fails=$((fails + 1)); echo "$(date '+%H:%M') tunnel check failed ($code), $fails/3"; fi
  if [ "$fails" -ge 3 ]; then echo "$(date '+%H:%M') COLAB DOWN"; exit 2; fi
  sleep 60
done
