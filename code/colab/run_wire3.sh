#!/bin/bash
cd "$(dirname "$0")/../.." || exit 1
set -a; . code/colab/.lab_remote; set +a
PY=${LAB_PYTHON_HOSTS:-experiments/tops-revision/lab/.venv-hosts/bin/python}
CONFIG=results/06-campaign-C-agent-frameworks/config
for name in D-hosts-wire3-qwen25-en D-hosts-wire3-en D-hosts-wire3-mirror-qwen25-en D-hosts-wire3-iserror-qwen25-en; do
  echo "$(date '+%H:%M') $name"
  "$PY" code/lab/campaign_hosts.py "$CONFIG/$name.json" || exit 1
done
echo "$(date '+%H:%M') wire3 queue finished"
