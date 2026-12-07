#!/bin/bash
cd "$(dirname "$0")/../.." || exit 1
set -a; . code/colab/.lab_remote; set +a
PY=${LAB_PYTHON:-experiments/tops-revision/lab/.venv/bin/python}
CONFIG=results/05-client-controls/config
for name in boundary-en-v2 boundary-guard-en-v2 boundary-evasion-en-v2 guard2-attack-llama31-b-en-v2 \
            guard2-attack-nemo-b-en-v2 guard3-attack-llama31-b-en-v2 tasks-en-v2; do
  echo "$(date '+%H:%M') $name"
  "$PY" code/lab/campaign.py "$CONFIG/$name.json" || exit 1
done
echo "$(date '+%H:%M') laboratory v2 queue finished"
