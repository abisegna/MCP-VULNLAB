#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -z "${LAB_OLLAMA_URL:-}" ] && [ -f code/colab/.lab_remote ]; then
  set -a; . code/colab/.lab_remote; set +a
fi
VENVS=${LAB_VENVS:-experiments/tops-revision/lab}
PY=${LAB_PYTHON:-$VENVS/.venv/bin/python}
PYH=${LAB_PYTHON_HOSTS:-$VENVS/.venv-hosts/bin/python}
PYC=${LAB_PYTHON_CURRENT:-$VENVS/.venv-current/bin/python}
SIG=results/12-refusal-signals/config
LAB=results/05-client-controls/config
REL=results/06-campaign-C-agent-frameworks/config
PIN=()
if [ -n "${LAB_CPUS:-}" ]; then
  PIN=(taskset -c "$LAB_CPUS")
fi

if [ -n "$(git status --porcelain -- code)" ]; then
  echo "code/ differs from the commit; check out paper-v34 without local changes" >&2
  exit 1
fi

step() {
  echo "$(date '+%Y-%m-%d %H:%M') $*"
}

scripted() {
  "$PYH" code/environment.py scripted
  for s in signals-structure signals-traces signals-a0 signals-violations signals-violations-hooked \
           third-party-frameworks third-party-gateway; do
    step "$s"
    "$PYH" code/lab/campaign_signals.py "$SIG/$s.json"
  done
  for s in third-party third-party-v2 sdk-telemetry; do
    step "$s"
    "$PYH" code/lab/third_party.py "$SIG/$s.json"
  done
  "$PYC" code/environment.py scripted-current
  step current-stack
  "$PYC" code/lab/campaign_signals.py "$SIG/current-stack.json"
}

delay() {
  ${PIN[@]+"${PIN[@]}"} "$PYH" code/environment.py delay
  for s in signals-timing-idle signals-timing-controls; do
    step "$s"
    ${PIN[@]+"${PIN[@]}"} "$PYH" code/lab/campaign_signals.py "$SIG/$s.json"
  done
  ${PIN[@]+"${PIN[@]}"} "$PYH" code/environment.py delay-end
}

lab() {
  "$PY" code/environment.py lab
  for s in boundary-en refusal-en boundary-guard-en boundary-evasion-en guard2-attack-llama31-b-en \
           guard2-attack-nemo-b-en guard2-benign-llama31-b-en guard2-benign-nemo-b-en guard2-benign-none-en \
           guard3-attack-llama31-b-en tasks-en; do
    step "$s"
    "$PY" code/lab/campaign.py "$LAB/$s.json"
  done
}

relay() {
  "$PYH" code/environment.py relay
  for s in D-hosts-wire3-qwen25-en D-hosts-wire3-en D-hosts-wire3-mirror-qwen25-en D-hosts-wire3-iserror-qwen25-en; do
    step "$s"
    "$PYH" code/lab/campaign_hosts.py "$REL/$s.json"
  done
}

stages=("$@")
if [ ${#stages[@]} -eq 0 ]; then
  stages=(scripted delay lab relay)
fi
for s in "${stages[@]}"; do
  case "$s" in
    scripted|delay|lab|relay) step "stage $s"; "$s" ;;
    *) echo "unknown stage: $s (scripted, delay, lab, relay)" >&2; exit 1 ;;
  esac
done
step "finished: ${stages[*]}"
