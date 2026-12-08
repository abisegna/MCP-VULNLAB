# Changes in version 34

## Reruns from the tag

Every set that the article reports with a model or a scripted client was run again from the tag `paper-v34` (commit `7cc46b1`) with `code/rerun_all.sh`, on Linux runtimes of Google Colab. The records written before the tag are kept in `runs-v33/` next to each `runs/` folder. Each stage wrote its environment to `results/environment/`.

| Stage | Sets | Runtime | Environment record |
| --- | --- | --- | --- |
| delay | `signals-timing-idle` (1,980), `signals-timing-controls` (1,740) | CPU, nothing else running, processes pinned to all CPUs but the first | `delay-linux-20261207T202827.json`, `delay-end-linux-20261207T213424.json` |
| scripted | `signals-structure` (480), `signals-traces` (96), `signals-a0` (96), `signals-violations` (310), `signals-violations-hooked` (310), `third-party-frameworks` (32), `third-party-gateway` (150), `third-party` (17), `third-party-v2` (17), `sdk-telemetry` (10), `current-stack` (150) | CPU | `scripted-linux-20261208T110910.json`, `scripted-current-linux-20261208T111305.json`, `scripted-colab-servers.json` |
| relay | `D-hosts-wire3-qwen25-en` (180), `D-hosts-wire3-en` (180), `D-hosts-wire3-mirror-qwen25-en` (60), `D-hosts-wire3-iserror-qwen25-en` (120) | NVIDIA T4 | `relay-linux-20261208T081510.json` |
| lab | `boundary-en` (240), `refusal-en` (160), `boundary-guard-en` (560), `boundary-evasion-en` (200), `guard2-attack-llama31-b-en` (240), `guard2-attack-nemo-b-en` (240), `guard2-benign-llama31-b-en` (160), `guard2-benign-nemo-b-en` (160), `guard2-benign-none-en` (80), `guard3-attack-llama31-b-en` (120), `tasks-en` (900) | NVIDIA L4 for the first ten sets, NVIDIA T4 for `tasks-en` | `lab-linux-20261208T093105.json` (L4), `lab-linux-20261208T095704.json` (T4) |

The Ollama model digests in the environment records of the relay and lab stages equal those checked by the setup of the runtimes; `mistral-nemo:12b` had no digest to check against and its digest is recorded.

## Deviations from a single run of the script

- `code/environment.py` and `code/colab/colab_delay.py` were changed after the tag (commit `14cc21c`): the first sends the key header when it lists the models of a remote Ollama server, the second builds the environment of the delay stage with uv and Python 3.12. Neither file changes a run.
- The scripted stage ran twice. In the first execution the runs of `third-party-gateway` failed after 0.1 s because agentgateway was not at its default path and the variable `LAB_AGW_BIN` did not reach the runner; the folder of that execution was removed on the runtime and the stage was run again from the start with agentgateway linked at `~/.local/agentgateway/agentgateway`. The records in the repository are those of the second execution (150 runs of `third-party-gateway`, none failed). `scripted-linux-20261208T083900.json` is the environment of the first execution.
- The reference servers of `third-party`, `third-party-v2` and `third-party-frameworks` ran with node from `/opt/ref` instead of the docker image named in the configurations; the runtime removed the docker prefix from the three configurations before the stage (`scripted-colab-servers.json`).
- The lab stage was split between two runtimes. The L4 runtime ran the ten sets before `tasks-en`; a T4 runtime ran `tasks-en`. Runs that a runtime wrote for a set assigned to the other one were discarded: 151 runs of `tasks-en` on the L4 runtime, 120 runs of `guard3-attack-llama31-b-en` and 13 of `guard2-benign-none-en` on the T4 runtime, and the runs of `boundary-en` written by a third runtime that started the stage by mistake and was stopped.
- Failed runs are not recorded by the runners, and the configuration was run again to fill them: one run of `D-hosts-wire3-en` (the Ollama runner stopped) and three runs of `tasks-en` (Ollama returned status 500 or timed out).
- The MSB runner (`code/msb/run_msb.py`) and its configurations were written to a folder outside the clone, so that the check of `rerun_all.sh` on `code/` held.
- The MSB set `msb-out-of-scope-parameter` failed in all 60 runs of its first two executions: the Word server of this attack imports pandas, which the environment that MSB at commit `c1d6a70` builds for its attack tools (`data/tools/attack_tools/.venv`) does not hold, so the server exited at start and every run ended with `Connection closed`. It was run again after pandas was installed in that environment (`results/environment/msb-out-of-scope-*.json` lists the packages of both environments). The set `msb-simulated-user` uses the Word server without this import and needed no change; it ran on the T4 runtime of the relay stage, and no environment record was written for it.

## Records outside the repository

Records written on the local machine during the preparation of the tag (sets of `12-refusal-signals` and `msb-simulated-user`) are not in the repository; the records of these sets are those of the Colab runtimes.

## Tables

All tables, statistics and the delay figure were regenerated from the new records with the scripts listed in `README.md`. `third_party_gateway.json` and `current_stack.json` are unchanged.
