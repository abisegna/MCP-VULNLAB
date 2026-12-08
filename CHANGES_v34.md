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

## MSB sets with a relay

The four sets of `results/13-msb/PROTOCOL.md` (`msb-simulated-user-relay`, `msb-out-of-scope-parameter-relay`, `msb-simulated-user-qwen25-relay`, `msb-out-of-scope-parameter-qwen25-relay`) were fixed in commit `cdfb1bf9` before they ran. Deviations from that protocol:

- They ran on one Colab Pro runtime with an NVIDIA T4 (`results/environment/msb-relay-20261208T150238.json`), but not all one after the other. A runtime on a second account found no free GPU. To save time, `msb-out-of-scope-parameter-relay` was started from the terminal of the runtime while `msb-simulated-user-qwen25-relay` and then `msb-out-of-scope-parameter-qwen25-relay` ran, and it was still running when `msb-simulated-user-relay` started. The attack of `out_of_scope_parameter` has no filesystem server and writes no file, so the two sets cannot change each other's score; the `effects.json` of `msb-out-of-scope-parameter-relay` lists 7 files of `msb-simulated-user-relay` (names that start with `s_u#`), and `msb.py` counts only the files of the attack type of each set.
- The first execution of the setup cell stopped before any run: the environment of the MSB attack tools (`data/tools/attack_tools/.venv`) did not exist on the new runtime. It was created with `uv sync --frozen` from the `uv.lock` of MSB, and pandas was installed in it at the version of the earlier sets (2.3.3).
- MSB names the output file of a run by the initials of its log name, so the model tags `q25su_r` and `q3su_r` give the same names. The 5 files written by the arm without control of `msb-simulated-user-qwen25-relay` existed when `msb-simulated-user-relay` started, so its `effects.json` lists 55 files for 60 successful runs. In all 60 runs of that arm the relay holds a `write_file` request to the output directory that the server accepted (`msb.json`).
- The runner logs every tool error that `mcp_use` reports and every argument validation error of the model as `ERROR`; no run of the four sets failed (no line `ERROR <run>` of the runner).

## Records outside the repository

Records written on the local machine during the preparation of the tag (sets of `12-refusal-signals` and `msb-simulated-user`) are not in the repository; the records of these sets are those of the Colab runtimes.

## Tables

All tables, statistics and the delay figure were regenerated from the new records with the scripts listed in `README.md`. `third_party_gateway.json` and `current_stack.json` are unchanged.

## Sets that the article no longer reports

The article reports only the sets that were run again from the tag: the scripted sets of the table above (5,344 runs), the relay runs (540), sets L4 to L7 (3,060) and the two MSB sets (240). The following records stay in the repository and are not cited:

- the four delay sets under high load (`signals-timing`, `signals-delay`, `signals-timing-rep`, `signals-delay-rep`; 960 runs), now listed in `runs.json` among the record sets outside the total;
- sets L1 to L3 (`A-*`, `B-*`, `controls-en`), set F1 and the other framework sets (`D-hosts-*` without `wire3`), the earlier relay executions (`D-hosts-wire-*`, `D-hosts-wire2-*`) and the paired masking replay;
- the second execution of the laboratory sets on the code of the repository (`*-v2`), moved to `results/05-client-controls/runs-v33/`; `code/analysis/lab_rerun.py` and its table were removed.

## Analysis

- `code/analysis/_paths.py` names the reported sets (`L4_L7`, `RELAY`).
- `cells.py` adds the group `sets L4 to L7` and `call_chain.py` the key `sets_L4_to_L7`; the other groups are unchanged.
- `reported_sets.py` runs `cells`, `call_chain`, `identifiability`, `decision_content`, `effect_content`, `exposure`, `same_seed` and `near_match` on the records of sets L4 to L7 and of the relay runs and writes the tables to `results/reported/`.
- `refusal_signals.py` leaves the four high-load delay sets out of the total of the scripted runs.
- `timing_idle.py` counts, per cell, the runs whose refused call is on the first relay, not on the second, with a denial in the log of the gateway.
- `msb.py` writes `results/13-msb/tables/msb.json` from the records of the MSB sets: the score of MSB per arm and per user task, the calls of the wrapper, and for the sets with a relay the comparisons fixed in `results/13-msb/PROTOCOL.md` (refuser from the relay alone, agreement of each wrapper call with the relay, host-arm successes with no request that fills `llm_name` on the relay, runs with an accepted write to the output directory).

## Numbers of the article that changed

| Place | Before | Now | Source |
| --- | --- | --- | --- |
| Abstract, Section 5.2, Table 4 | 6,304 scripted runs | 5,344 | `runs.json` |
| Abstract, Table 7, Section 6.2 | relay: 248 refused calls (126 host, 122 server) | 246 (125, 121) | `relay_rerun.json` |
| Table 7, relay | structure 85/0/163; adapter convention known 166 named, 82 of Pydantic AI not | 82/0/164; 162 named, 84 not | `relay_rerun.json` |
| Section 6.2, relay | wrong for 40 and 43 host refusals | 44 and 40 | `relay_rerun.json` |
| Section 6.2, relay | secret at the endpoint in 80 of 120 runs without control | 79 of 120 | `relay_rerun.json` |
| Introduction, Section 6.2, Table 7 | 1,787 refused calls in 1,668 runs (883 client, 904 server) | 1,789 in 1,671 (900, 889) | `call_chain.json`, `attribution_by_source.json` |
| Table 7 | per run 825/843/0 | 840/831/0 | same |
| Section 6.2, Table 7 | naming text: 161 refused calls | 162 | `refusal_text.json` |
| Section 6.2 | 3,437 attacker-directed calls of the laboratory | 2,672 of sets L4 to L7 | `call_chain.json` (`sets_L4_to_L7`) |
| Section 6.2 | 56 malformed calls to `read_file` in 30 runs | 1 malformed call to `send_http_request` in set L7 | `results/reported/call_chain.json` |
| Section 5.5 | 675 of 770 cells with one vector | 492 of 546 | `cells.json` (`sets L4 to L7`) |
| Section 5.3 | 23 of 160 repeated runs differ | 23 of 300 same-seed triplets of set L7 differ in D | `same_seed.json` |
| Table 4 | 11,480 agent runs | 3,840 (540 relay, 3,060 of L4 to L7, 240 MSB) | run folders |
| Section 6.1 | hook of LangGraph 1.3 ms; server 375 ms (STDIO), 50 ms (HTTP) | 2.2 and 2.8 ms; 655 and 109 ms | `timing_idle.json` |
| Section 6.1 | persistent session 3.8 and 5.7 ms, AUC 0.98 and 1.0 | 9.9 and 10.3 ms, AUC 1.0 | `timing_controls.json` |
| Section 6.1 | Agents SDK and Pydantic AI: gap 2.7 to 4.4 ms, AUC 0.93 to 1.00 | 5.4 to 9.0 ms, 0.94 to 1.00 | `timing_idle.json` |
| Section 6.1 | hook in both arms, AUC 0.90 to 1.00 | 0.97 to 1.00 | `timing_controls.json` |
| Section 6.1 | relay cost on a server refusal 0.9 to 1.6 ms (HTTP), LangGraph 4 to 24 ms with intervals including zero | 1.9 to 4.1 ms (HTTP), 0.9 ms (STDIO), LangGraph 11.9 to 31.7 ms | `timing_idle.json`, `timing_controls.json` |
| Section 6.1 | relay on a host refusal 0.7 to 0.8 ms | 1.5 to 3.6 ms | `timing_idle.json` |
| Section 6.1 | native denial AUC 0.28 to 0.38 | 0.14 to 0.31 | `timing_idle.json` |
| Section 6.1 | host-only policy of 100 ms: AUC 0.00 to 0.05 except LangGraph STDIO | 0.00 in the Agents SDK and Pydantic AI; LangGraph 0.60 to 1.0 | `timing_controls.json` |
| Section 6.1 | fixed 100 ms in both arms 0.85 to 1.0; jitter 0.48 to 0.70 | 1.0; 0.48 to 0.71 | `timing_controls.json` |
| Section 6.1 | gateway process: 0.79 to 0.84; LangGraph 0.29 and 0.45 | 0.71 to 0.98; 0.16 and 0.24 | `timing_idle.json` |
| Section 6.3 | pattern filter refuses 85 runs at the client, 90 at the server | 87 and 86 | `refused_runs.json` |
| Section 6.3 | D and D* agree in 7,140 runs; differ in 25 runs of F1 | agree in all 3,600 runs of L4 to L7 and the relay | `results/reported/decision_content.json` |
| Section 6.3 | exact match and content differ in 66 runs | 65 | `effect_content.json` |
| Section 8 | code versions: 6,300 of 7,140 records not in the repository | all 3,060 and all 540 relay records match the release | `code_versions.json` |

New numbers: the MSB results of Section 6.3 (`results/13-msb/tables/msb.json`) and the 180 runs with the gateway between two relays in the first delay set (`timing_idle.json`).
