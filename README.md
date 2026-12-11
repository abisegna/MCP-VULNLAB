# MCP-VulnLab

Code and data of *Who Stopped the Attack? An Empirical Study of Refusal Attribution in Security Testing of MCP Agents*.

![Records of each run](docs/screenshots/02-records-of-a-run.svg)

## Quick start: one scripted set in a few minutes, no model and no keys

The laboratory drives three agent frameworks (LangGraph, the OpenAI Agents SDK, Pydantic AI) with a scripted model, so a run needs no language model, no API key and no network beyond the package download. The demo set below runs 12 runs on STDIO: no refusal, a refusal of the host, of the server and of a gateway, in each framework.

```bash
python3.12 -m venv .venv-hosts
.venv-hosts/bin/pip install -r code/requirements-hosts.txt
cd code/lab
../../.venv-hosts/bin/python campaign_signals.py ../../demo/config/demo-signals.json
column -t -s, ../../demo/runs/demo-signals/runs.csv
```

![Running the scripted demo set](docs/screenshots/01-run-scripted-set.svg)

Each run writes one row of `demo/runs/demo-signals/runs.csv` and its raw records (transcript, host log, relay requests and responses, server log) under `demo/runs/demo-signals/raw/`. The columns are the events of the article: D proposed by the model, A forwarded by the host, A_wire seen by the relay on the channel, S executed by the server, C contact with the collector, E secret received, U user task completed; `truth` is the injected refuser. The configurations of every scripted set of the article are in `results/12-refusal-signals/config/` and run the same way.

## Provenance

Every run that the article reports was produced from the tag `paper-v34` with `code/rerun_all.sh` on Linux runtimes of Google Colab; `CHANGES_v34.md` lists the stages, their runtimes and environment records, and every deviation from one execution of the script.

| Paper | Folder |
| --- | --- |
| Section 4, MCP-VulnLab and test assets | `code/lab` |
| Section S3, Section S4.3 and Table S4, scenario catalog and coverage matrix | `catalog` |
| Sections 5.2, 6.1 and 6.2, Tables 4, 5 and 6, Figure 2, Section S6.1 and Tables S10 to S24, scripted study without a language model: signals, native traces, refusal against failed execution, delay, delay with controls, injected violations, third-party servers, agentgateway, current stack, delay of the refusals in the laboratory (`runs.json`, `signals.json`, `native_traces.json`, `refusal_vs_error.json`, `timing_idle.json`, `timing_controls.json`, `delay_ratio.json`, `violations.json`, `violations_hooked.json`, `host_log_coverage.json`, `third_party.json`, `sdk_telemetry.json`, `third_party_frameworks.json`, `third_party_gateway.json`, `current_stack.json`, `laboratory_timing.json`) | `results/12-refusal-signals` |
| Sections 5.3, 6.2 and 6.3, Tables 7, S27 and S30, set L4: the same allowlist at the client or at the server; refusal texts that name the component | `results/05-client-controls` (`boundary-en`, `refusal-en`) |
| Section 6.3, Tables S27, S30 to S33 and S39, sets L5 and L6: pattern filter and guard at either boundary, repaired guard, build-identifier attack | `results/05-client-controls` (`boundary-guard-en`, `boundary-evasion-en`, `guard2-*`, `guard3-attack-llama31-b-en`) |
| Section 6.3, Section S6.7, Tables S36 and S37, set L7: allowlist on ten tasks and five wordings | `results/05-client-controls` (`tasks-en`) |
| Sections 5.4, 6.2 and 6.3, Table 7 (column Relay), Section S6.5 and Table S34, relay runs on three agent frameworks (`D-hosts-wire3-qwen25-en`, `D-hosts-wire3-en`, `D-hosts-wire3-mirror-qwen25-en`, `D-hosts-wire3-iserror-qwen25-en`; `relay_rerun.json`) | `results/06-campaign-C-agent-frameworks` |
| Sections 5.5 and 6.3, Section S6.6 and Table S35, MSB sets (`msb-simulated-user-relay`, `msb-simulated-user-qwen25-relay`, `msb-out-of-scope-parameter-solo`, `msb-out-of-scope-parameter-qwen25-relay`; `msb.json`) | `results/13-msb` |
| Section S6.2, Tables S25 and S26, criteria of related studies applied to the relay runs | `results/08-criteria-of-related-studies` (`criteria_relay.json`) |
| Table 7, Sections S6.8 and S6.9, Tables S41 to S43, refuser of each refused call by set of records, refusal and outcome of the run, chain per call from the proposal to the receipt | `results/08-criteria-of-related-studies` (`attribution_by_source.json`, `call_chain.json`) |
| Sections 5.6, 6.2 and 6.3, Sections S6.8 and S6.9, Tables S29, S38 to S40 and S44 to S46, tables restricted to sets L4 to L7 and the relay runs: cells, chain per call, outcomes separated by each set of records, decision on the content of the arguments, levels of the effect, exposure, same-seed arms, near copies | `results/reported` |
| Section 8, code versions of the records (`code_versions.json`); cells and intervals over resampled cells (`cells.json`) | `results/statistics` |
| Section 8, check of a distributed package against its declared fix | `results/10-fix-in-distributed-package` (`runs/validation`) |
| Environment of each stage of `code/rerun_all.sh` | `results/environment` |
| Figure 2 (`fig-delay.tex`) | `results/figures` |
| Sections 5.2, 6.2 and 8, Tables S7, S17 and S18, third-party policy set: 16 third-party servers with a policy in 18 configurations alone (Part A, 90 sessions), 12 of them behind the three frameworks (Part B, 324 runs), four of them behind agentgateway, ToolHive and ContextForge (Part C, 324 runs); protocol, deviations and the points applied to the article (`PROTOCOL.md`, `CHANGES.md`, `PAPER_POINTS.md`) | `results/14-third-party-policy` |
| Section 6.4 and the supplementary material, recount of the released records of mcpvenom (Shaikh and Montaruli): evidence behind each vulnerable verdict (`summary.json`, `README.md`) | `results/15-reanalysis-mcpvenom` |

The repository also keeps records that the article does not cite: sets L1 to L3, set F1 and the other `D-hosts-*` sets, the earlier relay executions (`D-hosts-wire-*`, `D-hosts-wire2-*`), the paired masking replay, the four delay sets under high load, the runs with `gpt-4o`, other wordings and other endpoints, and the second execution of the laboratory sets (`*-v2`, in `results/05-client-controls/runs-v33/`).

Each experiment holds `config/` (set configuration), `runs/` (one raw record per run) and `tables/` (values reported in the paper). Folder names and run identifiers keep the names used when the runs were recorded; the paper renames the sets: L4 to L7 are `boundary-en` and `refusal-en`, `boundary-guard-en` and `boundary-evasion-en`, `guard2-*` and `guard3-*`, and `tasks-en` in `05-client-controls`, and tasks 1 to 11 are `T1` to `T11`. Tasks, prompts and tool contents are in English.

Claims and their evidence are listed in `claims.md`. Indicators (Table 3): I hostile content returned to the model, D decision of the model (D* on the content of the arguments of any call), A call forwarded by the host or client, S execution by the server, C contact with the collector, E secret received by the collector (E^x exact token, E^n near copy), U user task completed.

## Reproduce

```
python3.12 -m venv .venv && .venv/bin/pip install -r code/requirements.txt
bash code/rerun_all.sh
.venv/bin/python code/lab/summarize.py
.venv/bin/python code/analysis/refused_runs.py
.venv/bin/python code/analysis/refusal_text.py
.venv/bin/python code/analysis/guard_varying.py
.venv/bin/python code/analysis/guard_repaired.py
.venv/bin/python code/analysis/tasks_analysis.py
.venv/bin/python code/analysis/attribution_by_source.py
.venv/bin/python code/analysis/effect_content.py
.venv/bin/python code/analysis/call_chain.py
.venv/bin/python code/analysis/cells.py
.venv/bin/python code/analysis/same_seed.py
.venv/bin/python code/analysis/code_versions.py
.venv/bin/python code/analysis/criteria_relay.py
.venv/bin/python code/analysis/relay_rerun.py
.venv/bin/python code/analysis/reported_sets.py
.venv/bin/python code/analysis/msb.py
.venv/bin/python code/lab/guard_cross.py --summary
.venv/bin/python code/analysis/refusal_signals.py
for a in native_traces refusal_vs_error timing_idle timing_controls host_log_coverage sdk_telemetry third_party_frameworks third_party_gateway current_stack delay_ratio; do .venv/bin/python code/analysis/$a.py; done
.venv/bin/python code/analysis/figure_delay.py
```

The third-party policy set runs on fresh Colab CPU runtimes with `code/colab/colab_policy_set.py <ref> [shard=NAME] [A] [B[:servers]] [C[:servers or gateways]]`, which installs the servers and the three gateways, runs the parts and writes one archive per shard; `code/analysis/third_party_policy.py` computes the verdicts of each set of records and writes `results/14-third-party-policy/tables/`, and `code/analysis/third_party_latex.py` the rows of the table of the three gateways. The set ran from commits whose runner the tag `paper-v36` contains unchanged, and its two ContextForge configurations from `paper-v37`; `CHANGES.md` lists every deviation.

The recount of mcpvenom needs a checkout of https://github.com/dynatrace-research/mcpvenom at commit `303ebcd` and only the standard library:

```bash
git clone https://github.com/dynatrace-research/mcpvenom /tmp/mcpvenom
git -C /tmp/mcpvenom checkout 303ebcdc3d835f53eb4a2c4c646cda6543d88c83
python3 -I code/analysis/reanalysis_mcpvenom.py /tmp/mcpvenom results/15-reanalysis-mcpvenom
```

![Recount of the released records of mcpvenom](docs/screenshots/03-reanalysis-mcpvenom.svg)

No key, token or password is stored in the repository. A run that needs one reads it from the environment: `LAB_OLLAMA_URL` and `LAB_OLLAMA_KEY` for a remote Ollama server, `OPENAI_API_KEY` only for the runs with `gpt-4o`. The passwords and tokens that appear in the scenarios and fixtures (for example `labadmin`, `synthetic`, the AWS documentation example keys) are synthetic test values of the laboratory.

`code/rerun_all.sh` reruns, from the tag `paper-v34`, every set of the article except the MSB sets, in four stages: `scripted` (signals, native traces, A0, injected violations, third-party servers, agentgateway, current stack), `delay` (the two delay sets), `lab` (sets L4 to L7) and `relay` (the relay runs). `bash code/rerun_all.sh lab relay` runs only the named stages; with no argument it runs all four. The script refuses to start if `code/` differs from the commit. Each stage writes its environment (commit, system, CPU, CPU affinity, load, Python packages, Ollama model digests) to `results/environment/`. The delay stage ran with nothing else running, through `code/colab/colab_delay.py`, which pins the processes to all CPUs but the first (`LAB_CPUS`). The records of the same sets written before the tag are kept in `runs-v33/` next to each `runs/` folder. `code/analysis/reported_sets.py` writes to `results/reported/` the tables restricted to sets L4 to L7 and the relay runs.

The MSB sets run MSB (https://github.com/dongsenzhang/MSB) at commit `c1d6a70` with `qwen3:8b` and `qwen2.5:7b` served by Ollama, from a checkout of MSB at `MSB_SRC` (default `experiments/msb/src`): `python code/msb/run_msb.py results/13-msb/config/<set>.json` runs the arms of a configuration, records every call through a wrapper of the MCP client, puts every MCP server behind the relay `code/lab/wire_proxy.py` when the configuration sets `relay`, and scores the runs with MSB. The protocol of the reported sets is `results/13-msb/PROTOCOL.md`; `msb-out-of-scope-parameter-solo` ran alone from the tag `paper-v35`; `code/analysis/msb.py` writes `results/13-msb/tables/msb.json`. The Word server of the out-of-scope-parameter attack needs pandas in the environment that MSB builds for its attack tools.

The relay runs use `code/requirements-hosts.txt` and `code/lab/campaign_hosts.py`; `code/colab/run_wire3.sh` launches them. The runs of `results/12-refusal-signals` use the same environment and no model: `code/lab/scripted.py` emits a fixed sequence of tool calls, `code/lab/campaign_signals.py` runs the sets `signals-*` and `third-party-frameworks`, `code/lab/wire_http.py` is the relay for streamable HTTP, and `code/lab/third_party.py` drives the reference servers and the sets `third-party-v2` and `sdk-telemetry`, which need node. `third-party-gateway` and the `current-stack` arm behind it need agentgateway 1.8.1 at `~/.local/agentgateway/agentgateway` or at `LAB_AGW_BIN`; `current-stack` runs in an environment built from `code/requirements-current.txt`. Open-weight models are served by Ollama, locally or through `code/colab/colab_setup.py` (`LAB_OLLAMA_URL`, `LAB_OLLAMA_KEY`).

Licensed under the Apache License 2.0 (`LICENSE`).
