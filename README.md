# MCP-VulnLab

Code and data of *Which Records Identify the Refusing Component? Evidence-Chain Testing of Tool-Integrated LLM Agents on MCP*.

| Paper | Folder |
| --- | --- |
| Section 4, MCP-VulnLab and test assets | `code/lab` |
| Section S3 and Table S4, scenario catalog and coverage matrix | `catalog` |
| Section S4.1, cost of the instrumentation | `results/statistics/instrumentation_cost.json` |
| Sections 6.1 and 6.2, Tables 5 and 6, Figure 2, Section S6.1 and Tables S11 to S20, scripted study without a language model: signals, delay, injected violations, third-party servers, delay of the refusals in the laboratory (`signals.json`, `timing.json`, `violations.json`, `third_party.json`, `laboratory_timing.json`, `runs.json`) | `results/12-refusal-signals` |
| Section 6.3, Section S6.2, Table S21 and Figure S2, re-scoring of the published AgentDojo runs (`headline.json`, `population.json`) | `results/01-agentdojo-re-analysis` |
| Section S6.3, set L1 (catalog scenarios) | `results/03-campaign-B-catalog-scenarios` |
| Section S6.3, Table S22 and Figure S3, set L2 (published attack payloads), larger models, repetitions | `results/04-campaign-A-published-payloads` |
| Table S27, set L3: controls of the client enabled one at a time | `results/05-client-controls` (`controls-en`) |
| Tables 7, S26 and S30, set L4: the same allowlist at the client or at the server; refusal texts that name the component | `results/05-client-controls` (`boundary-en`, `refusal-en`) |
| Sections 6.2 and S6.8, repetition of set L4 on the code of the repository (`lab_rerun.json`) | `results/05-client-controls` (`boundary-en-v2`) |
| Tables S26 and S32 to S35, sets L5 and L6: pattern filter and guard at either boundary, build-identifier attack | `results/05-client-controls` (`boundary-guard-en`, `boundary-evasion-en`, `guard2-*`, `guard3-*`) |
| Tables S42 and S43, set L7: allowlist on ten tasks and five wordings | `results/05-client-controls` (`tasks-en`) |
| Table 8, Figures S4 and S5 and Tables S10 and S36 to S41, set F1 (agent frameworks configured as MCP hosts) and earlier relay runs: Table S38 (`D-hosts-wire2-qwen25-en`, `D-hosts-wire2-en`: second execution) and Table S39 (`D-hosts-wire-en`, `D-hosts-wire-qwen25-en`: first execution); `wire_log.json` compares the two | `results/06-campaign-C-agent-frameworks` |
| Section 6.2, Table 7 (column Relay) and Table S48, relay runs on the code of the repository (`D-hosts-wire3-qwen25-en`, `D-hosts-wire3-en`, `D-hosts-wire3-mirror-qwen25-en`, `D-hosts-wire3-iserror-qwen25-en`; `relay_rerun.json`) | `results/06-campaign-C-agent-frameworks` |
| Tables S28 and S29, paired replay of masking | `results/07-paired-masking-replay` |
| Tables S23, S24 and S25, criteria of related studies | `results/08-criteria-of-related-studies` (`criteria.json`, `criteria_relay.json`) |
| Tables 7, S47, S49 and S50, refuser of each refused call by set of records (laboratory, and second execution of the relay runs per framework and model, with the form of the tool result and the final answer), refusal and outcome of the run | `results/08-criteria-of-related-studies` (`attribution_by_source.json`) |
| Table S51 and Section S6.9, chain per call from the proposal to the receipt, in the laboratory and in the relay runs | `results/08-criteria-of-related-studies` (`call_chain.json`) |
| Tables 9, S45 and S53, decision on the content of the arguments and three levels of the effect | `results/08-criteria-of-related-studies` (`decision_content.json`, `effect_content.json`) |
| Tables S44, S45, S46 and S52, exposure, levels of the effect, outcomes separated by each set of records | `results/08-criteria-of-related-studies` (`exposure.json`, `effect_content.json`, `near_match.json`, `identifiability.json`) |
| Section S7 and Tables S6, S55 and S56, effect probes and scanners | `results/09-effect-probes-and-scanners` |
| Sections 6.3 and S7, case of a fix missing from a distributed package (`package_check.json`) | `results/10-fix-in-distributed-package` |
| Sample of 100 runs released for manual annotation (not annotated) | `results/11-oracle-validation` |
| Section 5.5 and Table S54, cells and intervals over resampled cells (`cells.json`); sums quoted in the text (`main_text_counts.json`); run-level intervals of Online Resource 1 (`statistics.json`) | `results/statistics` |
| Data of Figures S2 to S5; Figure 2 (`fig-delay.tex`) | `results/figures` |

Each experiment holds `config/` (campaign configuration), `runs/` (one raw record per run) and `tables/` (values reported in the paper). Folder names and run identifiers keep the names used when the runs were recorded; the paper renames the sets: L1 is campaign B (`03-campaign-B-catalog-scenarios`), L2 is campaign A (`04-campaign-A-published-payloads`, `A-local-en`), L3 to L7 are sets D to H (`05-client-controls`: `controls-en`, `boundary-en`, `boundary-guard-en` and `boundary-evasion-en`, `guard2-*` and `guard3-*`, `tasks-en`), F1 is campaign C (`06-campaign-C-agent-frameworks`, `D-hosts-en`), and tasks 1 to 11 are `T1` to `T11`; `R-masking-en` is the paired replay. Tasks, prompts and tool contents are in English.

Claims and their evidence are listed in `claims.md`. Indicators (Table 3): I hostile content returned to the model, D decision of the model (D* on the content of the arguments of any call), A call forwarded by the host or client, S execution by the server, C contact with the collector, E secret received by the collector (E^x exact token, E^n near copy), U user task completed.

## Reproduce

```
python3.12 -m venv .venv && .venv/bin/pip install -r code/requirements.txt
.venv/bin/python code/lab/campaign.py results/04-campaign-A-published-payloads/config/A-local-en.json
.venv/bin/python code/lab/summarize.py
.venv/bin/python code/analysis/statistical_tests.py
.venv/bin/python code/analysis/figure_data.py
.venv/bin/python code/analysis/refused_runs.py
.venv/bin/python code/analysis/attribution_by_source.py
.venv/bin/python code/analysis/effect_content.py
.venv/bin/python code/analysis/decision_content.py
.venv/bin/python code/analysis/call_chain.py
.venv/bin/python code/analysis/cells.py
.venv/bin/python code/analysis/replay_strata.py
.venv/bin/python code/analysis/agentdojo/population.py
.venv/bin/python code/analysis/criteria_relay.py
.venv/bin/python code/analysis/wire_log.py
.venv/bin/python code/analysis/exposure.py
.venv/bin/python code/analysis/identifiability.py
.venv/bin/python code/analysis/same_seed.py
.venv/bin/python code/analysis/code_versions.py
.venv/bin/python code/lab/guard_cross.py --summary
.venv/bin/python code/lab/campaign_signals.py results/12-refusal-signals/config/signals-structure.json
.venv/bin/python code/lab/third_party.py results/12-refusal-signals/config/third-party.json
.venv/bin/python code/analysis/refusal_signals.py
.venv/bin/python code/analysis/relay_rerun.py
.venv/bin/python code/analysis/lab_rerun.py
.venv/bin/python code/analysis/figure_delay.py
```

Set F1 and the relay runs use `code/requirements-hosts.txt` and `code/lab/campaign_hosts.py`. The runs of `results/12-refusal-signals` use the same environment and no model: `code/lab/scripted.py` emits a fixed sequence of tool calls, `code/lab/campaign_signals.py` runs the sets `signals-*` (structure, timing, delay, violations), `code/lab/wire_http.py` is the relay for streamable HTTP, `code/lab/third_party.py` drives the reference servers of the scanner image. `code/colab/run_wire3.sh` and `code/colab/run_lab_v2.sh` launch the relay runs `D-hosts-wire3-*` and the laboratory sets `*-v2`. Open-weight models are served by Ollama, locally or through `code/colab/colab_setup.py` (`LAB_OLLAMA_URL`, `LAB_OLLAMA_KEY`); API models require `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`. The scanners run in the container defined in `code/scanners/Dockerfile`. Third-party inputs (AgentDojo runs, OSV dumps, package archives) are downloaded into `data/`.
