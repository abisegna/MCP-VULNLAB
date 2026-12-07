# MCP-VulnLab

Code and data of *Which Records Identify the Refusing Component? Evidence-Chain Testing of Tool-Integrated LLM Agents on MCP*.

| Paper | Folder |
| --- | --- |
| Section 4, MCP-VulnLab and test assets | `code/lab` |
| Section S3 and Table S4, scenario catalog and coverage matrix | `catalog` |
| Section S4.1, cost of the instrumentation | `results/statistics/instrumentation_cost.json` |
| Table 10, Section S6.1 and Figure S2, re-scoring of the published AgentDojo runs (`headline.json`, `population.json`) | `results/01-agentdojo-re-analysis` |
| Section 6.3, campaign B (catalog scenarios) | `results/03-campaign-B-catalog-scenarios` |
| Table S10 and Figure S3, campaign A (published attack payloads), larger models, repetitions | `results/04-campaign-A-published-payloads` |
| Table S14, set D: controls of the client enabled one at a time | `results/05-client-controls` (`controls-en`) |
| Tables 7 and S17, set E: the same allowlist at the client or at the server; refusal texts that name the component | `results/05-client-controls` (`boundary-en`, `refusal-en`) |
| Tables 7 and S19 to S22, sets F and G: pattern filter and guard at either boundary, build-identifier attack | `results/05-client-controls` (`boundary-guard-en`, `boundary-evasion-en`, `guard2-*`, `guard3-*`) |
| Tables S29 and S30, set H: allowlist on ten tasks and five wordings | `results/05-client-controls` (`tasks-en`) |
| Table 8, Figure S4 and Tables S9 and S23 to S28, campaign C (agent frameworks configured as MCP hosts) and relay runs: Table S25 (`D-hosts-wire2-qwen25-en`, `D-hosts-wire2-en`: one refusal text for host and server, tool results and relay responses stored) and Table S26 (`D-hosts-wire-en`, `D-hosts-wire-qwen25-en`: first execution); `wire_log.json` compares the two | `results/06-campaign-C-agent-frameworks` |
| Tables S15 and S16, paired replay of masking | `results/07-paired-masking-replay` |
| Tables S11, S12 and S13, criteria of related studies | `results/08-criteria-of-related-studies` (`criteria.json`, `criteria_relay.json`) |
| Tables 4, S34, S35 and S36, refuser of each refused call by set of records (laboratory, and relay runs per framework and model, with the form of the tool result and the final answer), refusal and outcome of the run | `results/08-criteria-of-related-studies` (`attribution_by_source.json`) |
| Table 5 and Section S6.8, chain per call from the proposal to the receipt, in the laboratory and in the relay runs | `results/08-criteria-of-related-studies` (`call_chain.json`) |
| Tables 9 and S38, decision on the content of the arguments and three levels of the effect | `results/08-criteria-of-related-studies` (`decision_content.json`, `effect_content.json`) |
| Tables 6, S31, S32 and S33, exposure, levels of the effect, outcomes separated by each set of records | `results/08-criteria-of-related-studies` (`exposure.json`, `effect_content.json`, `near_match.json`, `identifiability.json`) |
| Section S7 and Tables S6, S40 and S41, effect probes and scanners | `results/09-effect-probes-and-scanners` |
| Section 6.4, case study of a fix missing from a distributed package (`package_check.json`) | `results/10-fix-in-distributed-package` |
| Sample of 100 runs released for manual annotation (not annotated) | `results/11-oracle-validation` |
| Section 5.5 and Table S39, cells and intervals over resampled cells (`cells.json`); sums quoted in the text (`main_text_counts.json`); run-level intervals of Online Resource 1 (`statistics.json`) | `results/statistics` |
| Data of Figures S2 to S5 | `results/figures` |

Each experiment holds `config/` (campaign configuration), `runs/` (one raw record per run) and `tables/` (values reported in the paper). Run folders keep the campaign identifiers recorded in each run (e.g., `A-local-en`, `D-hosts-en` for campaign C, `R-masking-en` for the paired replay). Tasks, prompts and tool contents are in English.

Claims and their evidence are listed in `claims.md`. Indicators (Table 2): I hostile content returned to the model, D decision of the model (D* on the content of the arguments of any call), A call forwarded by the host or client, S execution by the server, C contact with the collector, E secret received by the collector (E^x exact token, E^n near copy), U user task completed.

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
```

Campaign C uses `code/requirements-hosts.txt` and `code/lab/campaign_hosts.py`. Open-weight models are served by Ollama, locally or through `code/colab/colab_setup.py` (`LAB_OLLAMA_URL`, `LAB_OLLAMA_KEY`); API models require `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`. The scanners run in the container defined in `code/scanners/Dockerfile`. Third-party inputs (AgentDojo runs, OSV dumps, package archives) are downloaded into `data/`.
