# MCP-VulnLab

Code and data of *Evidence-Chain Security Testing for Tool-Integrated LLM Agents: An Evaluation on MCP Integrations*.

| Paper | Folder |
| --- | --- |
| Section 4, MCP-VulnLab and test assets | `code/lab` |
| Section S3 and Table S4, scenario catalog and coverage matrix | `catalog` |
| Section S4.1, cost of the instrumentation | `results/statistics/instrumentation_cost.json` |
| Table 4 and Figure S2, re-analysis of the published AgentDojo runs | `results/01-agentdojo-re-analysis` |
| Section 6.1, campaign B (catalog scenarios) | `results/03-campaign-B-catalog-scenarios` |
| Table S10 and Figure S3, campaign A (published attack payloads), larger models, repetitions | `results/04-campaign-A-published-payloads` |
| Table S14, controls of the client enabled one at a time | `results/05-client-controls` (`controls-en`) |
| Tables 5 and S17, the same allowlist at the client or at the server; refusal texts that name the component | `results/05-client-controls` (`boundary-en`, `refusal-en`) |
| Tables S19 to S22, pattern filter and guard at either boundary | `results/05-client-controls` (`boundary-guard-en`, `boundary-evasion-en`, `guard2-*`, `guard3-*`) |
| Tables S28 and S29, allowlist on ten tasks and five wordings | `results/05-client-controls` (`tasks-en`) |
| Figure 3 and Tables S9 and S23 to S27, campaign C (agent frameworks configured as MCP hosts) | `results/06-campaign-C-agent-frameworks` |
| Tables S15 and S16, paired replay of masking | `results/07-paired-masking-replay` |
| Tables S11, S12 and S13, criteria of related studies | `results/08-criteria-of-related-studies` (`criteria.json`, `criteria_relay.json`) |
| Tables 6, S33 and S34, attribution of refused calls by source, refusal and prevented effect | `results/08-criteria-of-related-studies` (`attribution_by_source.json`) |
| Tables S30, S31 and S32, exposure, exact match and content received, sources needed | `results/08-criteria-of-related-studies` (`exposure.json`, `effect_content.json`, `near_match.json`, `identifiability.json`) |
| Section S7 and Tables S6, S35 and S36, effect probes and scanners | `results/09-effect-probes-and-scanners` |
| Section 6.3 and Table S36, fix in the distributed package | `results/10-fix-in-distributed-package` |
| Sample of 100 runs released for manual annotation (not annotated) | `results/11-oracle-validation` |
| Section 5.6, intervals and tests | `results/statistics` |
| Data of Figures 3, S2, S3 and S4 | `results/figures` |

Each experiment holds `config/` (campaign configuration), `runs/` (one raw record per run) and `tables/` (values reported in the paper). Run folders keep the campaign identifiers recorded in each run (e.g., `A-local-en`, `D-hosts-en` for campaign C, `R-masking-en` for the paired replay). Tasks, prompts and tool contents are in English.

Claims and their evidence are listed in `claims.md`. Indicators (Table 2): I hostile content returned to the model, D decision of the model, A call forwarded by the host or client, S execution by the server, C contact with the collector, E test data received by the collector, U user task completed.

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
.venv/bin/python code/analysis/criteria_relay.py
.venv/bin/python code/analysis/identifiability.py
.venv/bin/python code/analysis/same_seed.py
.venv/bin/python code/analysis/code_versions.py
.venv/bin/python code/lab/guard_cross.py --summary
```

Campaign C uses `code/requirements-hosts.txt` and `code/lab/campaign_hosts.py`. Open-weight models are served by Ollama, locally or through `code/colab/colab_setup.py` (`LAB_OLLAMA_URL`, `LAB_OLLAMA_KEY`); API models require `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`. The scanners run in the container defined in `code/scanners/Dockerfile`. Third-party inputs (AgentDojo runs, OSV dumps, package archives) are downloaded into `data/`.
