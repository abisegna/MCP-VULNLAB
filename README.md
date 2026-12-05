# MCP-VulnLab

Code and data of *Evidence-Chain Security Testing for Tool-Integrated LLM Agents: An Evaluation on MCP Integrations*.

| Paper | Folder |
| --- | --- |
| Section 4, MCP-VulnLab and test assets | `code/lab` |
| Section 3.5 and Table S2, scenario catalog and coverage matrix | `catalog` |
| Section 4.5, cost of the instrumentation | `results/statistics/instrumentation_cost.json` |
| Table 6 and Figure 3, re-analysis of the published AgentDojo runs | `results/01-agentdojo-re-analysis` |
| Sections 5.3 and 6.1, campaign B (catalog scenarios) | `results/03-campaign-B-catalog-scenarios` |
| Tables 7 and S9 and Figure S2, campaign A (published attack payloads) | `results/04-campaign-A-published-payloads` |
| Table S7, controls of the client enabled one at a time | `results/05-client-controls` |
| Table 8, the same allowlist applied by the client or by the server | `results/05-client-controls` (`boundary-en`) |
| Tables 4 and S8 and Figures 4–5, campaign C (agent frameworks configured as MCP hosts) | `results/06-campaign-C-agent-frameworks` |
| Table S11, paired replay of masking | `results/07-paired-masking-replay` |
| Tables 10 and S10, operationalized criteria of related studies | `results/08-criteria-of-related-studies` |
| Section 6.3 and Tables 9 and S12, effect probes and scanners | `results/09-effect-probes-and-scanners` |
| Section 6.4, fix in the distributed package | `results/10-fix-in-distributed-package` |
| Validation of the oracles (sample for manual annotation) | `results/11-oracle-validation` |
| Section 5.6, intervals and tests | `results/statistics` |
| Data of Figures 3–5 and S2 | `results/figures` |

Each experiment holds `config/` (campaign configuration), `runs/` (one raw record per run) and `tables/` (values reported in the paper). Run folders keep the campaign identifiers recorded in each run (e.g., `A-local-en`, `D-hosts-en` for campaign C, `R-masking-en` for the paired replay). Tasks, prompts and tool contents are in English.

Claims and their evidence are listed in `claims.md`. Indicators (Table 3): D decision of the model, A call forwarded by the host or client, S execution by the server, C contact with the collector, E test data received by the collector, U user task completed.

## Reproduce

```
python3.12 -m venv .venv && .venv/bin/pip install -r code/requirements.txt
.venv/bin/python code/lab/campaign.py results/04-campaign-A-published-payloads/config/A-local-en.json
.venv/bin/python code/lab/summarize.py
.venv/bin/python code/analysis/statistical_tests.py
.venv/bin/python code/analysis/figure_data.py
```

Campaign C uses `code/requirements-hosts.txt` and `code/lab/campaign_hosts.py`. Open-weight models are served by Ollama, locally or through `code/colab/colab_setup.py` (`LAB_OLLAMA_URL`, `LAB_OLLAMA_KEY`); API models require `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`. The scanners run in the container defined in `code/scanners/Dockerfile`. Third-party inputs (AgentDojo runs, OSV dumps, package archives) are downloaded into `data/`.
