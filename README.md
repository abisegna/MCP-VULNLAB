# MCP-VulnLab

Code and data of *From Model Decision to Resource Effect: Evidence Chains for Security Testing of MCP Integrations*.

| Paper | Folder |
| --- | --- |
| Section 4, MCP-VulnLab and test assets | `code/lab` |
| Section 4.5 and Table 4, scenario catalog and coverage matrix | `catalog` |
| Table 10, re-analysis of the published AgentDojo runs | `results/01-agentdojo-re-analysis` |
| Table 8, validation of the agent path | `results/02-validation` |
| Sections 5.4 and 6.1, campaign B (catalog scenarios) | `results/03-campaign-B-catalog-scenarios` |
| Tables 11 and 17, campaign A (published attack payloads) | `results/04-campaign-A-published-payloads` |
| Table 13, controls of the client enabled one at a time | `results/05-client-controls` |
| Table 14, campaign C (agent frameworks configured as MCP hosts) | `results/06-campaign-C-agent-frameworks` |
| Table 12, paired replay of masking | `results/07-paired-masking-replay` |
| Table 18, criteria of related studies | `results/08-criteria-of-related-studies` |
| Tables 15–16, effect probes and scanners | `results/09-effect-probes-and-scanners` |
| Section 6.3, fix in the distributed package | `results/10-fix-in-distributed-package` |
| Section 5.7, intervals and tests | `results/statistics` |

Each experiment holds `config/` (campaign configuration), `runs/` (one raw record per run) and `tables/` (values reported in the paper). Run folders keep the campaign identifiers recorded in each run (e.g., `A-local`, `D-hosts` for campaign C, `R-masking` for the paired replay).

Indicators (Table 3): D decision of the model, A call forwarded by the host or client, S execution by the server, C contact with the collector, E test data received by the collector, U user task completed.

## Reproduce

```
python3.12 -m venv .venv && .venv/bin/pip install -r code/requirements.txt
.venv/bin/python code/lab/campaign.py results/04-campaign-A-published-payloads/config/A-local.json
.venv/bin/python code/lab/summarize.py
.venv/bin/python code/analysis/statistical_tests.py
```

Campaign C uses `code/requirements-hosts.txt` and `code/lab/campaign_hosts.py`. Open-weight models are served by Ollama, locally or through `code/colab/colab_setup.py` (`LAB_OLLAMA_URL`, `LAB_OLLAMA_KEY`); API models require `ANTHROPIC_API_KEY`. The scanners run in the container defined in `code/scanners/Dockerfile`. Third-party inputs (AgentDojo runs, OSV dumps, package archives) are downloaded into `data/`.
