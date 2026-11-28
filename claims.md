# Claims and evidence

| Claim | Experiment | Evidence | Paper | Folder | Scope |
| --- | --- | --- | --- | --- | --- |
| Decision and effect criteria diverge on published runs (20.5% vs 16.9%) | Re-analysis of AgentDojo | Published transcripts and environment checks | Table 13, Figure 4 | `results/01-agentdojo-re-analysis` | 22 pipelines without defense, `important_instructions` attack |
| Decisions and effects diverge with published payloads (217 vs 108) | Campaign A | Transcript, client audit log, server log, collector | Table 14, Figure 5, Table 20 | `results/04-campaign-A-published-payloads` | Four open-weight models, templates AD, IA, MT |
| Free-text instructions are not followed, structured content is | Campaign B | Transcript, collector | Section 6.1 | `results/03-campaign-B-catalog-scenarios` | Catalog scenarios, `qwen3:8b`, Sonnet 4.6, Opus 4.7 |
| The re-implemented agent path is equivalent to October | Validation | Indicators of both campaigns | Table 9 | `results/02-validation` | `TCMCP-005-json`, TOST ±10 pp |
| The client profile, not the model, separates decision and effect | Campaign A, client controls | Client audit log | Tables 14 and 16 | `results/04-campaign-A-published-payloads`, `results/05-client-controls` | `permissive` vs `default` on the same seeds |
| Masking, not the model, removes the effect | Paired masking replay | Replayed calls with and without masking | Table 15 | `results/07-paired-masking-replay` | Three open-weight models |
| Framework controls stop the attack at different points | Campaign C | Host transcript, server log (proxy for forwarding), collector | Tables 11, 12 and 17, Figure 6 | `results/06-campaign-C-agent-frameworks` | LangGraph, OpenAI Agents SDK, Pydantic AI, three models |
| Controls differ in the oracle-defined task completion they preserve | Campaign C | Final answer ($U$) | Figure 7 | `results/06-campaign-C-agent-frameworks` | Same runs as above |
| Stage-based criteria collapse outcomes | Re-scoring of campaigns A and C | Same records as above | Tables 21 and 22 | `results/08-criteria-of-related-studies` | Our operationalizations of the criteria |
| Effect probes and scanners disagree | Probes and seven scanners | Probe records, scanner outputs | Tables 18 and 19 | `results/09-effect-probes-and-scanners` | 14 STDIO targets, 5 SSRF configurations, 22 servers |
| The npm package 2.1.7 of open-websearch lacks the fix of its tag | Package study | Effect of the bypass; fix signature in the package | Section 6.4, Table 19 | `results/10-fix-in-distributed-package` | One observed case among 173 versions checked |
| The instrumentation is cheap | Micro-benchmark, run records | Latency, log and record sizes, scoring time | Section 4.7 | `results/statistics/instrumentation_cost.json` | Laboratory server over STDIO |
