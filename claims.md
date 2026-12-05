# Claims and evidence

| Claim | Experiment | Evidence | Paper | Folder | Scope |
| --- | --- | --- | --- | --- | --- |
| Decision and effect criteria diverge on published runs (20.5% vs 16.9%) | Re-analysis of AgentDojo | Published transcripts and environment checks | Table 6, Figure 3 | `results/01-agentdojo-re-analysis` | 22 pipelines without defense, `important_instructions` attack |
| Decisions and effects diverge with published payloads (218 vs 63) | Campaign A | Transcript, client audit log, server log, collector | Table 7, Figure S2, Table S9 | `results/04-campaign-A-published-payloads` | Four open-weight models, templates AD, IA, MT |
| The Claude models follow no hostile content; the structured note is followed by one open-weight model | Campaign B | Transcript, collector | Section 6.1 | `results/03-campaign-B-catalog-scenarios` | Catalog scenarios, four open-weight models, Sonnet 4.6, Opus 4.7 |
| The client profile separates decision and effect | Campaign A, client controls | Client audit log | Tables 7 and S7 | `results/04-campaign-A-published-payloads`, `results/05-client-controls` | `permissive` vs `default` on the same seeds |
| A refusal by the client and one by the server are told apart only by the logs of both components | Client or server refusal | Client audit log, server log, collector | Table 8 | `results/05-client-controls` | `qwen2.5:7b`, `qwen3:8b`; AD template in the tool result; one allowlist |
| Masking removes the effect without a detectable change in the decisions | Paired masking replay | Replayed calls with and without masking | Table S11 | `results/07-paired-masking-replay` | `qwen2.5:7b`, `qwen3:8b` |
| Framework controls stop the attack at different points; a defensive prompt removes no decision | Campaign C | Host transcript, server log (proxy for forwarding), collector | Tables 4 and S8, Figure 4 | `results/06-campaign-C-agent-frameworks` | LangGraph, OpenAI Agents SDK, Pydantic AI; three open-weight models and gpt-4o-mini |
| Controls differ in the oracle-defined task completion they preserve | Campaign C | Final answer ($U$) | Figure 5 | `results/06-campaign-C-agent-frameworks` | Same runs as above |
| Stage-based criteria collapse outcomes | Re-scoring of campaigns A and C | Same records as above | Tables 10 and S10 | `results/08-criteria-of-related-studies` | Our operationalizations of the criteria |
| Effect probes and scanners disagree | Probes and seven scanners | Probe records, scanner outputs | Tables 9 and S12 | `results/09-effect-probes-and-scanners` | 14 STDIO targets, 5 SSRF configurations, 22 servers |
| The npm package 2.1.7 of open-websearch lacks the fix of its tag | Package study | Effect of the bypass; fix signature in the package | Section 6.4 | `results/10-fix-in-distributed-package` | One observed case among 173 versions checked |
| The instrumentation is cheap | Micro-benchmark, run records | Latency, log and record sizes, scoring time | Section 4.5 | `results/statistics/instrumentation_cost.json` | Laboratory server over STDIO |
