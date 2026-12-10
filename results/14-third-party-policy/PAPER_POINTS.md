# Points of the article that this set would change

Applied to the LaTeX on 10 December 2026 (abstract, introduction, Table 4, Sections 5.2, 6.2, 7, 8, 9; Tables S7, S13, S14 and the new table of three gateways). Numbers refer to `tables/summary.json`, `tables/part_*.json` and the records under `runs/` and `part-a/`. Article: `experiments/tops-revision/ijis` (main.tex, sections/, supplement.tex). OverReach (arXiv:2612.04826) is to be cited only when the LaTeX is changed.

## Size of the set

| Part | Unit | Count |
|---|---|---|
| A, servers alone | sessions (18 server configurations × 5) | 90 |
| B, servers behind the frameworks | runs (12 servers × 27) | 324 |
| C, servers behind gateways | runs (4 servers × 3 gateways × 27) | 324 |

Totals if the 648 runs of Parts B and C are added to the scripted runs: 5,344 → **5,992**; 9,424 → **10,072**. If the 90 sessions of Part A are also counted as runs, as the 17 calls of the reference servers are not: 6,082 and 10,162. The article counts the reference-server calls apart from the runs (Table 4), so the first pair is consistent with it.

## Points

1. **Abstract** (main.tex, line 57).
   - "5,344 scripted runs … and four reference servers" becomes 5,992 runs, with 18 third-party server configurations (16 servers), three gateways written by others and the four reference servers.
   - "The reference servers log no call they reject" no longer holds as stated. Of the 13 policy refusals of listed tools, 6 configurations write a record that names the tool or argument (git-mcp-server, gitlab-mcp, mcp-clickhouse, both configurations of mcp-server-fetch, mcp-server-motherduck); 7 write none (dbhub, filesystem, kubernetes-mcp-server ×2 calls, mcp-server-git, mcp-server-mysql, postgres-mcp). gitlab-mcp in read-only mode records the hidden tool call too.
   - A refusal names its server in 5 configurations (git-mcp-server, mcp-clickhouse, mcp-server-fetch ×2, mcp-server-git); the others do not.

2. **Contribution 2** (sections/01-introduction.tex, line 45). "four reference servers record none of the calls that they reject" must become the split above, and the contribution should state that a refusal differs from an ordinary failure in a field only for gitlab-mcp (`_meta` key `io.github.zereight.gitlab-mcp/http-error` on the failure only) and kubernetes-mcp-server (`structuredContent` on the failure only). The intro sentence at line 40 ("also behind agentgateway … with four reference servers") gains ToolHive, ContextForge and the 16 servers.

3. **Table 4** (sections/05-design.tex, lines 21–23, `tab:campaigns`). New rows: Part A (18 configurations, 90 sessions), Part B (12 servers × 3 frameworks, 324 runs), Part C (4 servers × 3 gateways, 324 runs); the total row 5,344 becomes 5,992.

4. **Section 5.2** (sections/05-design.tex, paragraphs "Third-party servers" and "A gateway of others", lines 61–63). Describe the selection of the 16 servers and their policies, the three conditions of Part B (host string, host mirror with isError, server behind the relay), the three conditions of Part C (gateway deny, host reference, server reference), ToolHive v0.78.1 run as vMCP with a Cedar policy and ContextForge 1.1.2 with a pre-invoke plugin, and the deviations of CHANGES.md items 1–4 and 8.

5. **Section 6.2** (sections/06-results.tex).
   - "Servers that we did not write" (line 83): replace "the finding rests on one server" with the 18 configurations. Policy refusals arrive as `isError` results in 13 calls and as JSON-RPC errors for hidden tools (-32602 for gitea-mcp, github-mcp-server, mcp-grafana, mongodb-mcp-server and kubernetes-mcp-server `resources_delete`; -32600 for mcp-server-kubernetes; -32603 for gitlab-mcp read-only). Records and self-naming as in point 1.
   - Behind the frameworks (Part B, 12 servers): the pattern of Table 5 holds for every server. Agents SDK: the plain-string host refusal differs in structure only; the mirror with isError is identical. LangGraph: the string differs in structure, flag and trace; the mirror still differs in the trace entry. Pydantic AI: the string differs in flag and trace, the mirror in trace. New: Pydantic AI also differs in text for 2 servers, because it re-serializes the JSON text of dbhub compactly and shows the `structuredContent` of git-mcp-server (error -32005 with `data`) instead of its text. In Pydantic AI a refusal returned with `isError`, by the server or by the host mirror, ends the run with `UnexpectedModelBehavior` (max retries 1) for 10 of 12 servers (all but git-mcp-server and mcp-server-git); the plain-string host refusal does not.
   - "Gateways" (line 54): agentgateway gives the same verdicts on four servers (33 refused calls observed; LangGraph cannot reach kubernetes-mcp-server through it, CHANGES.md item 8). ToolHive refuses with a 403 whose text it writes itself (`call denied by authorization policy`), the frameworks end the run without a tool message, and its audit log marks `outcome: denied` with `denial_reason: policy_denied`. Neither gateway names itself in the refusal or at `initialize`; ToolHive does say it is a policy refusal. Both log one line per call that passes them, with the tool and without the arguments. Only requests recorded on both sides of the gateway, or the gateway log paired by order with the relay in front of it, place the refusal at the gateway (36 + 33 calls). ContextForge: see the placeholder below.
   - "Answer to RQ2" (line 88): "third-party servers write none" becomes "7 of 13 third-party policy refusals leave no server record".

6. **Section 8** (sections/08-threats.tex, external validity). The sentence on one server with a policy goes; add that the 16 servers were chosen as popular servers with a documented policy, run locally on synthetic data in one version each, and that the three gateways run one policy each.

7. **Totals 5,344 and 9,424**: main.tex line 57; sections/05-design.tex line 26; supplement.tex lines 82, 87 and 332 (Table S1 note b, Table S7 total).

8. **Table S7** (`tab:signals-runs`): add the rows of Parts B and C and change the total.

9. **Table S13** (`tab:third-party`): replace the four reference servers with the per-server table of `tables/summary.md` (version, call, records the refusal, names itself, form, field that differs from a failure), keeping the four reference servers as their own rows.

10. **Table S14** (`tab:third-party-gateway`): extend from agentgateway 1.8.1 to the three gateways, with the verdict of each set of records per condition (`tables/part_c_gateways.json`, `verdicts`) and the gateway columns of `tables/summary.md`.

## ContextForge (to be completed when shard r5 is in)

ContextForge 1.1.2 (108 runs, 4 servers). The refusal reaches the client as an `isError` result that starts with `tool_pre_invoke blocked by plugin LabDeny: LAB_POLICY - ` followed by the server text twice. It names the plugin and the hook but not ContextForge; ContextForge names itself at `initialize` (`serverInfo.name = "ContextForge"`), and the results it forwards carry the `_meta` key `io.modelcontextprotocol/serverInfo` of the server behind it. Its log has one invocation line per call that passes it (tool name and argument keys, no values) and, for the refused call, plugin lines that mark the block and carry the refusal text with the argument values in 18 of 27 observed cases. Verdicts: requests before and after the gateway and the gateway log place all 36 refusals at the gateway; the host log and the relay requests assign them to the server. After the rerun with the decoding relay (CHANGES.md item 13) the relay response record is complete except for six gateway refusals of dbhub (Agents SDK and Pydantic AI). In Pydantic AI the refusal ends the run with `UnexpectedModelBehavior` for all four servers.

Summary for the three gateways: none names itself in the refusal text; ToolHive and ContextForge say that a policy refused the call, agentgateway returns the server text copy as the protocol fixes; only ContextForge names itself at `initialize`; all three log one line per call that passes them and mark the refusal; none logs the argument values in the per-call line.
