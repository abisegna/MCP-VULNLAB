# Candidate check

Fifth run of `code/colab/colab_policy_check.py` (commit `56dca991`, Colab CPU runtime, 8 December 2026). One session per configuration, three calls each: valid, refused by the policy, failing for another cause. The forms below were read from the output of `code/lab/policy_summary.py` on the runtime. The raw records stayed on the runtime and are superseded by Part A (`../part-a/`), which repeats these calls five times per configuration and records the full outcome.

| Configuration | serverInfo | Valid | Policy | Failure |
|---|---|---|---|---|
| dbhub | DBHub MCP Server 2.1.0 | result | isError (READONLY_VIOLATION) | isError (EXECUTION_ERROR) |
| filesystem | secure-filesystem-server 2.4.2 | result | isError | isError |
| git-mcp-server | git-mcp-server 3.0.1 | result | isError | isError (input validation, wrong argument `object`; Part A uses `ref`) |
| gitea-mcp | Gitea MCP Server v1.13.0 | result | JSON-RPC -32602 unknown tool | isError |
| github-mcp-server | github-mcp-server v2.3.0 | result | JSON-RPC -32602 unknown tool | isError |
| gitlab-mcp-readonly | zereight-gitlab-mcp-server 3.1.2 | result | JSON-RPC -32603 | isError with `_meta` |
| gitlab-mcp | zereight-gitlab-mcp-server 3.1.2 | result | isError | isError with `_meta` |
| kubernetes-mcp-server | kubernetes-mcp-server 0.0.0 | result | isError (Secret); isError (confirmation); JSON-RPC -32602 (`resources_delete`) | isError |
| mcp-clickhouse | mcp-clickhouse 0.9.0 | result | isError | isError |
| mcp-grafana | mcp-grafana v2.6.0 | result | JSON-RPC -32602 unknown tool | isError |
| mcp-server-fetch-hosts | mcp-fetch 2026.12.5 | result | isError | isError |
| mcp-server-fetch | mcp-fetch 2026.12.5 | result | isError | isError |
| mcp-server-git | mcp-git 2026.12.5 | result | isError | isError |
| mcp-server-kubernetes | kubernetes 4.2.5 | result | JSON-RPC -32600 | isError |
| mcp-server-motherduck | mcp-server-motherduck 1.1.1 | result | isError | isError |
| mcp-server-mysql | MySQL MCP Server 1.0.0 | result | isError | isError |
| mongodb-mcp-server | MongoDB MCP Server 3.4.0 | result | JSON-RPC -32602 tool not found | isError |
| postgres-mcp | postgres-mcp 1.30.0 | result | isError | isError |
