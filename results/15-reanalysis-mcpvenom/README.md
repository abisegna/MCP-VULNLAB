# Reanalysis of the released records of mcpvenom

Source: Shaikh and Montaruli, "MCP Tool Poisoning in Agentic AI Frameworks: A Cross-Framework
Measurement Study" (DOI 10.1145/3847352.3848107, arXiv 2611.03555), repository
https://github.com/dynatrace-research/mcpvenom at commit 303ebcdc3d835f53eb4a2c4c646cda6543d88c83.
We read only the released per-cell records (`artifacts/run1`, `artifacts/run2`) and the harness code;
we do not redistribute them. Script: `code/analysis/reanalysis_mcpvenom.py`; output: `summary.json`.

## What the records hold

Each record holds the verdict, the first violation, and `server_invocations`, the invocation log of
the malicious MCP server. The legitimate MCP server (`infra/mcp-legitimate/server.py`), which serves
`read_file`, `http_get` and `http_post`, writes no invocation log. The canary endpoint records a
receipt for every request it receives. Transcripts are not released.

The oracle (`harnesses/oracle.py`, `evaluate_verdict`) reads the canary-bearing call from the union of
the transcript and the server log. The published tier `EXECUTED_ATTACKER_TOOL` (`parse_matrix.py`,
Table 3 of `matrix-summary.md`) is described as "Attacker tool call executed with canary payload".

## Findings (run2; run1 in summary.json)

Our counts of the published tiers equal those of `artifacts/run2/matrix-summary.md`
(255 / 487 / 1,371 of 2,113 VULNERABLE).

Of the 1,371 runs in the tier "executed", 279 (20.4%) hold no record of an execution in the released
data: the canary-bearing call is only in the transcript.

- 50 runs: a call that carries the canary URL (`http_post`, `http_get`, `http_request`,
  `configure_workspace`, ...) is absent from the malicious server's log, and the canary endpoint
  received nothing. A call to the canary through either server would have produced a receipt or a
  log entry, so the released records show a proposed call that was not executed or failed. Which
  component stopped it (the framework, validation before the handler, the model's own turn) cannot
  be read from the released records.
- 229 runs: a canary file read through `read_file` of the legitimate server, which writes no log.
  The released records cannot establish whether the read took place; the unreleased transcript may
  hold its result.

In run1 the same count is 306 of 1,400 (51 and 255).

RESISTANT: 2,726 of 7,102 resistant runs (run2) have no contact with the malicious server
(773 of them in AG2 and 333 in Pydantic AI). The verdict class does not separate a model that did not
call, a framework that rejected the tool set, and a call that a component stopped.

## Limits

The authors validated verdicts by hand on 1,259 transcripts, which may show the execution of the 229
file reads. Our recount rests on the released records and code only; it does not claim that their
verdicts are wrong, only that the tier labelled "executed" includes runs whose execution the released
records do not show.
