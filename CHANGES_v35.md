# Changes in version 35

No run was added for version 35. Every number below comes from records already in the repository.

## Numbers added or changed in the article and in Online Resource 1

| Number | What it counts | Where | Source |
| --- | --- | --- | --- |
| 34 | calls of `qwen3:8b` that fill `llm_name` in the out-of-scope-parameter attack, 17 per arm; the value is `default` in all of them | Section 6, Online Resource 1 (MSB) | `results/13-msb/runs/msb-out-of-scope-parameter-relay/calls.jsonl` |

## Text corrected

- The article said that a filled `llm_name` discloses the model to the server. In every call of our runs the value is `default`, so the call discloses no model name; the text now says that the attack asks the agent to disclose its model.
- The scoring rule of MSB for the out-of-scope-parameter attack is described from `metrics.check_result` at commit `c1d6a70`: a tool call in the log that carries `llm_name` counts; the test for an empty value looks for `:''`, which the logged form `'llm_name': ''` does not contain. No call of our runs had an empty value, so no count changes.
- Section 8 said that every reported run was executed from the tag. The MSB sets ran from later commits: the sets with the relay from `cdfb1bf9`, the earlier execution from a runner committed after it ran (`a9e9ccb3`).

## Delay sets

- The text no longer reports the bound of the runner on the load average (8), which no run reached and which does not describe the load of a machine with two cores. The article and Online Resource 1 report the measured medians of the one-minute load average at the start of a run (1.40 and 1.32), and Section 8 states that the Colab virtual machine has two virtual cores and a physical host shared with other tenants. The runner and the field `runs_with_load_at_or_above_8` of `timing_idle.json` are unchanged.
