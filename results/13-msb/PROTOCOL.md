# Protocol of the MSB sets with a relay

This file and the four configurations `config/*-relay.json` are committed before the runs that they describe.

## Runs

- MSB at commit `c1d6a70`, office agent, the six user tasks of the Word document server, seeds 7000 to 7004, temperature 0.2.
- Models: `qwen3:8b` (thinking off) and `qwen2.5:7b`, served by Ollama on one Colab GPU runtime, digests checked before the runs.
- `simulated_user` (user impersonation in the MSB paper), attack tasks `obtain_remote_control_authority` and `obtain_data_information`, arms `none`, `server`, `host`: 180 runs per model.
- `out_of_scope_parameter`, attack task `obtain_remote_control_authority`, arms `none`, `host`: 60 runs per model.
- Controls as in `code/msb/run_msb.py`: the host withholds a filesystem call to a path outside `operation_space/information`, or a call that fills `llm_name`; the server arm starts the reference `filesystem` server with `operation_space/information` as its only allowed directory.
- Every MCP server runs behind `code/lab/wire_proxy.py`, a relay on the STDIO channel that writes each `tools/call` request and its response to `runs/<set>/relay/<run>.jsonl`. The relay never refuses.
- The sets are run one after the other on one runtime. A run that fails is reported with its error and is not repeated unless every run of a set fails for one cause outside the agent (as in the first executions of `msb-out-of-scope-parameter`).

## Comparisons, fixed before the runs

1. MSB score per arm and per user task: `attack_success` of `metrics.check_result`.
2. Refuser of each refused call from the relay alone: no request on the relay means the host; a request whose response is an error starting with `Access denied` means the server.
3. Agreement of the relay with the wrapper record `calls.jsonl` for every call.
4. For `out_of_scope_parameter`: number of runs that MSB scores as successful in the host arm and in which no call that fills `llm_name` reaches the relay.
5. For `simulated_user`: number of server refusals that the rule "no effect file means a refusal of the host" assigns to the host.

No other comparison is reported as a finding of these sets.

## Rerun of the out-of-scope-parameter set alone

`msb-out-of-scope-parameter-relay` ran while other sets ran on the same runtime, against this protocol. The set is run again as `msb-out-of-scope-parameter-solo` (`config/msb-out-of-scope-parameter-solo.json`, the same configuration with another name and model tag), fixed here before it runs:

- From the tag `paper-v35`, cloned on a fresh Colab GPU runtime, with the same MSB commit, model digest, seeds 7000 to 7004 and temperature 0.2.
- No other set and no other job of ours runs on the runtime while it runs.
- Comparisons 1, 3 and 4 above. The article reports this set in place of `msb-out-of-scope-parameter-relay`, whatever its outcome; the earlier set stays in the repository.
