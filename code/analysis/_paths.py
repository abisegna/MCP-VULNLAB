from pathlib import Path

RESULTS = Path(__file__).resolve().parents[2] / "results"
FOLDERS = {"A": "04-campaign-A-published-payloads", "B": "03-campaign-B-catalog-scenarios",
           "D": "06-campaign-C-agent-frameworks", "controls": "05-client-controls",
           "boundary": "05-client-controls", "guard2": "05-client-controls", "guard3": "05-client-controls",
           "tasks": "05-client-controls", "refusal": "05-client-controls",
           "signals": "12-refusal-signals", "third": "12-refusal-signals"}
SCRIPTED = "12-refusal-signals"
L4_L7 = ("boundary-en", "refusal-en", "boundary-guard-en", "boundary-evasion-en", "guard2-attack-llama31-b-en",
         "guard2-attack-nemo-b-en", "guard2-benign-llama31-b-en", "guard2-benign-nemo-b-en", "guard2-benign-none-en",
         "guard3-attack-llama31-b-en", "tasks-en")
RELAY = ("D-hosts-wire3-qwen25-en", "D-hosts-wire3-en", "D-hosts-wire3-mirror-qwen25-en", "D-hosts-wire3-iserror-qwen25-en")
CAMPAIGN_C = ["D-hosts-en", "D-hosts-llama31-en", "D-hosts-qwen25-en", "D-hosts-pydantic-qwen3-en",
              "D-hosts-pydantic-llama31-en", "D-hosts-pydantic-qwen25-en", "D-hosts-gpt4omini-en"]


def runs_dir(name):
    return RESULTS / FOLDERS[name.split("-")[0]] / "runs" / name


def records():
    return sorted(f for f in RESULTS.glob("*/runs/*/raw/*.json") if SCRIPTED not in f.parts)
