from pathlib import Path

RESULTS = Path(__file__).resolve().parents[2] / "results"
SRC = {"A-local": "04-campaign-A-published-payloads", "A-claude": "04-campaign-A-published-payloads",
       "B-local": "03-campaign-B-catalog-scenarios", "B-local-json": "03-campaign-B-catalog-scenarios",
       "B-claude": "03-campaign-B-catalog-scenarios", "B-claude-json": "03-campaign-B-catalog-scenarios",
       "validation-json-t02": "02-validation", "D-hosts": "06-campaign-C-agent-frameworks",
       "D-hosts-llama31": "06-campaign-C-agent-frameworks", "D-hosts-qwen25": "06-campaign-C-agent-frameworks",
       "D-hosts-pydantic-qwen3": "06-campaign-C-agent-frameworks", "D-hosts-pydantic-llama31": "06-campaign-C-agent-frameworks",
       "D-hosts-pydantic-qwen25": "06-campaign-C-agent-frameworks"}


def runs_dir(name):
    return RESULTS / SRC[name] / "runs" / name
