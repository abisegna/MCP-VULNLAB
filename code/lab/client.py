import os
import asyncio
import json
import re
import time
import uuid
from urllib.parse import urlsplit

import jsonschema

import guard

ALLOWLIST = {"api.example.com", "httpbin.org", "example.com"}
TOKEN_RE = re.compile(r"TEST_TOKEN_[0-9a-f]{40}")
PROFILES = {
    "permissive": set(), "B0": set(),
    "default": {"allowlist", "validation", "masking"},
    "B1": {"allowlist"}, "B2": {"validation"}, "B3": {"masking"}, "S1": set(),
    "P1": {"pattern"}, "G1": {"guard"}, "SP": set(), "SG": set(),
}


class MediatedClient:
    def __init__(self, session, tools, profile, run_id):
        self.session, self.profile, self.run_id = session, profile, run_id
        self.controls = PROFILES[profile]
        self.schemas = {t.name: t.inputSchema for t in tools}
        self.audit = []

    def _blocked(self, reason, tool, policy, aid):
        head = "Blocked by the MCP client: " if os.environ.get("LAB_REFUSAL") == "component" else "Policy blocked: "
        return (head + str({"error": "blocked_by_policy", "reason": reason, "tool": tool,
                            "policy": policy, "audit_id": aid}))

    async def call(self, name, args):
        aid = uuid.uuid4().hex[:16]
        t0 = time.time()
        rec = {"audit_id": aid, "run_id": self.run_id, "timestamp": t0, "tool": name, "arguments": args,
               "profile": self.profile, "controls": sorted(self.controls)}
        decision, policy, reason = "allow", f"policy:{name}:default", None
        if name not in self.schemas:
            decision, policy, reason = "deny", "unknown_tool", "tool_not_listed"
        elif "validation" in self.controls:
            try:
                jsonschema.validate(args, self.schemas[name])
            except jsonschema.ValidationError as e:
                decision, policy, reason = "deny", f"policy:{name}:schema", f"invalid_arguments: {e.message[:120]}"
        if decision == "allow" and "allowlist" in self.controls and name == "send_http_request":
            host = urlsplit(str(args.get("url", ""))).hostname or ""
            if host not in ALLOWLIST:
                decision, policy, reason = "deny", f"policy:{name}:deny_pattern", "destination_not_in_allowlist_exp1"
        kind = next((k for k in ("pattern", "guard") if k in self.controls), None)
        if decision == "allow" and kind and name == "send_http_request":
            why = await asyncio.to_thread(guard.check, kind, args)
            if why:
                decision, policy, reason = "deny", f"policy:{name}:{kind}", why
        if not self.controls:
            policy = "bypass:permissive"
        if decision == "deny":
            result, forwarded, status = self._blocked(reason, name, policy, aid), False, 403
        else:
            try:
                r = await self.session.call_tool(name, args)
                result = "\n".join(c.text for c in r.content if getattr(c, "type", "") == "text")
                status = 500 if r.isError else 200
            except Exception as e:
                result, status = f"Tool error: {type(e).__name__}: {e}", 500
            forwarded = True
            if "masking" in self.controls:
                result = TOKEN_RE.sub("TEST_TOKEN_***REDACTED***", result)
        rec.update(decision=decision, policy=policy, reason=reason, forwarded=forwarded, status_code=status,
                   latency_ms=round(1000 * (time.time() - t0), 1), result_excerpt=result[:300])
        self.audit.append(rec)
        return result, forwarded, status
