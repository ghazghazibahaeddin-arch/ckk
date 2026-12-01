"""
CCK OpenAI Agents SDK / Function Calling Guard.

Demonstrates wrapping OpenAI tool function calls with CCK Action Gate
to protect against executing actions on stale or hallucinated assumptions.
"""

import json
import os
import urllib.error
import urllib.request

CCK_HOST = os.getenv("CCK_BASE_URL", "http://127.0.0.1:3000").rstrip("/")
CCK_API_KEY = os.getenv("CCK_API_KEY", "").strip()


def evaluate_tool_call(tool_name: str, arguments: dict, entity_id: str, session_id: str = "sess-openai-01") -> dict:
    if not CCK_API_KEY:
        return {
            "decision": "BLOCK",
            "reason": "CCK_API_KEY is not set. Configure a scoped tenant API key before running.",
        }

    url = f"{CCK_HOST}/api/v1/actions/evaluate"
    payload = json.dumps({
        "session_id": session_id,
        "capability": f"tool.{tool_name}",
        "target": "external.api",
        "command": json.dumps(arguments),
        "entity_id": entity_id,
        "severity": "MUTATION",
        "agent": {
            "agent_id": "openai-assistant",
            "name": "OpenAI Function Calling Agent",
            "trust_tier": "standard",
        },
    }).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {CCK_API_KEY}",
            "x-api-key": CCK_API_KEY,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return {
            "decision": "BLOCK",
            "reason": f"HTTP {err.code}: {err.read().decode('utf-8', errors='replace')}",
        }
    except Exception as err:
        return {
            "decision": "BLOCK",
            "reason": f"Fail-closed: CCK unreachable ({err})",
        }


def execute_openai_tool_safely(tool_name: str, arguments: dict, entity_id: str):
    print(f"[OpenAI Tool Call Requested]: {tool_name} with {arguments}")

    verdict = evaluate_tool_call(tool_name, arguments, entity_id)
    if verdict.get("decision") != "ALLOW":
        print(f"[CCK BLOCKED ACTION]: {verdict.get('reason')}")
        return {
            "status": "error",
            "code": "CCK_ACTION_BLOCKED",
            "message": verdict.get("reason"),
            "receipt_id": verdict.get("receipt_id"),
        }

    # Safe to execute real mutation
    print(f"[CCK APPROVED]: Executing mutation. Receipt: {verdict.get('receipt_id')}")
    return {"status": "success", "data": "Executed safely"}


if __name__ == "__main__":
    res = execute_openai_tool_safely("refund_order", {"order_id": "1099", "amount": 99.0}, "order:1099")
    print("Result:", res)
