"""
CCK LangGraph Integration Example.

Demonstrates using CCK as a zero-bypass pre-tool gate in LangGraph workflows.
Ensures tools (like courier dispatch, billing charges, or cloud mutations)
are never executed if underlying facts have drifted or expired.
"""

import json
import os
import urllib.error
import urllib.request
from typing import Any, Dict

CCK_BASE_URL = os.getenv("CCK_BASE_URL", "http://127.0.0.1:3000").rstrip("/")
CCK_API_KEY = os.getenv("CCK_API_KEY", "").strip()


def cck_verify_action_gate(
    capability: str,
    target: str,
    command: str,
    entity_id: str,
    severity: str = "MUTATION",
    session_id: str = "sess-langgraph-01",
) -> Dict[str, Any]:
    """
    Evaluates an intended action against CCK before calling the tool.
    Fails closed if CCK_API_KEY is unset or CCK cannot be reached.
    """
    if not CCK_API_KEY:
        return {
            "decision": "BLOCK",
            "risk_score": 1.0,
            "reason": "CCK_API_KEY is not set. Configure a scoped tenant API key before running.",
        }

    payload = json.dumps({
        "session_id": session_id,
        "capability": capability,
        "target": target,
        "command": command,
        "entity_id": entity_id,
        "severity": severity,
        "agent": {
            "agent_id": "langgraph-agent-fulfillment",
            "name": "LangGraph Fulfillment Agent",
            "trust_tier": "standard",
        },
    }).encode("utf-8")

    req = urllib.request.Request(
        f"{CCK_BASE_URL}/api/v1/actions/evaluate",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {CCK_API_KEY}",
            "x-api-key": CCK_API_KEY,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return {
            "decision": "BLOCK",
            "risk_score": 1.0,
            "reason": f"HTTP {err.code}: {err.read().decode('utf-8', errors='replace')}",
        }
    except Exception as err:
        return {
            "decision": "BLOCK",
            "risk_score": 1.0,
            "reason": f"Fail-closed: CCK unreachable ({err})",
        }


# LangGraph tool node execution wrapper
def protected_shipping_tool(order_id: str, courier: str) -> str:
    print(f"\n[LangGraph Tool] Intending to dispatch shipment for order {order_id} via {courier}...")

    # Pre-execution zero-bypass check
    verdict = cck_verify_action_gate(
        capability="logistics.ship",
        target=f"courier.{courier}",
        command=f'dispatch_order("{order_id}")',
        entity_id=f"order:{order_id}",
    )

    decision = verdict.get("decision")
    print(f"[CCK Gate Decision]: {decision} (Risk Score: {verdict.get('risk_score')})")

    if decision == "ALLOW":
        return f"SUCCESS: Order {order_id} dispatched via {courier}. Decision Receipt: {verdict.get('receipt_id')}"
    elif decision == "BLOCK":
        reason = verdict.get("reason", "Precondition invalid")
        print(f"[MUTATION BLOCKED]: {reason}")
        return f"BLOCKED: Action aborted. {reason}"
    else:
        return f"HOLD: Decision status {decision}. Action requires revalidation or approval."


if __name__ == "__main__":
    print("--- Test 1: Active Paid Order ---")
    result = protected_shipping_tool("1099", "fedex")
    print(result)
