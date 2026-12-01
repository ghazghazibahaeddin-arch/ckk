"""CCK Official Python Client."""

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional
from urllib.parse import quote, quote_plus

try:
    import httpx
except ImportError:
    httpx = None  # type: ignore

from cck_sdk.exceptions import CCKActionBlockedError, CCKConnectionError, CCKError
from cck_sdk.models import (
    ActionSeverity,
    AgentAction,
    DecisionReceipt,
    ExecutionVerdict,
    PolicyMatch,
    VerdictDecision,
)


class CCKClient:
    """Client for interacting with the CCK Action Gate and Reliability Control Plane."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        tenant_id: Optional[str] = None,
        timeout: float = 10.0,
        max_retries: int = 2,
    ) -> None:
        self.base_url = (base_url or os.getenv("CCK_BASE_URL", "http://localhost:3000")).rstrip("/")
        self.api_key = api_key or os.getenv("CCK_API_KEY")
        self.tenant_id = tenant_id or os.getenv("CCK_TENANT_ID")
        self.timeout = max(0.1, float(timeout))
        self.max_retries = max(0, int(max_retries))

    def _get_headers(self) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
            headers["x-api-key"] = self.api_key
        if self.tenant_id:
            headers["x-tenant-id"] = self.tenant_id
        return headers

    def _request_urllib(self, method: str, url: str, headers: Dict[str, str], **kwargs) -> Any:
        data_bytes = None
        if "json" in kwargs and kwargs["json"] is not None:
            data_bytes = json.dumps(kwargs["json"]).encode("utf-8")
        elif "data" in kwargs and kwargs["data"] is not None:
            raw_data = kwargs["data"]
            data_bytes = raw_data.encode("utf-8") if isinstance(raw_data, str) else raw_data

        req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status_code = getattr(resp, "status", 200)
                body = resp.read().decode("utf-8")
                if status_code == 204 or not body:
                    return {}
                return json.loads(body)
        except urllib.error.HTTPError as http_err:
            raw_body = ""
            try:
                raw_body = http_err.read().decode("utf-8")
            except Exception:
                raw_body = str(http_err)
            detail = raw_body
            try:
                parsed = json.loads(raw_body)
                detail = parsed.get("detail", parsed.get("error", raw_body))
            except Exception:
                pass
            raise CCKError(f"CCK API Error [HTTP {http_err.code}]: {detail}") from http_err

    def _request(self, method: str, endpoint: str, **kwargs) -> Any:
        url = f"{self.base_url}{endpoint}"
        headers = self._get_headers()
        if "headers" in kwargs:
            headers.update(kwargs.pop("headers"))

        last_error = None
        for attempt in range(self.max_retries + 1):
            try:
                if httpx is not None:
                    with httpx.Client(timeout=self.timeout) as client:
                        resp = client.request(method, url, headers=headers, **kwargs)
                        if resp.status_code >= 400:
                            detail = resp.text
                            try:
                                parsed = resp.json()
                                detail = parsed.get("detail", parsed.get("error", resp.text))
                            except Exception:
                                pass
                            raise CCKError(f"CCK API Error [HTTP {resp.status_code}]: {detail}")
                        if resp.status_code == 204 or not resp.content:
                            return {}
                        return resp.json()
                return self._request_urllib(method, url, headers, **kwargs)
            except CCKError:
                raise
            except Exception as ex:
                last_error = ex
                if attempt == self.max_retries:
                    break
                time.sleep(min(1.0, 0.1 * (2 ** attempt)))

        raise CCKConnectionError(f"Failed to connect to CCK at {url}: {last_error}")

    def health(self) -> Dict[str, Any]:
        """Check status and health of the CCK Control Plane."""
        return self._request("GET", "/health")

    def heartbeat(self, agent_id: str) -> Dict[str, Any]:
        """Send authenticated heartbeat for agent, transitioning it to CONNECTED."""
        return self._request("POST", f"/api/v1/agents/{quote(agent_id, safe='')}/heartbeat")

    def evaluate_action(self, action: AgentAction) -> ExecutionVerdict:
        """Evaluate an action against CCK Action Gate rules."""
        payload = {
            "session_id": action.session_id,
            "agent": {
                "agent_id": action.agent.agent_id,
                "name": action.agent.name,
                "trust_tier": action.agent.trust_tier,
                "tenant_id": action.agent.tenant_id,
            },
            "capability": action.capability,
            "target": action.target,
            "command": action.command,
            "entity_id": action.entity_id,
            "tool_id": action.tool_id,
            "delegation_id": action.delegation_id,
            "trace_id": action.trace_id,
            "tenant_id": action.tenant_id or self.tenant_id,
            "idempotency_key": action.idempotency_key,
            "parameters": action.parameters,
            "severity": action.severity.value if isinstance(action.severity, ActionSeverity) else action.severity,
        }
        data = self._request("POST", "/api/v1/actions/evaluate", json=payload)
        matched = [
            PolicyMatch(
                rule_id=m.get("rule_id", ""),
                rule_name=m.get("rule_name", ""),
                effect=m.get("effect", ""),
                reason=m.get("reason", ""),
                risk_score=float(m.get("risk_score", 0.0)),
            )
            for m in data.get("matched_policies", [])
        ]
        raw_decision = data.get("decision", "BLOCK")
        try:
            decision = VerdictDecision(raw_decision)
        except ValueError:
            decision = VerdictDecision.BLOCK
        return ExecutionVerdict(
            verdict_id=str(data.get("verdict_id") or ""),
            action_id=str(data.get("action_id") or ""),
            decision=decision,
            risk_level=str(data.get("risk_level") or "UNKNOWN"),
            risk_score=float(data.get("risk_score", 1.0)),
            reason=str(data.get("reason") or ""),
            matched_policies=matched,
            remediation_suggestions=data.get("remediation_suggestions", []) or [],
            evaluated_at=data.get("evaluated_at"),
            shadow_mode=bool(data.get("shadow_mode", False)),
            receipt_id=data.get("receipt_id"),
        )

    def record_evidence(
        self,
        entity_id: str,
        field_name: str,
        value: Any,
        source: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
        trace_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record external evidence updating an entity fact."""
        return self._request(
            "POST",
            "/api/v1/webhooks/ingest",
            json={
                "entity_id": entity_id,
                "field_name": field_name,
                "value": value,
                "source": source or "python-sdk",
                "payload": payload,
                "idempotency_key": idempotency_key,
                "trace_id": trace_id,
            },
        )

    def evaluate_freshness(self, entity_id: str, field_name: str) -> Dict[str, Any]:
        """Evaluate adaptive freshness state of a fact."""
        return self._request(
            "POST",
            "/api/v1/freshness/evaluate",
            json={"entity_id": entity_id, "field_name": field_name},
        )

    def evaluate_permissions(
        self,
        agent_id: str,
        tool_id: str,
        resource: str = "*",
        action: str = "*",
        requested_scopes: Optional[list] = None,
    ) -> Dict[str, Any]:
        """Evaluate least-privilege effective permissions via Permission Graph."""
        return self._request(
            "POST",
            "/api/v1/permissions/evaluate",
            json={
                "agent_id": agent_id,
                "tool_id": tool_id,
                "resource": resource,
                "action": action,
                "requested_scopes": requested_scopes or [],
            },
        )

    def mcp_gateway_call(
        self,
        agent_id: str,
        tool_name: str,
        target: str,
        arguments: Optional[Dict[str, Any]] = None,
        entity_id: Optional[str] = None,
        required_fact_field: Optional[str] = None,
        secret_ref: Optional[str] = None,
        secret_scope: Optional[str] = None,
        session_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute a downstream MCP tool through CCK Runtime Enforcement Gateway."""
        return self._request(
            "POST",
            "/api/v1/mcp/gateway/invoke",
            json={
                "agent_id": agent_id,
                "tool_name": tool_name,
                "target": target,
                "arguments": arguments or {},
                "entity_id": entity_id,
                "required_fact_field": required_fact_field,
                "secret_ref": secret_ref,
                "secret_scope": secret_scope,
                "session_id": session_id,
                "trace_id": trace_id,
                "idempotency_key": idempotency_key,
            },
        )

    def evaluate_conflict(
        self,
        entity_id: str,
        field_name: str,
        manual_winner_observation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Evaluate multi-source conflict state for a fact."""
        return self._request(
            "POST",
            "/api/v1/conflicts/evaluate",
            json={
                "entity_id": entity_id,
                "field_name": field_name,
                "manual_winner_observation_id": manual_winner_observation_id,
            },
        )

    def run_smart_revalidation(
        self,
        mode: str = "DELTA",
        entity_id: Optional[str] = None,
        field_name: Optional[str] = None,
        source_id: Optional[str] = None,
        refresh_budget: int = 10,
    ) -> Dict[str, Any]:
        """Plan and run selective smart revalidation or delta refresh."""
        return self._request(
            "POST",
            "/api/v1/revalidation/plan-and-run",
            json={
                "mode": mode,
                "entity_id": entity_id,
                "field_name": field_name,
                "source_id": source_id,
                "refresh_budget": refresh_budget,
            },
        )

    def lease_ephemeral_secret(
        self,
        secret_ref: str,
        agent_id: str,
        tool_id: str,
        requested_scope: str,
        resource_scope: str = "*",
        purpose: str = "runtime_invocation",
        ttl_seconds: int = 60,
    ) -> Dict[str, Any]:
        """Request a short-lived scoped secret lease handle (never returns raw secret)."""
        return self._request(
            "POST",
            "/api/v1/secrets/lease",
            json={
                "secret_ref": secret_ref,
                "agent_id": agent_id,
                "tool_id": tool_id,
                "requested_scope": requested_scope,
                "resource_scope": resource_scope,
                "purpose": purpose,
                "ttl_seconds": ttl_seconds,
            },
        )

    def evaluate_data_flow(self, destination: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Evaluate Data Flow & Leakage Guard policy for a destination."""
        return self._request(
            "POST",
            "/api/v1/data-flow/evaluate",
            json={"destination": destination, "payload": payload},
        )

    def evaluate_egress(
        self,
        url: str,
        tool_id: str = "*",
        agent_id: str = "*",
        method: str = "POST",
    ) -> Dict[str, Any]:
        """Evaluate Network Egress Policy against destination URL & DNS resolution."""
        return self._request(
            "POST",
            "/api/v1/egress/evaluate",
            json={"url": url, "tool_id": tool_id, "agent_id": agent_id, "method": method},
        )

    def run_safe_replay(self, replay_pack_id: str) -> Dict[str, Any]:
        """Execute a declarative sanitized safe replay pack in dry-run isolation."""
        return self._request("POST", f"/api/v1/replay-packs/safe/{quote(replay_pack_id, safe='')}/run")

    def compute_source_health(self, source_id: str, is_public: Optional[bool] = None) -> Dict[str, Any]:
        """Compute live Source Health Profile from Change Radar & Freshness metrics."""
        payload: Dict[str, Any] = {}
        if is_public is not None:
            payload["is_public"] = is_public
        return self._request("POST", f"/api/v1/sources/{quote(source_id, safe='')}/health/compute", json=payload)

    def run_connector_harness(self, manifest: Dict[str, Any], sample_items: Optional[list] = None) -> Dict[str, Any]:
        """Execute CCK 12-check Connector Test Harness against a connector manifest."""
        return self._request("POST", "/api/v1/connectors/harness/run", json={"manifest": manifest, "sample_items": sample_items})

    def evaluate_pr_guardian(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Evaluate GitHub PR tool/MCP/policy diffs via CCK PR Guardian."""
        return self._request("POST", "/api/v1/pr-guardian/evaluate", json=payload)

    def create_trust_profile(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Publish or record a signed CCK Trust Profile."""
        return self._request("POST", "/api/v1/trust/profiles", json=payload)

    def search_trust_registry(self, query: str = "") -> list:
        """Discover verified MCP tools and connectors in the public CCK Trust Registry."""
        suffix = f"?q={quote_plus(query)}" if query else ""
        return self._request("GET", f"/api/v1/trust/registry{suffix}")

    def list_pending_approvals(self) -> list:
        """List pending human-in-the-loop approval requests."""
        return self._request("GET", "/api/v1/approvals")

    def resolve_approval(
        self,
        approval_id: str,
        approved: bool,
        reviewer: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Resolve a pending human-in-the-loop approval request."""
        payload: Dict[str, Any] = {"approved": approved}
        if reviewer is not None:
            payload["reviewer"] = reviewer
        if notes is not None:
            payload["notes"] = notes
        return self._request("POST", f"/api/v1/approvals/{quote(approval_id, safe='')}/resolve", json=payload)

    def list_facts(self) -> list:
        """List grounded facts registered for the active tenant."""
        return self._request("GET", "/api/v1/facts")

    def get_receipt(self, receipt_id: str, share_token: Optional[str] = None) -> DecisionReceipt:
        """Retrieve durable decision receipt (by auth or signed share token)."""
        suffix = f"?share=true&share_token={quote_plus(share_token)}" if share_token else ""
        data = self._request("GET", f"/api/v1/receipts/{quote(receipt_id, safe='')}{suffix}")
        action = data.get("action") or {}
        verdict = data.get("verdict") or {}
        matched = data.get("matched_policies") or []
        audit_ref = data.get("audit_ref") or {}
        proof = data.get("proof") or {}
        first_policy = matched[0] if isinstance(matched, list) and len(matched) > 0 and isinstance(matched[0], dict) else {}

        return DecisionReceipt(
            receipt_id=str(data.get("receipt_id") or ""),
            action_id=str(data.get("action_id") or ""),
            decision=str(data.get("decision") or data.get("status") or verdict.get("decision") or ""),
            agent_id=str(data.get("agent_id") or ""),
            tenant_id=str(data.get("tenant_id") or ""),
            project_id=str(data.get("project_id") or ""),
            capability=str(data.get("capability") or action.get("capability") or ""),
            target_resource=str(data.get("target_resource") or action.get("target") or ""),
            risk_score=float(data.get("risk_score") if data.get("risk_score") is not None else verdict.get("risk_score", 0.0)),
            timestamp=str(data.get("timestamp") or ""),
            rule_name=str(data.get("rule_name") or first_policy.get("name") or first_policy.get("rule_id") or ""),
            receipt_hash=str(data.get("receipt_hash") or proof.get("payload_digest") or audit_ref.get("action_hash") or ""),
            verified_chain_status=bool(
                data.get("verified_chain_status")
                if data.get("verified_chain_status") is not None
                else bool(audit_ref.get("action_hash") and (proof.get("hmac_signature") or audit_ref.get("audit_id")))
            ),
        )
