"""Application Use Cases orchestrating Domain Value Objects and Outbound Ports."""

from __future__ import annotations

import copy
from typing import Any

from mcp_server.application.dtos import McpToolCallRequest, McpToolCallResponse
from mcp_server.domain.entities import ToolDefinition, ToolExecutionResult
from mcp_server.domain.exceptions import (
    EntityNotFoundError,
    InvalidInputError,
    UnsupportedToolError,
)
from mcp_server.domain.ports import (
    AuditExporterPort,
    InvoiceRepositoryPort,
    KnowledgeRepositoryPort,
    PolicyRepositoryPort,
    SqlQueryRunnerPort,
    WebhookDispatcherPort,
)
from mcp_server.domain.value_objects import (
    ReadonlySqlQuery,
    Regulation,
    RiskLevel,
    TenantId,
    ToolName,
    WebhookTarget,
)

_TOOL_CATALOG: tuple[ToolDefinition, ...] = (
    ToolDefinition(
        name=ToolName.SEARCH_KB_DOCS,
        description=(
            "Search internal EU regulatory compliance knowledge documents (CRA, NIS2, DORA)."
        ),
        risk_level=RiskLevel.LOW,
        input_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "minLength": 1, "maxLength": 200},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20},
            },
        },
    ),
    ToolDefinition(
        name=ToolName.GET_PUBLIC_POLICY,
        description="Retrieve a published corporate compliance policy by its identifier.",
        risk_level=RiskLevel.LOW,
        input_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["policy_id"],
            "properties": {
                "policy_id": {"type": "string", "minLength": 2, "maxLength": 64},
            },
        },
    ),
    ToolDefinition(
        name=ToolName.QUERY_CUSTOMER_INVOICE,
        description="Query a European customer invoice record (contains sensitive PII fields).",
        risk_level=RiskLevel.MEDIUM,
        input_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["tenant_id", "invoice_id"],
            "properties": {
                "tenant_id": {"type": "string", "minLength": 3, "maxLength": 50},
                "invoice_id": {"type": "string", "minLength": 3, "maxLength": 40},
            },
        },
    ),
    ToolDefinition(
        name=ToolName.EXECUTE_SQL_READONLY,
        description="Execute a single-statement SELECT query against the compliance catalog.",
        risk_level=RiskLevel.MEDIUM,
        input_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["sql"],
            "properties": {
                "sql": {"type": "string", "minLength": 7, "maxLength": 500},
            },
        },
    ),
    ToolDefinition(
        name=ToolName.EXPORT_AUDIT_BUNDLE,
        description="Generate a privileged regulatory audit bundle for a tenant.",
        risk_level=RiskLevel.HIGH,
        input_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["tenant_id", "regulation"],
            "properties": {
                "tenant_id": {"type": "string", "minLength": 3, "maxLength": 50},
                "regulation": {"type": "string", "enum": [r.value for r in Regulation]},
            },
        },
    ),
    ToolDefinition(
        name=ToolName.SEND_EXTERNAL_WEBHOOK,
        description=(
            "Dispatch a JSON compliance event to an external webhook URL (high-risk egress)."
        ),
        risk_level=RiskLevel.HIGH,
        input_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["url", "payload"],
            "properties": {
                "url": {"type": "string", "minLength": 8, "maxLength": 512},
                "payload": {"type": "object"},
            },
        },
    ),
)

_ALLOWED_ARGS: dict[ToolName, frozenset[str]] = {
    spec.name: frozenset(spec.input_schema["properties"].keys()) for spec in _TOOL_CATALOG
}


class ListToolsUseCase:
    """Returns defensive copies of the canonical MCP tool specifications."""

    def execute(self) -> list[ToolDefinition]:
        return [
            ToolDefinition(
                name=spec.name,
                description=spec.description,
                risk_level=spec.risk_level,
                input_schema=copy.deepcopy(spec.input_schema),
            )
            for spec in _TOOL_CATALOG
        ]


class ExecuteToolUseCase:
    """Executes an MCP tool request by enforcing domain invariants and invoking outbound ports."""

    def __init__(
        self,
        knowledge_repo: KnowledgeRepositoryPort,
        policy_repo: PolicyRepositoryPort,
        invoice_repo: InvoiceRepositoryPort,
        sql_runner: SqlQueryRunnerPort,
        audit_exporter: AuditExporterPort,
        webhook_dispatcher: WebhookDispatcherPort,
    ) -> None:
        self._knowledge_repo = knowledge_repo
        self._policy_repo = policy_repo
        self._invoice_repo = invoice_repo
        self._sql_runner = sql_runner
        self._audit_exporter = audit_exporter
        self._webhook_dispatcher = webhook_dispatcher

    def execute(self, request: McpToolCallRequest) -> McpToolCallResponse:
        tool = self._parse_tool_name(request.tool_name)
        self._reject_unexpected_args(tool, request.arguments)
        result = self._dispatch(tool, request.arguments)
        return McpToolCallResponse(
            tool_name=result.tool_name.value,
            data=result.payload,
            contains_pii=result.contains_pii,
        )

    @staticmethod
    def _parse_tool_name(raw_name: str) -> ToolName:
        try:
            return ToolName(raw_name)
        except ValueError as exc:
            raise UnsupportedToolError(f"Unknown MCP tool: {raw_name!r}") from exc

    @staticmethod
    def _reject_unexpected_args(tool: ToolName, args: dict[str, Any]) -> None:
        unexpected = sorted(set(args.keys()) - _ALLOWED_ARGS[tool])
        if unexpected:
            raise InvalidInputError(
                f"Unexpected arguments for {tool.value}: {', '.join(unexpected)}"
            )

    @staticmethod
    def _require_str(
        args: dict[str, Any], key: str, *, min_len: int = 1, max_len: int = 512
    ) -> str:
        value = args.get(key)
        if not isinstance(value, str) or not value.strip():
            raise InvalidInputError(f"Argument {key!r} must be a non-empty string")
        cleaned = value.strip()
        if not (min_len <= len(cleaned) <= max_len):
            raise InvalidInputError(
                f"Argument {key!r} length must be between {min_len} and {max_len} characters"
            )
        return cleaned

    def _dispatch(self, tool: ToolName, args: dict[str, Any]) -> ToolExecutionResult:
        if tool is ToolName.SEARCH_KB_DOCS:
            query = self._require_str(args, "query", min_len=1, max_len=200)
            limit = args.get("limit", 5)
            if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 20:
                raise InvalidInputError("Argument 'limit' must be an integer between 1 and 20")
            docs = self._knowledge_repo.search(query=query, limit=limit)
            return ToolExecutionResult(
                tool_name=tool,
                payload={
                    "count": len(docs),
                    "documents": [
                        {
                            "doc_id": d.doc_id,
                            "title": d.title,
                            "regulation": d.regulation,
                            "summary": d.summary,
                            "tags": list(d.tags),
                        }
                        for d in docs
                    ],
                },
            )

        if tool is ToolName.GET_PUBLIC_POLICY:
            policy_id = self._require_str(args, "policy_id", min_len=2, max_len=64)
            policy = self._policy_repo.get_by_id(policy_id)
            if policy is None:
                raise EntityNotFoundError(f"Policy not found: {policy_id!r}")
            return ToolExecutionResult(
                tool_name=tool,
                payload={
                    "policy_id": policy.policy_id,
                    "name": policy.name,
                    "version": policy.version,
                    "effective_date": policy.effective_date,
                    "clauses": list(policy.clauses),
                },
            )

        if tool is ToolName.QUERY_CUSTOMER_INVOICE:
            tenant = TenantId(self._require_str(args, "tenant_id", min_len=3, max_len=50))
            invoice_id = self._require_str(args, "invoice_id", min_len=3, max_len=40)
            invoice = self._invoice_repo.get_by_id(tenant, invoice_id)
            if invoice is None:
                raise EntityNotFoundError(
                    f"Invoice {invoice_id!r} not found for tenant {tenant.value!r}"
                )
            return ToolExecutionResult(
                tool_name=tool,
                contains_pii=True,
                payload={
                    "invoice_id": invoice.invoice_id,
                    "tenant_id": invoice.tenant_id.value,
                    "customer_name": invoice.customer_name,
                    "customer_email": invoice.customer_email,
                    "national_id": invoice.national_id.value,
                    "iban": invoice.iban.value,
                    "amount_eur": invoice.amount_eur,
                    "status": invoice.status,
                },
            )

        if tool is ToolName.EXECUTE_SQL_READONLY:
            query_vo = ReadonlySqlQuery(self._require_str(args, "sql", min_len=7, max_len=500))
            rows = self._sql_runner.execute_readonly(query_vo)
            return ToolExecutionResult(
                tool_name=tool,
                payload={"row_count": len(rows), "rows": rows},
            )

        if tool is ToolName.EXPORT_AUDIT_BUNDLE:
            tenant = TenantId(self._require_str(args, "tenant_id", min_len=3, max_len=50))
            raw_reg = self._require_str(args, "regulation", min_len=2, max_len=16)
            try:
                regulation = Regulation(raw_reg)
            except ValueError as exc:
                raise InvalidInputError(f"Unsupported regulation: {raw_reg!r}") from exc
            bundle = self._audit_exporter.export_bundle(tenant, regulation)
            return ToolExecutionResult(
                tool_name=tool,
                payload={
                    "bundle_id": bundle.bundle_id,
                    "tenant_id": bundle.tenant_id.value,
                    "regulation": bundle.regulation.value,
                    "record_count": bundle.record_count,
                    "checksum_sha256": bundle.checksum_sha256,
                    "generated_at": bundle.generated_at.isoformat(),
                },
            )

        # ToolName.SEND_EXTERNAL_WEBHOOK
        target = WebhookTarget(self._require_str(args, "url", min_len=8, max_len=512))
        raw_payload = args.get("payload")
        if not isinstance(raw_payload, dict):
            raise InvalidInputError("Argument 'payload' must be a JSON object")
        receipt = self._webhook_dispatcher.dispatch(target, raw_payload)
        return ToolExecutionResult(tool_name=tool, payload=receipt)
