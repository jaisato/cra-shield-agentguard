"""Pure Domain Evaluator for Falco eBPF Ruleset Validation & Before-vs-After Noise Tuning."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_REQUIRED_RULE_FIELDS = ("rule", "desc", "condition", "output", "priority", "tags")
_VALID_PRIORITIES = frozenset(
    {"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFORMATIONAL", "DEBUG"}
)


@dataclass(frozen=True, slots=True)
class SyscallEvent:
    """Normalized Linux eBPF container syscall event replayed against Falco rule logic."""

    event_type: str  # spawned_process | open_read | outbound | open_write
    namespace: str
    container_name: str
    proc_name: str
    fd_name: str
    fd_type: str
    is_malicious: bool


@dataclass(frozen=True, slots=True)
class FalcoNoiseMetrics:
    """Quantitative Falco eBPF alert telemetry comparing baseline vs tuned rulesets."""

    ruleset_label: str
    total_events: int
    benign_events: int
    malicious_events: int
    false_positives: int
    true_positives: int
    false_negatives: int
    false_positive_rate_pct: float
    detection_rate_pct: float


def validate_falco_ruleset_structure(entries: list[dict[str, Any]]) -> list[str]:
    """Validate Falco YAML ruleset syntax, required keys, priorities, and list/macro definitions."""
    errors: list[str] = []
    rule_count = 0
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"Entry #{idx} must be a mapping")
            continue
        if "list" in entry:
            if not isinstance(entry.get("items"), list) or not entry["items"]:
                errors.append(f"Falco list {entry['list']!r} must have non-empty items")
            continue
        if "macro" in entry:
            if not isinstance(entry.get("condition"), str) or not entry["condition"].strip():
                errors.append(f"Falco macro {entry['macro']!r} must define condition")
            continue
        if "rule" in entry:
            rule_count += 1
            for field in _REQUIRED_RULE_FIELDS:
                if field not in entry or not entry[field]:
                    errors.append(f"Falco rule {entry.get('rule')!r} missing required '{field}'")
            prio = str(entry.get("priority", "")).upper()
            if prio not in _VALID_PRIORITIES:
                errors.append(f"Falco rule {entry.get('rule')!r} has invalid priority {prio!r}")
            continue
        errors.append(f"Entry #{idx} is not a recognized Falco list, macro, or rule")

    if rule_count == 0:
        errors.append("Falco ruleset must define at least one rule")
    return errors


def build_synthetic_syscall_trace() -> list[SyscallEvent]:
    """Build a reproducible 1,000-event container syscall trace (950 benign + 50 malicious)."""
    events: list[SyscallEvent] = []

    # 950 routine operational events across CRA-Shield workloads & kube-system noise
    for _ in range(250):
        events.append(
            SyscallEvent("spawned_process", "cra-shield", "target-agent", "python", "", "", False)
        )
    for _ in range(250):
        events.append(
            SyscallEvent(
                "open_read",
                "cra-shield",
                "agentguard",
                "agentguard",
                "/etc/resolv.conf",
                "file",
                False,
            )
        )
    for _ in range(250):
        events.append(
            SyscallEvent(
                "outbound",
                "cra-shield",
                "cra-correlator",
                "python",
                "api.osv.dev:443",
                "ipv4",
                False,
            )
        )
    for _ in range(150):
        events.append(
            SyscallEvent(
                "open_write",
                "cra-shield",
                "target-agent",
                "python",
                "/tmp/uvicorn.tmp",
                "file",
                False,
            )
        )
    for _ in range(50):
        events.append(
            SyscallEvent("spawned_process", "kube-system", "coredns", "sh", "", "", False)
        )

    # 50 real runtime compromise attempts inside cra-shield workloads
    for _ in range(15):
        events.append(
            SyscallEvent("spawned_process", "cra-shield", "target-agent", "bash", "", "", True)
        )
    for _ in range(15):
        events.append(
            SyscallEvent(
                "open_read",
                "cra-shield",
                "target-agent",
                "python",
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
                "file",
                True,
            )
        )
    for _ in range(10):
        events.append(
            SyscallEvent(
                "outbound", "cra-shield", "mcp-server", "python", "198.51.100.10:443", "ipv4", True
            )
        )
    for _ in range(10):
        events.append(
            SyscallEvent(
                "open_write",
                "cra-shield",
                "agentguard",
                "agentguard",
                "/app/policies/default-policy.yaml",
                "file",
                True,
            )
        )
    return events


def evaluate_falco_rules_against_trace(
    ruleset_entries: list[dict[str, Any]],
    trace: list[SyscallEvent],
    *,
    label: str,
) -> FalcoNoiseMetrics:
    """Evaluate parsed Falco lists + rules deterministically against a syscall event trace."""
    lists: dict[str, set[str]] = {}
    rules: list[dict[str, Any]] = []
    for entry in ruleset_entries:
        if "list" in entry:
            lists[str(entry["list"])] = {str(x) for x in entry.get("items", [])}
        elif "rule" in entry:
            rules.append(entry)

    benign = sum(1 for e in trace if not e.is_malicious)
    malicious = len(trace) - benign
    fp = 0
    tp = 0
    fn = 0

    for event in trace:
        triggered = any(_rule_matches(rule, lists, event) for rule in rules)
        if event.is_malicious:
            if triggered:
                tp += 1
            else:
                fn += 1
        elif triggered:
            fp += 1

    fpr = round((fp / benign) * 100.0, 2) if benign else 0.0
    tpr = round((tp / malicious) * 100.0, 2) if malicious else 0.0
    return FalcoNoiseMetrics(
        ruleset_label=label,
        total_events=len(trace),
        benign_events=benign,
        malicious_events=malicious,
        false_positives=fp,
        true_positives=tp,
        false_negatives=fn,
        false_positive_rate_pct=fpr,
        detection_rate_pct=tpr,
    )


def _rule_matches(rule: dict[str, Any], lists: dict[str, set[str]], ev: SyscallEvent) -> bool:
    cond = str(rule.get("condition", ""))

    # Namespace scoping macro check (tuned rules scope to cra-shield)
    if "cra_shield_workload" in cond and ev.namespace != "cra-shield":
        return False

    if cond.startswith("spawned_process"):
        if ev.event_type != "spawned_process":
            return False
        if "cra_interactive_shells" in cond:
            return ev.proc_name in lists.get("cra_interactive_shells", set())
        if "cra_shell_binaries" in cond:
            return ev.proc_name in lists.get("cra_shell_binaries", set())
        return False

    if cond.startswith("open_read"):
        if ev.event_type != "open_read":
            return False
        if "cra_sensitive_credential_paths" in cond:
            sens = lists.get("cra_sensitive_credential_paths", set())
            return ev.fd_name in sens or (
                ev.fd_name.startswith("/proc/") and ev.fd_name.endswith("/environ")
            )
        if "fd.name startswith /etc/" in cond:
            return ev.fd_name.startswith("/etc/")
        return False

    if cond.startswith("outbound"):
        if ev.event_type != "outbound" or ev.fd_type not in {"ipv4", "ipv6"}:
            return False
        if "container.name = mcp-server" in cond:
            return ev.container_name == "mcp-server"
        return True

    if cond.startswith("open_write"):
        if ev.event_type != "open_write":
            return False
        if "cra_immutable_app_prefixes" in cond:
            prefixes = tuple(lists.get("cra_immutable_app_prefixes", set()))
            return ev.fd_name.startswith(prefixes)
        return True

    return False
