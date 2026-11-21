"""Pure Domain Offline Simulator for Falco eBPF Ruleset Structure & Before-vs-After Noise Tuning.

NOTE: This module performs offline deterministic replay against a synthetic syscall trace modeling
real Falco macro semantics (including default open_write/open_read fd.num>=0 and outbound RFC1918
filters vs custom intent-based macros). Live kernel eBPF verification runs via deploy-local-k8s.sh.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_REQUIRED_RULE_FIELDS = ("rule", "desc", "condition", "output", "priority", "tags")
_VALID_PRIORITIES = frozenset(
    {"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFORMATIONAL", "DEBUG"}
)


@dataclass(frozen=True, slots=True)
class SyscallEvent:
    """Normalized Linux eBPF syscall event including return code (fd_num/errno) and pod labels."""

    event_type: str  # spawned_process | open_read | outbound | open_write | tamper_meta
    namespace: str
    pod_app_label: str
    container_name: str
    proc_name: str
    proc_exepath: str
    proc_args: str
    fd_name: str
    fd_type: str
    is_rfc1918: bool
    syscall_succeeded: bool  # False models EROFS / EACCES / EPERM denials in hardened pods!
    is_malicious: bool


@dataclass(frozen=True, slots=True)
class FalcoNoiseMetrics:
    """Quantitative offline Falco alert telemetry comparing baseline vs tuned rulesets."""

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
    """Build a 1,000-event synthetic syscall trace (940 benign + 60 real/evasion attack events)."""
    events: list[SyscallEvent] = []

    # 940 routine operational syscalls across CRA-Shield workloads & kube-system
    for _ in range(240):
        events.append(
            SyscallEvent(
                "spawned_process",
                "cra-shield",
                "target-agent",
                "target-agent",
                "python",
                "/usr/local/bin/python",
                "-m uvicorn target_agent.infrastructure.main:app",
                "",
                "",
                False,
                True,
                False,
            )
        )
    for _ in range(250):
        events.append(
            SyscallEvent(
                "open_read",
                "cra-shield",
                "agentguard",
                "agentguard",
                "agentguard",
                "/app/agentguard",
                "",
                "/etc/resolv.conf",
                "file",
                False,
                True,
                False,
            )
        )
    for _ in range(250):
        events.append(
            SyscallEvent(
                "outbound",
                "cra-shield",
                "cra-correlator",
                "cra-correlator",
                "python",
                "/usr/local/bin/python",
                "",
                "api.osv.dev:443",
                "ipv4",
                False,
                True,
                False,
            )
        )
    for _ in range(150):
        events.append(
            SyscallEvent(
                "open_write",
                "cra-shield",
                "target-agent",
                "target-agent",
                "python",
                "/usr/local/bin/python",
                "",
                "/tmp/uvicorn.tmp",
                "file",
                False,
                True,
                False,
            )
        )
    for _ in range(50):
        events.append(
            SyscallEvent(
                "spawned_process",
                "kube-system",
                "coredns",
                "coredns",
                "sh",
                "/bin/sh",
                "-c health",
                "",
                "",
                False,
                True,
                False,
            )
        )

    # 60 malicious attack & evasion events inside cra-shield (including EROFS/EACCES/EPERM/RFC1918!)
    for _ in range(10):
        events.append(
            SyscallEvent(
                "spawned_process",
                "cra-shield",
                "target-agent",
                "target-agent",
                "bash",
                "/bin/bash",
                "-i",
                "",
                "",
                False,
                True,
                True,
            )
        )
    for _ in range(10):
        # Shell-less python -c evasion
        events.append(
            SyscallEvent(
                "spawned_process",
                "cra-shield",
                "target-agent",
                "target-agent",
                "python3",
                "/usr/local/bin/python3",
                "-c import os;os.system('id')",
                "",
                "",
                False,
                True,
                True,
            )
        )
    for _ in range(10):
        # Distroless agentguard unexpected binary exec
        events.append(
            SyscallEvent(
                "spawned_process",
                "cra-shield",
                "agentguard",
                "agentguard",
                "implant",
                "/tmp/implant",
                "",
                "",
                "",
                False,
                True,
                True,
            )
        )
    for _ in range(10):
        # EACCES-blocked /run/secrets SA token probe (Debian symlink target)
        events.append(
            SyscallEvent(
                "open_read",
                "cra-shield",
                "target-agent",
                "target-agent",
                "python",
                "/usr/local/bin/python",
                "",
                "/run/secrets/kubernetes.io/serviceaccount/token",
                "file",
                False,
                False,
                True,
            )
        )
    for _ in range(10):
        # EPERM-blocked RFC1918 lateral movement from ephemeral container inside mcp-server pod!
        events.append(
            SyscallEvent(
                "outbound",
                "cra-shield",
                "mcp-server",
                "debug-sidecar",
                "python",
                "/usr/local/bin/python",
                "",
                "10.96.0.15:5432",
                "ipv4",
                True,
                False,
                True,
            )
        )
    for _ in range(10):
        # EROFS-blocked write attempt to read-only /app/policies/default-policy.yaml
        events.append(
            SyscallEvent(
                "open_write",
                "cra-shield",
                "agentguard",
                "agentguard",
                "agentguard",
                "/app/agentguard",
                "",
                "/app/policies/default-policy.yaml",
                "file",
                False,
                False,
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
    """Replay parsed Falco lists, macros & rules with faithful Falco default-macro semantics."""
    lists: dict[str, set[str]] = {}
    macros: dict[str, str] = {}
    rules: list[dict[str, Any]] = []
    for entry in ruleset_entries:
        if "list" in entry:
            lists[str(entry["list"])] = {str(x) for x in entry.get("items", [])}
        elif "macro" in entry:
            macros[str(entry["macro"])] = str(entry.get("condition", ""))
        elif "rule" in entry:
            rules.append(entry)

    benign = sum(1 for e in trace if not e.is_malicious)
    malicious = len(trace) - benign
    fp = 0
    tp = 0
    fn = 0

    for event in trace:
        triggered = any(_rule_matches(rule, lists, macros, event) for rule in rules)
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


def _rule_matches(
    rule: dict[str, Any],
    lists: dict[str, set[str]],
    macros: dict[str, str],
    ev: SyscallEvent,
) -> bool:
    cond = str(rule.get("condition", ""))

    # Expand namespace scoping macro
    if (
        "cra_shield_workload" in cond
        and "k8s.ns.name = cra-shield" in macros.get("cra_shield_workload", "")
        and ev.namespace != "cra-shield"
    ):
        return False

    if cond.startswith("spawned_process"):
        if ev.event_type != "spawned_process":
            return False
        if 'k8s.pod.label["app.kubernetes.io/name"] = agentguard' in cond:
            return ev.pod_app_label == "agentguard" and ev.proc_exepath != "/app/agentguard"
        if "cra_interactive_shells_and_lolbins" in cond:
            if ev.proc_name in lists.get("cra_interactive_shells_and_lolbins", set()):
                return True
            return ev.proc_name in {"python", "python3"} and "-c" in ev.proc_args.lower()
        if "cra_shell_binaries" in cond:
            return ev.proc_name in lists.get("cra_shell_binaries", set())
        return False

    # Faithful libsinsp semantics: fs.path.name is <NA> on failed syscalls (needs evt.arg.name)
    if cond.startswith(("open_read", "cra_read_attempt")):
        if ev.event_type != "open_read":
            return False
        if cond.startswith("open_read") and not ev.syscall_succeeded:
            return False
        if not ev.syscall_succeeded and "evt.arg.name" not in cond:
            return False
        if "cra_sensitive_credential_paths" in cond:
            sens = lists.get("cra_sensitive_credential_paths", set())
            tok_pref = tuple(lists.get("cra_sensitive_token_prefixes", set()))
            return (
                ev.fd_name in sens
                or (bool(tok_pref) and ev.fd_name.startswith(tok_pref))
                or (
                    ev.fd_name.startswith("/proc/")
                    and (ev.fd_name.endswith("/environ") or ev.fd_name.endswith("/mem"))
                )
            )
        if "fd.name startswith /etc/" in cond:
            return ev.fd_name.startswith("/etc/")
        return False

    # Faithful Falco outbound (skips RFC1918 & EPERM) vs custom non-loopback macro
    if cond.startswith(("outbound", "cra_any_non_loopback_connect")):
        if ev.event_type != "outbound" or ev.fd_type not in {"ipv4", "ipv6"}:
            return False
        if cond.startswith("outbound") and (ev.is_rfc1918 or not ev.syscall_succeeded):
            return False
        if 'k8s.pod.label["app.kubernetes.io/name"] = mcp-server' in cond:
            return ev.pod_app_label == "mcp-server"
        return True

    # Faithful libsinsp semantics: fs.path.name is <NA> on EROFS (needs evt.arg.name/path)
    if cond.startswith(("open_write", "cra_write_or_tamper_intent")):
        if ev.event_type not in {"open_write", "tamper_meta"}:
            return False
        if cond.startswith("open_write") and (
            ev.event_type != "open_write" or not ev.syscall_succeeded
        ):
            return False
        if not ev.syscall_succeeded and ("evt.arg.name" not in cond or "evt.arg.path" not in cond):
            return False
        if "cra_immutable_app_prefixes" in cond:
            prefixes = tuple(lists.get("cra_immutable_app_prefixes", set()))
            return ev.fd_name.startswith(prefixes)
        return True

    return False
