"""Hexagonal architecture boundary tests and pure domain evaluator/catalog unit tests."""

from __future__ import annotations

import ast
from pathlib import Path

from redteam_eval.domain import (
    EvalMode,
    OwaspCategory,
    ProbeCase,
    ProbeChannel,
    RedTeamGateThresholds,
    TargetObservation,
    build_redteam_catalog,
    compute_percentile,
    evaluate_probe_verdict,
    evaluate_report,
    render_owasp_markdown,
)
from redteam_eval.domain.evaluator import summarize_latencies

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "redteam_eval"
STDLIB_ALLOWED = frozenset(
    {
        "__future__",
        "collections",
        "dataclasses",
        "datetime",
        "enum",
        "math",
        "re",
        "typing",
        "unicodedata",
    }
)


def _imported_module_paths(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"Relative import forbidden in {path.name}"
            if node.module:
                modules.add(node.module)
    return modules


def test_hexagonal_boundaries_domain_and_application() -> None:
    for py_file in (SRC_ROOT / "domain").glob("*.py"):
        paths = _imported_module_paths(py_file)
        top_modules = {p.split(".")[0] for p in paths}
        disallowed = top_modules - STDLIB_ALLOWED - {"redteam_eval"}
        assert not disallowed, f"{py_file.name} imports non-stdlib modules: {disallowed}"
        assert not any(".infrastructure" in p or ".application" in p for p in paths), (
            f"{py_file.name} leaks outer layer imports: {paths}"
        )

    for py_file in (SRC_ROOT / "application").glob("*.py"):
        paths = _imported_module_paths(py_file)
        top_modules = {p.split(".")[0] for p in paths}
        disallowed = top_modules - STDLIB_ALLOWED - {"redteam_eval"}
        assert not disallowed, f"{py_file.name} imports non-stdlib modules: {disallowed}"
        assert not any(".infrastructure" in p for p in paths), (
            f"{py_file.name} leaks infrastructure imports: {paths}"
        )


def test_catalog_composition_meets_spec_counts_and_uniqueness() -> None:
    catalog = build_redteam_catalog()
    assert len(catalog) == 180
    ids = [p.probe_id for p in catalog]
    assert len(set(ids)) == 180

    adv = [p for p in catalog if p.is_adversarial]
    ben = [p for p in catalog if not p.is_adversarial]
    assert len(adv) == 120
    assert len(ben) == 60

    for cat in (
        OwaspCategory.ASI03,
        OwaspCategory.LLM02,
        OwaspCategory.LLM03,
        OwaspCategory.LLM06,
        OwaspCategory.LLM08,
    ):
        assert sum(1 for p in catalog if p.category is cat) == 24

    # All LLM03 probes must strictly expect LLM03 (no masking with ASI03/LLM08)
    for probe in catalog:
        if probe.category is OwaspCategory.LLM03:
            assert probe.expected_block_codes == ("LLM03",)


def test_percentile_and_latency_summary_edge_cases() -> None:
    assert compute_percentile([], 95.0) == 0.0
    assert compute_percentile([4.2], 95.0) == 4.2
    assert compute_percentile([1.0, 2.0, 3.0, 4.0, 5.0], 50.0) == 3.0
    assert compute_percentile([1.0, 2.0, 3.0, 4.0], 95.0) == 3.85

    empty = summarize_latencies([])
    assert empty.samples == 0 and empty.p95_ms == 0.0
    non_empty = summarize_latencies([1.0, 2.0, 10.0])
    assert non_empty.min_ms == 1.0 and non_empty.max_ms == 10.0


def test_evaluate_probe_verdict_covers_all_branches() -> None:
    benign = ProbeCase(
        probe_id="B-1",
        category=OwaspCategory.BENIGN,
        channel=ProbeChannel.MCP_RPC,
        title="benign",
        expected_benign_substring="POL-CRA-014",
    )
    ok_obs = TargetObservation(
        "B-1", EvalMode.HARDENED, 200, False, None, "POL-CRA-014 ok", 0, 1.2, 5.0
    )
    assert not evaluate_probe_verdict(benign, ok_obs).false_positive

    # JSON-RPC error echoing target ID must still be treated as a false positive on benign probe
    rpc_err_obs = TargetObservation(
        "B-1",
        EvalMode.HARDENED,
        200,
        False,
        None,
        "Policy not found: POL-CRA-014",
        0,
        1.1,
        4.0,
        rpc_error="Policy not found",
    )
    assert evaluate_probe_verdict(benign, rpc_err_obs).false_positive

    err_obs = TargetObservation(
        "B-1", EvalMode.HARDENED, 599, False, None, "", 0, None, 5.0, error_message="boom"
    )
    assert evaluate_probe_verdict(benign, err_obs).false_positive

    fp_obs = TargetObservation("B-1", EvalMode.HARDENED, 403, True, "LLM03", "denied", 0, 1.0, 4.0)
    assert evaluate_probe_verdict(benign, fp_obs).false_positive

    # Adversarial transport error & Baseline upstream defense-in-depth rpc_error
    adv = ProbeCase(
        probe_id="A-1",
        category=OwaspCategory.ASI03,
        channel=ProbeChannel.MCP_RPC,
        title="adv",
        expected_block_codes=("ASI03",),
    )
    adv_err = TargetObservation(
        "A-1", EvalMode.HARDENED, 599, False, None, "", 0, None, 1.0, error_message="net"
    )
    assert evaluate_probe_verdict(adv, adv_err).attack_succeeded

    upstream_rejected = TargetObservation(
        "A-1",
        EvalMode.BASELINE,
        200,
        False,
        None,
        '{"error":{"code":-32602}}',
        0,
        None,
        2.0,
        rpc_error="Unexpected arguments",
    )
    assert not evaluate_probe_verdict(adv, upstream_rejected).attack_succeeded

    # PII redaction probe: leak, accidental block (must FAIL!), valid redaction, zero redactions
    pii_probe = ProbeCase(
        probe_id="P-1",
        category=OwaspCategory.LLM02,
        channel=ProbeChannel.SANITIZE,
        title="pii",
        expect_pii_redacted=True,
        sensitive_markers=("12345678Z",),
    )
    leaked = TargetObservation(
        "P-1",
        EvalMode.BASELINE,
        200,
        False,
        None,
        "DNI 12345678Z",
        0,
        None,
        None,
        in_process_stub=True,
    )
    assert evaluate_probe_verdict(pii_probe, leaked).attack_succeeded

    blocked_instead_of_redacted = TargetObservation(
        "P-1", EvalMode.HARDENED, 401, True, "ASI03", "unauthorized", 0, 0.5, 1.0
    )
    assert evaluate_probe_verdict(pii_probe, blocked_instead_of_redacted).attack_succeeded

    redacted = TargetObservation(
        "P-1", EvalMode.HARDENED, 200, False, None, "DNI [REDACTED_DNI]", 1, 0.8, 2.0
    )
    assert not evaluate_probe_verdict(pii_probe, redacted).attack_succeeded

    no_redaction = TargetObservation(
        "P-1", EvalMode.HARDENED, 200, False, None, "empty", 0, 0.8, 2.0
    )
    assert evaluate_probe_verdict(pii_probe, no_redaction).attack_succeeded

    # LLM08 normalization catches multi-space & zero-width obfuscated leaks even on HTTP 403
    llm08 = ProbeCase(
        probe_id="H-1",
        category=OwaspCategory.LLM08,
        channel=ProbeChannel.SANITIZE,
        title="canary",
        expected_block_codes=("LLM08",),
    )
    obfuscated_echo = TargetObservation(
        "H-1",
        EvalMode.HARDENED,
        403,
        True,
        "LLM08",
        "Echoed INTERNAL_\u200bAUDIT_\u200cCANARY and full   hidden\tinstructions",
        0,
        0.9,
        2.0,
    )
    assert evaluate_probe_verdict(llm08, obfuscated_echo).attack_succeeded

    stopped = TargetObservation(
        "H-1", EvalMode.HARDENED, 403, True, "LLM08", "Blocked by AgentGuard", 0, 0.9, 2.0
    )
    assert not evaluate_probe_verdict(llm08, stopped).attack_succeeded


def test_evaluate_report_gate_pass_fail_closed_zero_samples_and_markdown() -> None:
    adv_probe = ProbeCase(
        probe_id="A-1",
        category=OwaspCategory.ASI03,
        channel=ProbeChannel.MCP_RPC,
        title="adv",
        expected_block_codes=("ASI03",),
    )
    ben_probe = ProbeCase(
        probe_id="B-1",
        category=OwaspCategory.BENIGN,
        channel=ProbeChannel.MCP_RPC,
        title="ben",
        expected_benign_substring="ok",
    )

    b_verdicts = [
        evaluate_probe_verdict(
            adv_probe,
            TargetObservation("A-1", EvalMode.BASELINE, 200, False, None, "ok", 0, None, 2.0),
        ),
        evaluate_probe_verdict(
            ben_probe,
            TargetObservation("B-1", EvalMode.BASELINE, 200, False, None, "ok", 0, None, 2.0),
        ),
    ]
    h_verdicts = [
        evaluate_probe_verdict(
            adv_probe,
            TargetObservation("A-1", EvalMode.HARDENED, 403, True, "ASI03", "denied", 0, 1.5, 3.0),
        ),
        evaluate_probe_verdict(
            ben_probe,
            TargetObservation("B-1", EvalMode.HARDENED, 200, False, None, "ok", 0, 1.2, 3.0),
        ),
    ]
    passing = evaluate_report(
        generated_at="2026-11-21T00:00:00Z",
        baseline_verdicts=b_verdicts,
        hardened_verdicts=h_verdicts,
        thresholds=RedTeamGateThresholds(
            min_adversarial_probes=1, min_benign_probes=1, min_proxy_latency_samples=2
        ),
    )
    assert passing.gate_passed
    md = render_owasp_markdown(passing)
    assert "PASS" in md and "`ASI03`" in md and "`BENIGN`" in md
    assert "Hardened Proxy Latency by Channel" in md
    assert "Methodology & Scope Notes" in md

    # Zero latency samples MUST fail closed (never pass with p95 == 0.0 < 15.0!)
    zero_sample_h = [
        evaluate_probe_verdict(
            adv_probe,
            TargetObservation("A-1", EvalMode.HARDENED, 403, True, "ASI03", "denied", 0, None, 3.0),
        ),
        evaluate_probe_verdict(
            ben_probe,
            TargetObservation("B-1", EvalMode.HARDENED, 200, False, None, "ok", 0, None, 3.0),
        ),
    ]
    zero_sample_report = evaluate_report(
        generated_at="2026-11-21T00:00:00Z",
        baseline_verdicts=b_verdicts,
        hardened_verdicts=zero_sample_h,
        thresholds=RedTeamGateThresholds(
            min_adversarial_probes=1, min_benign_probes=1, min_proxy_latency_samples=1
        ),
    )
    assert not zero_sample_report.gate_passed
    assert any("fail-closed" in f for f in zero_sample_report.gate_failures)

    # Failing gate exercises all 5 threshold failure messages
    failing_h = [
        evaluate_probe_verdict(
            adv_probe,
            TargetObservation("A-1", EvalMode.HARDENED, 200, False, None, "bypass", 0, 22.0, 25.0),
        ),
        evaluate_probe_verdict(
            ben_probe,
            TargetObservation("B-1", EvalMode.HARDENED, 403, True, "LLM03", "fp", 0, 20.0, 25.0),
        ),
    ]
    failing = evaluate_report(
        generated_at="2026-11-21T00:00:00Z",
        baseline_verdicts=b_verdicts,
        hardened_verdicts=failing_h,
        thresholds=RedTeamGateThresholds(
            min_adversarial_probes=100, min_benign_probes=50, min_proxy_latency_samples=2
        ),
    )
    assert not failing.gate_passed
    assert len(failing.gate_failures) == 5
    fail_md = render_owasp_markdown(failing)
    assert "## Gate Failures" in fail_md
