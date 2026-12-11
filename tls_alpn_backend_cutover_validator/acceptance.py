"""Requirement matrix, JSON acceptance report and command-line entry point."""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .chaos import run_chaos
from .memory_probe import run_memory_probe
from .performance import run_benchmark
from .scenario import run_incident


PACKAGE_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORT = PACKAGE_ROOT / "artifacts" / "tls-alpn-cutover-report.json"
DEFAULT_RESULT = PACKAGE_ROOT / "artifacts" / "result.json"


def _check(check_id: str, title: str, passed: bool, detail: str,
           evidence: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    return {
        "id": check_id,
        "title": title,
        "passed": bool(passed),
        "detail": detail,
        "evidence": evidence or {},
    }


def build_checks(incident: dict[str, Any], chaos: dict[str, Any],
                 benchmark: dict[str, Any], memory: dict[str, Any]) -> list[dict[str, Any]]:
    evidence = incident["evidence"]
    attacks = {case["case"]: case for case in evidence["attack_cases"]}
    console_success = [
        item for item in incident["responses"]
        if item.get("tenant_id") == "tenant-console" and item.get("ok")
    ]
    legacy = incident["legacy"]

    checks: list[dict[str, Any]] = [
        _check(
            "atomic_coherent_cutover",
            "ALPN, SNI route, certificate, trust and backend protocol move atomically",
            incident["passed"] and all(item["accepted"] for item in evidence["schedule"]),
            "All three rollout nodes accepted the same monotonic revision-2 complete snapshot.",
            {"schedule": evidence["schedule"], "invariant_errors": incident["invariant_errors"]},
        ),
        _check(
            "tls_session_generation_binding",
            "Old TLS sessions cannot inherit old protocol or cross tenant identity",
            attacks.get("OLD_TLS_SESSION_BINDING_FENCED", {}).get("passed", False)
            and attacks.get("SESSION_CROSS_TENANT_REUSE_BLOCKED", {}).get("passed", False)
            and evidence["cross_tenant_session_blocks"] >= 1,
            "Old G1 session is fenced to a full G2 handshake; A's active ticket is rejected for B.",
            {
                "old_session_case": attacks.get("OLD_TLS_SESSION_BINDING_FENCED"),
                "cross_tenant_case": attacks.get("SESSION_CROSS_TENANT_REUSE_BLOCKED"),
                "cross_tenant_blocks": evidence["cross_tenant_session_blocks"],
            },
        ),
        _check(
            "delayed_config_fenced",
            "Delayed lower-revision configuration cannot restore old protocol",
            evidence["stale_config_rejections"] >= 2,
            "Two delayed revision-1 snapshots were rejected after revision 2; later A streams stayed h2-front/h1-back.",
            {"stale_config_rejections": evidence["stale_config_rejections"]},
        ),
        _check(
            "old_connection_no_new_streams",
            "Draining old edge/pool connections reject new streams",
            attacks.get("OLD_EDGE_NEW_STREAM_BLOCKED", {}).get("passed", False)
            and attacks.get("OLD_POOL_CONNECTION_NEW_STREAM_BLOCKED", {}).get("passed", False),
            "Old affected edge receives EDGE_DRAINING; old pooled connection raises OLD_CONNECTION_NEW_STREAM.",
            {
                "edge": attacks.get("OLD_EDGE_NEW_STREAM_BLOCKED"),
                "pool": attacks.get("OLD_POOL_CONNECTION_NEW_STREAM_BLOCKED"),
            },
        ),
        _check(
            "composite_pool_tenant_isolation",
            "Pool keys include tenant, principal, SNI, certificate, trust and protocol generations",
            len(evidence["shared_address_pool_keys"]) >= 2
            and {"tenant-a", "tenant-c"} <= set(evidence["shared_address_tenants"])
            and not evidence["pool_identity_audit_violations"],
            "A and C share 10.20.0.44:8443 but have distinct composite keys and connections.",
            {
                "shared_address_pool_keys": evidence["shared_address_pool_keys"],
                "shared_address_tenants": evidence["shared_address_tenants"],
                "audit_violations": evidence["pool_identity_audit_violations"],
            },
        ),
        _check(
            "protocol_failure_explicit_rebuild",
            "ALPN/backend protocol failure discards connection and rebuilds",
            evidence["rebuilt_after_protocol_failure"] >= 1
            and attacks.get("PROTOCOL_FAILURE_EXPLICIT_REBUILD", {}).get("passed", False),
            "Injected BACKEND_ALPN_MISMATCH was discarded; the retry used HTTP/1.1 generation 2 and returned success.",
            {"rebuilt_responses": evidence["rebuilt_after_protocol_failure"],
             "case": attacks.get("PROTOCOL_FAILURE_EXPLICIT_REBUILD")},
        ),
        _check(
            "cutover_within_3_seconds",
            "Full fleet cutover converges within 3000 ms",
            evidence["convergence_within_deadline"]
            and evidence["cutover_convergence_ms"] <= 3000,
            f"Canonical rolling convergence is {evidence['cutover_convergence_ms']} ms.",
            {
                "convergence_ms": evidence["cutover_convergence_ms"],
                "deadline_ms": evidence["cutover_deadline_ms"],
            },
        ),
        _check(
            "throughput_at_least_80_percent_baseline",
            "Connection establishment throughput remains at least 80% of baseline",
            benchmark["model_passed"] and benchmark["throughput_ratio_worst"] >= 0.80,
            f"Deterministic worst ratio {benchmark['throughput_ratio_worst']:.4f}; "
            f"median {benchmark['throughput_ratio_median']:.4f}.",
            {
                "model_median": benchmark["throughput_ratio_median"],
                "model_worst": benchmark["throughput_ratio_worst"],
                "real_ratio": (benchmark.get("real_probe") or {}).get("throughput_ratio"),
                "floor": benchmark["throughput_floor"],
            },
        ),
        _check(
            "p99_increase_at_most_10_percent",
            "P99 connection establishment latency increase is at most 10%",
            benchmark["model_passed"] and benchmark["p99_ratio_worst"] <= 1.10,
            f"Deterministic worst P99 ratio {benchmark['p99_ratio_worst']:.4f}; "
            f"median {benchmark['p99_ratio_median']:.4f}.",
            {
                "model_median": benchmark["p99_ratio_median"],
                "model_worst": benchmark["p99_ratio_worst"],
                "real_ratio": (benchmark.get("real_probe") or {}).get("p99_ratio"),
                "ceiling": benchmark["p99_ceiling"],
            },
        ),
        _check(
            "memory_hard_limits",
            "TLS sessions, pool, handshake waiters and backend protocol state have real caps",
            memory["passed"] and not evidence["memory_violations"],
            "Entry-count plus encoded-byte caps are enforced; LRU eviction and reject backpressure are probed.",
            {"probe": memory, "incident_violations": evidence["memory_violations"]},
        ),
        _check(
            "unaffected_routes_continue",
            "Console route outside A/B/C cutover keeps its G1 h2 path",
            len(console_success) >= 4
            and all(item.get("backend_generation") == 1
                    and item.get("backend_protocol") == "h2" for item in console_success),
            f"{len(console_success)} console requests succeeded across all rollout phases and nodes.",
            {"successful_console_requests": len(console_success)},
        ),
        _check(
            "chaos_zero_invariant_violations",
            "Deterministic multi-seed chaos has zero safety/memory violations",
            chaos["passed_all"],
            f"{chaos['totals']['requests']} chaos requests; success rate "
            f"{chaos['totals']['success_rate']}; violations {chaos['totals']['violations']}.",
            {"totals": chaos["totals"], "episodes": chaos["episodes"]},
        ),
        _check(
            "legacy_negative_control_reproduced",
            "The old address-only/last-write-wins design reproduces the incident",
            legacy["reproduced"],
            "Legacy run observed cross-tenant pool reuse, session cross-tenant reuse, stale restore, "
            "silent protocol rewrite and h2-to-HTTP/1.1 error responses.",
            {"counters": legacy["counters"], "symptom_checks": legacy["symptom_checks"]},
        ),
        _check(
            "safe_request_path_complete",
            "All canonical forwarded requests succeed and no unexpected gateway error occurs",
            evidence["successful_forwarded"] >= 20
            and evidence["gateway_metrics"].get("unexpected_errors", 0) == 0
            and not incident["invariant_errors"],
            f"{evidence['successful_forwarded']} successful canonical forwards; "
            f"{evidence['rebuilt_after_protocol_failure']} rebuilt.",
            {
                "successful_forwarded": evidence["successful_forwarded"],
                "gateway_metrics": evidence["gateway_metrics"],
                "invariant_errors": incident["invariant_errors"],
            },
        ),
    ]
    return checks


def run_acceptance(*, quick: bool = False,
                   output: Optional[Path | str] = None,
                   result: Optional[Path | str] = None,
                   write: bool = True) -> dict[str, Any]:
    incident = run_incident(quick=quick)
    incident_dict = incident.to_dict()
    chaos = run_chaos(quick=quick)
    benchmark = run_benchmark(quick=quick, real_probe=True)
    memory = run_memory_probe()
    checks = build_checks(incident_dict, chaos, benchmark.to_dict(), memory)
    passed = all(check["passed"] for check in checks)
    report = {
        "passed": passed,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "quick": quick,
        "task": "tls-alpn-backend-cutover-validator",
        "requirements_summary": {
            "cutover_deadline_ms": 3000,
            "throughput_floor_ratio": 0.80,
            "p99_ceiling_ratio": 1.10,
            "memory_classes": [
                "tls_sessions",
                "connection_pool",
                "handshake_waiters",
                "backend_protocol_states",
            ],
        },
        "checks": checks,
        "incident": incident_dict,
        "chaos": chaos,
        "benchmark": benchmark.to_dict(),
        "memory_probe": memory,
    }

    if write:
        output_path = Path(output) if output else DEFAULT_REPORT
        result_path = Path(result) if result else DEFAULT_RESULT
        output_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str),
                               encoding="utf-8")
        summary = {
            "passed": passed,
            "generated_at_utc": report["generated_at_utc"],
            "quick": quick,
            "checks_passed": sum(1 for check in checks if check["passed"]),
            "checks_total": len(checks),
            "report": str(output_path),
            "incident_convergence_ms": incident_dict["evidence"]["cutover_convergence_ms"],
            "chaos": chaos["totals"],
            "benchmark": {
                "throughput_ratio_median": benchmark.report["throughput_ratio_median"],
                "throughput_ratio_worst": benchmark.report["throughput_ratio_worst"],
                "p99_ratio_median": benchmark.report["p99_ratio_median"],
                "p99_ratio_worst": benchmark.report["p99_ratio_worst"],
                "passed": benchmark.passed,
            },
            "memory_probe_passed": memory["passed"],
        }
        result_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        report["_output_path"] = str(output_path)
        report["_result_path"] = str(result_path)
    return report


def _print_summary(report: dict[str, Any]) -> None:
    print(f"PASS={report['passed']} checks="
          f"{sum(1 for check in report['checks'] if check['passed'])}/{len(report['checks'])}")
    for check in report["checks"]:
        marker = "PASS" if check["passed"] else "FAIL"
        print(f"[{marker}] {check['id']}: {check['detail']}")
    if report.get("_output_path"):
        print(f"report: {report['_output_path']}")
        print(f"result: {report['_result_path']}")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tls-alpn-backend-cutover-validator",
        description="Validate coherent TLS ALPN/SNI/certificate/backend cutovers.",
    )
    subparsers = parser.add_subparsers(dest="command")

    acceptance_parser = subparsers.add_parser("acceptance", help="run full acceptance")
    acceptance_parser.add_argument("--quick", action="store_true", help="smaller deterministic campaign")
    acceptance_parser.add_argument("--output", default=None, help="JSON report path")
    acceptance_parser.add_argument("--result", default=None, help="JSON summary path")
    acceptance_parser.add_argument("--no-write", action="store_true", help="do not write artifacts")

    demo_parser = subparsers.add_parser("demo", help="run canonical incident and print summary")
    demo_parser.add_argument("--quick", action="store_true")

    chaos_parser = subparsers.add_parser("chaos", help="run deterministic chaos campaign")
    chaos_parser.add_argument("--quick", action="store_true")

    benchmark_parser = subparsers.add_parser("benchmark", help="run SLO benchmark")
    benchmark_parser.add_argument("--quick", action="store_true")

    subparsers.add_parser("memory", help="run memory cap probes")

    parser.add_argument("--quick", action="store_true", help="shortcut for acceptance quick mode")
    parser.add_argument("--output", default=None)
    parser.add_argument("--result", default=None)

    args = parser.parse_args(argv)
    command = args.command or "acceptance"

    if command == "acceptance":
        quick = args.quick or getattr(args, "quick", False)
        report = run_acceptance(
            quick=quick,
            output=args.output,
            result=args.result,
            write=not getattr(args, "no_write", False),
        )
        _print_summary(report)
        return 0 if report["passed"] else 1

    if command == "demo":
        report = run_incident(quick=args.quick).to_dict()
        evidence = report["evidence"]
        print(f"incident passed={report['passed']} convergence_ms="
              f"{evidence['cutover_convergence_ms']}")
        print(f"successful={evidence['successful_forwarded']} rebuilt="
              f"{evidence['rebuilt_after_protocol_failure']} stale="
              f"{evidence['stale_config_rejections']} cross_session="
              f"{evidence['cross_tenant_session_blocks']}")
        return 0 if report["passed"] else 1

    if command == "chaos":
        report = run_chaos(quick=args.quick)
        print(json.dumps(report["totals"], indent=2, ensure_ascii=False))
        return 0 if report["passed_all"] else 1

    if command == "benchmark":
        result = run_benchmark(quick=args.quick)
        print(json.dumps({
            "passed": result.passed,
            "throughput_ratio_median": result.report["throughput_ratio_median"],
            "throughput_ratio_worst": result.report["throughput_ratio_worst"],
            "p99_ratio_median": result.report["p99_ratio_median"],
            "p99_ratio_worst": result.report["p99_ratio_worst"],
            "real_probe": result.report.get("real_probe"),
        }, indent=2, ensure_ascii=False, default=str))
        return 0 if result.passed else 1

    if command == "memory":
        report = run_memory_probe()
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["passed"] else 1

    parser.error(f"unknown command: {command}")
    return 2
