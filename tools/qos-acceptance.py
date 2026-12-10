#!/usr/bin/env python3
"""Offline acceptance CLI: trace analysis, envelope reconciliation, comparison.

Live operations are explicit subcommands that require a JSON specification;
the tool never connects to a core network by itself.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tools.qos_acceptance import compare, envelope, trace, traffic
from tools.qos_acceptance.subscriber import PolicySpec, SubscriberPolicy


def _emit(payload: dict, path: str | None) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True)
    if path:
        Path(path).write_text(text + "\n")
    print(text)


def cmd_analyze(args) -> int:
    decisions = trace.parse_file(args.trace)
    if not decisions:
        print("no QOSDEC decisions found", file=sys.stderr)
        return 2
    _emit(trace.summarize(decisions), args.json)
    return 0


def cmd_reconcile(args) -> int:
    decisions = trace.parse_file(args.trace)
    if not decisions:
        print("no QOSDEC decisions found", file=sys.stderr)
        return 2
    if args.burst or args.initial:
        if not (args.burst and args.initial is not None):
            print("--burst and --initial must be given together", file=sys.stderr)
            return 2
        policy = envelope.Policy(args.rate, args.burst, args.initial)
    else:
        policy = envelope.Policy.one_second(args.rate, args.max_packet_bytes)
    mapped = [envelope.Decision(d.now_us, d.nbytes, d.admitted, d.credit_before,
                                d.credit_after_refill, d.credit_after) for d in decisions]
    result = envelope.reconcile(mapped, args.delivered_bytes, policy)
    _emit(result, args.json)
    return 0 if result["within_envelope"] else 1


def cmd_compare(args) -> int:
    spec = json.loads(Path(args.spec).read_text())
    result = compare.comparison_table(spec["pairs"])
    _emit(result, args.json)
    return 0 if all(item["matched"] for item in result.values()) else 1


def cmd_plan(args) -> int:
    plan = traffic.TrafficPlan(args.payload_bytes, args.interval_ms, args.packets, args.ceiling_bytes)
    _emit({"payload_bytes": plan.payload_bytes, "interval_ms": plan.interval_ms,
           "packets": plan.packets, "offered_bytes": plan.offered_bytes,
           "duration_ms": plan.duration_ms, "ceiling_bytes": plan.ceiling_bytes}, args.json)
    return 0


def _load_spec(path: str) -> PolicySpec:
    data = json.loads(Path(path).read_text())
    return PolicySpec(imsi=data["imsi"], session=data["session"], ue_bps=data["ue_bps"],
                      session_bps=data["session_bps"], rules=data.get("rules", []))


def cmd_policy_apply(args) -> int:
    policy = SubscriberPolicy(_load_spec(args.spec))
    _emit(policy.apply(Path(args.backup), expect_ue_bps=args.expect_ue_bps,
                       expect_session_bps=args.expect_session_bps), args.json)
    return 0


def cmd_policy_restore(args) -> int:
    policy = SubscriberPolicy(_load_spec(args.spec))
    _emit(policy.restore(Path(args.backup)), args.json)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("analyze-trace")
    p.add_argument("trace")
    p.add_argument("--json")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("reconcile")
    p.add_argument("trace")
    p.add_argument("--delivered-bytes", type=int, required=True)
    p.add_argument("--rate", type=int, required=True, help="bit/s of the enforced bucket")
    p.add_argument("--max-packet-bytes", type=int, default=0)
    p.add_argument("--burst", type=int)
    p.add_argument("--initial", type=int)
    p.add_argument("--json")
    p.set_defaults(func=cmd_reconcile)

    p = sub.add_parser("compare")
    p.add_argument("spec")
    p.add_argument("--json")
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("plan")
    p.add_argument("--payload-bytes", type=int, required=True)
    p.add_argument("--interval-ms", type=int, required=True)
    p.add_argument("--packets", type=int, required=True)
    p.add_argument("--ceiling-bytes", type=int, required=True)
    p.add_argument("--json")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("policy-apply")
    p.add_argument("--spec", required=True)
    p.add_argument("--backup", required=True)
    p.add_argument("--expect-ue-bps", type=int)
    p.add_argument("--expect-session-bps", type=int)
    p.add_argument("--json")
    p.set_defaults(func=cmd_policy_apply)

    p = sub.add_parser("policy-restore")
    p.add_argument("--spec", required=True)
    p.add_argument("--backup", required=True)
    p.add_argument("--json")
    p.set_defaults(func=cmd_policy_restore)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
