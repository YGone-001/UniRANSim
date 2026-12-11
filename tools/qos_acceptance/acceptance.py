"""Strict acceptance evidence model.

The low-level ``envelope`` module answers one mathematical question: did the
delivered bytes stay under a token-bucket ceiling? That is not the same as
"the scenario passed". This module separates the required judgements:

- ENVELOPE_COMPLIANCE: independent delivered bytes <= this run's envelope
- DECISION_REPLAY_MATCH: every recorded admission is reproduced from the
  recorded policy, initial credit and timestamps
- PACKET_ACCOUNTING_RECONCILIATION: offered = admitted + rejected and the
  receiver does not exceed what the limiter admitted
- INDEPENDENT_DELIVERY_RECONCILIATION: receiver evidence is distinct from the
  enforcer's own accounting and covers the offered flow
- CLASSIFICATION_VERIFICATION: the observed bearer/QFI/TEID/PSI is the expected
  owner for that flow
- SCENARIO_ACCEPTANCE: every required judgement above passed for every bucket

Missing evidence is INSUFFICIENT; contradictory evidence is FAILED. Only an
explicitly required, fully passing conjunction yields ACCEPTED. Units are never
compared across application payload, inner IP and GTP-U outer bytes unless an
explicit per-packet overhead conversion is declared.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import envelope

LEVELS = (
    "ENVELOPE_COMPLIANCE",
    "DECISION_REPLAY_MATCH",
    "PACKET_ACCOUNTING_RECONCILIATION",
    "INDEPENDENT_DELIVERY_RECONCILIATION",
    "CLASSIFICATION_VERIFICATION",
)
ACCEPTED = "ACCEPTED"
FAILED = "FAILED"
INSUFFICIENT = "INSUFFICIENT"

UNITS = ("application_payload", "inner_ip", "gtp_outer")
UNIT_OVERHEAD = {
    # (from, to): bytes added per packet; callers must pass explicitly unless
    # the pair has an unambiguous IPv4/UDP default.
    ("application_payload", "inner_ip"): 28,
    ("inner_ip", "gtp_outer"): 36,
}


@dataclass(frozen=True)
class PacketBytes:
    packets: int
    bytes: int
    unit: str

    def __post_init__(self):
        if self.unit not in UNITS:
            raise ValueError(f"unknown byte unit {self.unit}")
        if self.packets < 0 or self.bytes < 0:
            raise ValueError("packet/byte counts must be non-negative")


@dataclass
class DecisionRecord:
    now_us: int
    nbytes: int
    admitted: bool
    identity: str
    credit_before: int | None = None
    credit_after_refill: int | None = None
    credit_after: int | None = None
    rate_bps: int | None = None
    burst_bytes: int | None = None


@dataclass
class BucketEvidence:
    """One limiter series, already isolated by identity and window."""

    identity: str
    direction: str
    window_start_us: int
    window_end_us: int
    policy: envelope.Policy
    decisions: list[DecisionRecord]
    offered: PacketBytes
    receiver: PacketBytes | None = None
    receiver_source: str = ""
    receiver_tag: str = ""
    classification_expected: str = ""
    classification_observed: str = ""
    expect_full_delivery: bool = False
    unlimited: bool = False
    delivered_overhead_per_packet: int | None = None
    run_id: str = ""
    notes: list[str] = field(default_factory=list)


@dataclass
class LevelResult:
    status: str
    detail: str

    def as_dict(self) -> dict:
        return {"status": self.status, "detail": self.detail}


def _result(status: str, detail: str) -> LevelResult:
    return LevelResult(status, detail)


def _convert(pb: PacketBytes, target: str, overhead: int | None) -> tuple[PacketBytes | None, str]:
    if pb.unit == target:
        return pb, ""
    pair = (pb.unit, target)
    if overhead is not None and pair != ("application_payload", "inner_ip"):
        overhead = None
    if overhead is None:
        overhead = UNIT_OVERHEAD.get(pair)
    if overhead is None:
        reverse = (target, pb.unit)
        base = UNIT_OVERHEAD.get(reverse)
        if base is None:
            return None, f"no declared conversion {pb.unit}->{target}"
        if pb.bytes < pb.packets * base:
            return None, "converted bytes would be negative"
        return PacketBytes(pb.packets, pb.bytes - pb.packets * base, target), ""
    return PacketBytes(pb.packets, pb.bytes + pb.packets * overhead, target), ""


def _window_decisions(bucket: BucketEvidence) -> tuple[list[DecisionRecord], str]:
    if not bucket.decisions:
        return [], "no decisions"
    for d in bucket.decisions:
        if not (bucket.window_start_us <= d.now_us <= bucket.window_end_us):
            return [], "decision outside the declared run window"
        if d.identity != bucket.identity:
            return [], "decision identity does not match the bucket series"
    ordered = sorted(bucket.decisions, key=lambda d: d.now_us)
    if [d.now_us for d in ordered] != [d.now_us for d in bucket.decisions]:
        return [], "decision timestamps are not non-decreasing"
    return ordered, ""


def replay(bucket: BucketEvidence) -> LevelResult:
    decisions, error = _window_decisions(bucket)
    if error:
        return _result(FAILED, error)
    if any(d.credit_after_refill is None or d.credit_after is None for d in decisions):
        return _result(INSUFFICIENT, "recorded credit trajectory is missing")
    first = decisions[0]
    rates = {(d.rate_bps, d.burst_bytes) for d in decisions if d.rate_bps is not None or d.burst_bytes is not None}
    if len(rates) > 1:
        return _result(FAILED, "dynamic rate change without explicit policy segments")
    policy = bucket.policy
    if bucket.unlimited:
        for index, decision in enumerate(decisions):
            if not decision.admitted:
                return _result(FAILED, f"unlimited bucket rejected decision {index}")
        return _result(ACCEPTED, f"{len(decisions)} unlimited decisions")
    credit = first.credit_after_refill
    last = first.now_us
    if first.credit_before is not None and first.credit_before > credit:
        return _result(FAILED, "first decision refill exceeds credit")
    for index, decision in enumerate(decisions):
        if index:
            gained = (decision.now_us - last) * policy.rate_bps
            if policy.rate_bps and policy.burst_bytes:
                credit = min(policy.capacity, credit + gained)
            if credit != decision.credit_after_refill:
                return _result(FAILED, f"refill mismatch at decision {index}")
            last = decision.now_us
        allowed = credit >= decision.nbytes * envelope.BITS_US_PER_BYTE
        if allowed != decision.admitted:
            return _result(FAILED, f"admission mismatch at decision {index}")
        after = credit - decision.nbytes * envelope.BITS_US_PER_BYTE if allowed else credit
        if after != decision.credit_after:
            return _result(FAILED, f"post-admission credit mismatch at decision {index}")
        credit = after
    return _result(ACCEPTED, f"{len(decisions)} decisions replayed")


def envelope_level(bucket: BucketEvidence) -> LevelResult:
    decisions, error = _window_decisions(bucket)
    if error:
        return _result(FAILED, error)
    if bucket.receiver is None:
        return _result(INSUFFICIENT, "no independent receiver evidence")
    if bucket.unlimited:
        return _result(ACCEPTED, "unlimited policy has no ceiling")
    delivered, error = _convert(bucket.receiver, "inner_ip", bucket.delivered_overhead_per_packet)
    if delivered is None:
        return _result(FAILED, f"unit conversion failed: {error}")
    first = decisions[0]
    if first.credit_after_refill is None:
        return _result(INSUFFICIENT, "missing actual initial credit")
    limit = envelope.envelope_bytes(bucket.policy, first.now_us, decisions[-1].now_us,
                                    first.credit_after_refill / envelope.BITS_US_PER_BYTE)
    if delivered.bytes > limit:
        return _result(FAILED, f"delivered {delivered.bytes} > envelope {limit:.1f}")
    return _result(ACCEPTED, f"delivered {delivered.bytes} <= envelope {limit:.1f}")


def accounting_level(bucket: BucketEvidence) -> LevelResult:
    decisions, error = _window_decisions(bucket)
    if error:
        return _result(FAILED, error)
    admitted = PacketBytes(sum(1 for d in decisions if d.admitted),
                           sum(d.nbytes for d in decisions if d.admitted), "inner_ip")
    rejected = PacketBytes(sum(1 for d in decisions if not d.admitted),
                           sum(d.nbytes for d in decisions if not d.admitted), "inner_ip")
    total = PacketBytes(admitted.packets + rejected.packets, admitted.bytes + rejected.bytes, "inner_ip")
    if bucket.offered.unit != "inner_ip":
        offered, error = _convert(bucket.offered, "inner_ip", None)
        if offered is None:
            return _result(FAILED, f"offered unit mismatch: {error}")
    else:
        offered = bucket.offered
    if (offered.packets, offered.bytes) != (total.packets, total.bytes):
        return _result(FAILED,
                       f"offered {offered.packets}/{offered.bytes} != admitted+rejected "
                       f"{total.packets}/{total.bytes}")
    if bucket.receiver is None:
        return _result(INSUFFICIENT, "no receiver evidence to reconcile delivery counts")
    delivered, error = _convert(bucket.receiver, "inner_ip", bucket.delivered_overhead_per_packet)
    if delivered is None:
        return _result(FAILED, f"receiver unit mismatch: {error}")
    if delivered.packets > admitted.packets or delivered.bytes > admitted.bytes:
        return _result(FAILED, "receiver counts exceed admitted packets (duplicate or wrong capture)")
    return _result(ACCEPTED, f"offered={offered.packets} admitted={admitted.packets} "
                             f"rejected={rejected.packets} delivered={delivered.packets}")


def delivery_level(bucket: BucketEvidence) -> LevelResult:
    if bucket.receiver is None:
        return _result(INSUFFICIENT, "sender data without independent receiver evidence")
    if not bucket.receiver_source or bucket.receiver_source == "enforcer":
        return _result(INSUFFICIENT, "receiver evidence is the limiter's own accounting")
    if not bucket.receiver_tag or bucket.receiver_tag != bucket.identity:
        return _result(FAILED, "receiver marker does not identify this bucket's flow")
    decisions, error = _window_decisions(bucket)
    if error:
        return _result(FAILED, error)
    admitted = PacketBytes(sum(1 for d in decisions if d.admitted),
                           sum(d.nbytes for d in decisions if d.admitted), "inner_ip")
    delivered, error = _convert(bucket.receiver, "inner_ip", bucket.delivered_overhead_per_packet)
    if delivered is None:
        return _result(FAILED, f"receiver unit mismatch: {error}")
    if admitted.packets and delivered.packets == 0:
        return _result(FAILED, "every admitted packet is missing at the receiver")
    if bucket.expect_full_delivery and delivered.packets != admitted.packets:
        return _result(FAILED, f"expected full delivery of {admitted.packets}, saw {delivered.packets}")
    return _result(ACCEPTED, f"receiver source={bucket.receiver_source} "
                             f"delivered={delivered.packets}/{delivered.bytes}")


def classification_level(bucket: BucketEvidence) -> LevelResult:
    if not bucket.classification_expected or not bucket.classification_observed:
        return _result(INSUFFICIENT, "no classification evidence")
    if bucket.classification_expected != bucket.classification_observed:
        return _result(FAILED, f"expected {bucket.classification_expected}, "
                               f"observed {bucket.classification_observed}")
    return _result(ACCEPTED, bucket.classification_expected)


def evaluate_bucket(bucket: BucketEvidence, required: set[str] | None = None) -> dict:
    required = set(LEVELS if required is None else required)
    if not bucket.decisions:
        missing = {name: {"status": INSUFFICIENT, "detail": "no decision evidence"} for name in LEVELS}
        return {"identity": bucket.identity, "direction": bucket.direction,
                "run_id": bucket.run_id, "levels": missing, "required": sorted(required),
                "scenario_status": INSUFFICIENT, "failing": sorted(required),
                "notes": list(bucket.notes)}
    results = {
        "ENVELOPE_COMPLIANCE": envelope_level(bucket),
        "DECISION_REPLAY_MATCH": replay(bucket),
        "PACKET_ACCOUNTING_RECONCILIATION": accounting_level(bucket),
        "INDEPENDENT_DELIVERY_RECONCILIATION": delivery_level(bucket),
        "CLASSIFICATION_VERIFICATION": classification_level(bucket),
    }
    levels = {}
    for name, result in results.items():
        levels[name] = result.as_dict()
    scenario = ACCEPTED
    failing = []
    for name in required:
        if results[name].status != ACCEPTED:
            scenario = results[name].status
            failing.append(name)
    return {
        "identity": bucket.identity,
        "direction": bucket.direction,
        "run_id": bucket.run_id,
        "levels": levels,
        "required": sorted(required),
        "scenario_status": scenario,
        "failing": failing,
        "notes": list(bucket.notes),
    }


def evaluate_scenario(buckets: list[BucketEvidence], required: set[str] | None = None) -> dict:
    if not buckets:
        return {"scenario_status": INSUFFICIENT, "detail": "empty evidence", "buckets": []}
    identities = [(b.identity, b.direction) for b in buckets]
    if len(set(identities)) != len(identities):
        return {"scenario_status": FAILED, "detail": "duplicate bucket identity/direction", "buckets": []}
    evaluated = [evaluate_bucket(b, required) for b in buckets]
    status = ACCEPTED
    for item in evaluated:
        if item["scenario_status"] == FAILED:
            status = FAILED
            break
        if item["scenario_status"] != ACCEPTED and status == ACCEPTED:
            status = item["scenario_status"]
    return {"scenario_status": status, "required": sorted(required or LEVELS), "buckets": evaluated}
