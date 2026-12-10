# Hierarchical QoS acceptance tooling

`tools/qos_acceptance/` holds the reusable, repository-versioned parts of the
real-core QoS qualification harnesses. They are analysis and lifecycle helpers:
they never start a core network, never carry a subscriber identity, and are
never linked into a simulator binary. Live orchestration stays in local
`reports/evidence/` scripts that import these modules and supply explicit
configuration.

## Modules

| Module | Purpose |
|---|---|
| `envelope.py` | Token-bucket model matching `qos::Bucket` and per-run envelope reconciliation from that run's own decisions |
| `trace.py` | `QOSDEC` parser/summariser, default-off guard, LTE `owner=mbr`/`owner=ue` summary parser |
| `subscriber.py` + `subscriber_policy.js` | Single-record CAS subscriber policy with `wx` backup, verified apply and drift-refusing restore; one or many sessions |
| `traffic.py` | Bounded UDP plan (payload/interval/packets/ceiling), exact payload markers, ownership classification |
| `lifecycle.py` | Listening Rx peer (CER/CEA, DWR/DWA, ASR/ASA, AAR, STR), N5 AppSessionContext create/update/delete with cleanup, and a loopback notification sink |
| `evidence.py` | Non-overwriting run directories, structured JSON, LIFO cleanup, acceptance ledger, bounded traffic |
| `compare.py` | Matched isolated/real comparison with explicit relative and absolute tolerances |

`tools/qos-acceptance.py` exposes the offline commands:
`analyze-trace`, `reconcile`, `compare`, `plan`, `policy-apply`,
`policy-restore`. Live directions require a JSON specification; the tool never
contacts a core by itself.

## Envelope model

`Policy.one_second(rate, max_packet_bytes)` mirrors the C++ constructor:
initial credit `rate/8` bytes, burst `max(rate/8, max_packet_bytes)`. Credit is
held in bit-microseconds, refill is capped at the burst and admission requires
a whole byte of credit. Reconciliation uses the first decision's observed
post-refill credit and the run's own first/last decision timestamps; another
run's window is never reused.

## Live-use rules

- Apply and restore subscriber policy through `SubscriberPolicy` only: one
  designated record, CAS conditions, backup written with `O_EXCL`, readback
  verification, and a restore that refuses drifted or foreign state.
- A run record must include pre/post shared-core snapshots, the applied policy,
  the raw logs/traces, and the structured `result.json`.
- Diagnostic runs (`UNIRANSIM_QOS_TRACE=1`) are recorded separately from
  ordinary performance runs; production runs must stay silent.
- Cleanup failures are reported, never masked by restarting a core network.

## Tests

`python3 -m unittest discover -s tools/tests` covers the envelope model,
trace parsing, bucket-summary parsing, run/cleanup/ledger behaviour, policy
validation and script invariants, traffic plans, N5 lifecycle, and Rx
bandwidth AVPs. CI runs the same discovery in `harness-resource-tests`.
