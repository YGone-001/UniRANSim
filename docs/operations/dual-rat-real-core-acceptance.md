# Dual-RAT real-core acceptance

The [mandatory repository policy](../../AGENTS.md#mandatory-isolated-and-real-core-acceptance)
requires separate evidence for isolated production tests, interoperability
with deployed network functions, and hosted CI on the final exact SHA.
Record each result with its own scope. A blocked required gate keeps complete
acceptance open.

## Qualified deployed profiles

Use an already-running Open5GS-family EPC and 5GC and an existing designated
test subscription. The December 2026 qualification used the deployed xcloud
Open5GS 2.8.0 lineage. Its running executable identities were checked
independently from the core source checkout. Private logs contain the exact
core image hashes, endpoint inventory and subscriber-scoped evidence.

| Profile | Observed live result |
|---|---|
| LTE simulated Uu, IPv4, `cmnet` | EPS-AKA, NAS security, default DRB, exact UDP and TCP application probes over a real UE TUN, S1-U and SGi, protected Detach and resource cleanup. |
| LTE simulated Uu, IPv6 and IPv4v6, `ims` | Actual EPS PDN negotiation, in-band RS/RA, SLAAC and bidirectional UDP and TCP through the appropriate inner family. IPv4v6 used both addresses on one active PDN and TUN. The IPv6 prefix is routed within the lab. |
| NR Profile 2, IPv4, `cmnet` | Real 5G-AKA and protected RRC, required/performed user-plane integrity and confidentiality, exact TUN/N3/N6 probes, correlated PFCP, release and deregistration. Same-DNN sessions used independent PSIs, DRBs, TUNs and TEIDs. The sibling continued forwarding through release and recreation. |
| NR Profile 2, IPv6 and IPv4v6, `ims` | NAS and protected DRB setup succeeded. The SMF omitted the default QER ID from the N4 CP-to-Access PDR. The deployed UPF then returned the IPv6 RA on N3 without a PDU Session Container/QFI. The gNB rejected it at the Profile 2 receive gate and the UE acquired no SLAAC prefix. IPv4 traffic passed within the same IPv4v6 PDU session. Both full data profiles remain blocked by the current core combination. |
| LTE dedicated bearer, NR additional QFI and live dynamic QoS | The tested `cmnet` profile had no dedicated PCC rule. The `ims` profile had GBR templates, and ordinary attachment produced a default bearer only. Live bearer changes need an applicable authorized core policy trigger. The isolated suites exercise supported E-RAB and same-DRB QoS flow modifications. |
| Rate control and charging | An approved temporary IPv4 profile applied 256 kbit/s UE-AMBR and 128 kbit/s APN/Session-AMBR. Three fresh LTE runs verified UE uplink APN-AMBR rejection. Three fresh NR runs verified gNB Session-AMBR rejection in both directions, with N4 QER correlation. A matched isolated workload reproduced delivery. LTE downlink delivered the full test offer. The LTE Gy grant and termination usage matched the admitted inner IP bytes. Original subscriber rates were read back and verified on fresh sessions. Active policy changes and UPF enforcement have separate gates. |

The LTE default PDN negotiation correction landed at `527f1f04`.
The NR standalone setup UE-AMBR correction landed at `12a431d5`. The
qualified IPv4 runs had finite GTP UE and session buckets, and a correlated
N4 trace exposed the configured QER MBR. Record
which revision and process image each future live test used. The
[NR-specific record](nr-open5gs-interoperability.md) preserves the older
qualification and its boundaries.

## Scope and readiness

- Determine the affected RATs, procedures, families and shared dependencies
  from the tracked runtime diff. Use both RATs when shared interoperability
  is affected. A RAT-specific change requires its own applicable regression
  and an unaffected-RAT smoke when dependencies warrant one. Document why
  existing runtime evidence applies to changes confined to documentation,
  comments or demonstrably non-runtime code.
- Existing verified test subscribers and provisioned profiles are within
  standing scope for bounded registration, sessions, user-plane probes,
  release and cleanup. Verify database and core-context identity read-only
  before each campaign. Follow separate authorization for shared core
  startup/restart or configuration, subscriber provisioning, policy changes,
  charging balances, IP pools, shared routes or sysctls, actual phones and
  performance or scale work. A PCC or charging mutation needs a named
  subscriber and profile, explicit scope, a restorable backup, bounded traffic
  and a verified rollback.
- Verify running NF identities and S1-MME, S1-U, S5/S8, SGi, N2, N3, N4,
  N6 and applicable SBI, Diameter and charging readiness. Record available
  APNs/DNNs, address families, return paths and negotiated security. Check
  actual process PID, start time, network namespace, executable SHA-256 and
  build/source provenance separately. Inspect shared executable version
  through passive metadata.
- Require 3 GiB MemAvailable at startup, 1 GiB reserve during execution and a
  hard floor of 512 MiB. Check swap activity and memory PSI. Use at most two
  local build workers and serialize potentially conflicting tests. Abort if
  there is evidence of shared service impairment. Clean up only processes and
  links whose ownership and namespace identity are verified.

## Execution and comparison

1. Build the actual production executables out of tree and record compiler,
   build type and image hashes. Run the relevant isolated positive,
   robustness and lifecycle cases. Apply the blocking sanitizer, coverage
   and standalone-RAT gates for their respective test profiles.
2. For the primary live profile use LTE simulated Uu with its production
   PDCP/RLC bearers and NR `rlsFullBearer: true` at both nodes. Use private
   simulator endpoints, a real UE TUN and a core-side application socket
   bound to the SGi/N6 interface. For applicable primary IPv4 and supported
   IPv6/IPv4v6 regressions, collect three fresh runs per profile.
3. Record registration and security, the actual requested and negotiated
   family, EBI or PSI/QFI/DRB, and the inner addresses and matching transport
   tuples. For IPv6 observe NAS IID and in-band RS/RA on the bearer and the
   autonomous prefix installed on the TUN. For IPv4v6 carry traffic for both
   families in one active session. Verify bounded exact bidirectional
   probes and include LTE UDP and TCP. Verify protocol release, teardown
   and recreation. For concurrent NR sessions also verify sibling tunnel,
   TUN and PDCP sequence continuity.
4. For affected QoS behavior correlate the real control procedure, negotiated
   rate, authorized filters, owner counters, ingress and egress packet
   identity. Compare below- and above-limit behavior using the configured
   burst and elapsed time when the profile permits a bounded crossing.
   Distinguish UE, eNB/gNB and PGW-U/UPF ownership. Require legitimate EPC
   and 5GC policy triggers for dynamic acceptance. Keep failed on-wire
   results and record the first divergent interface.
5. Compare identical production SHAs and comparable test shapes. Record
   family, packet schedule, count, sizes, duration, sessions, policy,
   direction, application delivery and inner-IP bytes at offer, admit,
   reject and forward. Record separate tunnel and transport overhead.
   Assign `NOT_COMPARABLE` to different profiles and `NOT_MEASURED` to
   missing measurements. Record independent core and simulator enforcement
   observations, including accounting units if applicable.
6. Verify post-run core health and session, TUN, process and namespace
   cleanup. Keep plans, raw or subscriber-scoped evidence and final
   qualification reports under private `reports/`. Store no keys in
   evidence. Hosted CI retains the deterministic matrix on every pushed
   implementation SHA and requires all jobs on the final SHA. Private
   credentials and endpoints stay out of hosted CI.

The [dual-stack fixtures](dual-stack-integration-testing.md) and
[rate-control fixtures](qos-rate-control-testing.md) describe the isolated
production cases and their evidence collection.
