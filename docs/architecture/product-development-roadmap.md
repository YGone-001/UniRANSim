# UniRANSim Product Development Roadmap

This roadmap ranks product gaps and near-term engineering work packages from
the audited baseline at `afe5ba2bb7858a3b8de55eb93d2d6aba7df0da5f`
(`docs/architecture/product-capability-matrix.md`).

Priority levels (`P0`–`P3`) represent backlog urgency, not development-stage
identifiers:
- **P0**: Correctness, critical reliability, or core automated verification gaps.
- **P1**: High-value dual-RAT protocol or user-plane capabilities.
- **P2**: Product maturity, observability, and operational usability.
- **P3**: Deferred performance, scale revalidation, or host/authorization-blocked work.

## 1. Prioritized capability gap summary

| Priority | Gap | Classification | Cause / Ownership |
|---|---|---|---|
| **P0** | `src/nr/gnb/` has 0 automated tests and 0% coverage | Missing regression evidence | UniRANSim NR |
| **P0** | No deterministic NR UE <-> gNB registration & PDU-session acceptance test | Missing regression evidence | UniRANSim NR / Test harness |
| **P0** | `GtpTask::handleSessionRelease` clears UE-wide DL rate limit (`updateUeDownlinkLimit(ueId, 0)`) | Incomplete procedure / defect | UniRANSim NR |
| **P0** | Standalone `UNIRANSIM_BUILD_LTE` / `UNIRANSIM_BUILD_NR` builds not exercised in CI | Architectural maintenance | Test harness / CI |
| **P1** | NR RLC (`nr-rlc`) is `SOURCE_ONLY` and NR PDCP is `NOT_IMPLEMENTED` | Runtime integration gap | UniRANSim NR |
| **P1** | IPv6 / IPv4v6 user-plane unimplemented across LTE and NR (YAML fields dormant) | Missing product functionality | UniRANSim LTE + NR |
| **P1** | LTE `ModifyEpsBearerContextRequest` not wired into `src/lte/ue/app.cpp`; live S1 HO & live AS SMC incomplete | Incomplete procedure / runtime gap | UniRANSim LTE / Missing auth |
| **P1** | NR NGAP missing PDU Session Modify / N2 HO / Path Switch; NR RRC missing AS security / reconfig | Incomplete protocol procedure | UniRANSim NR |
| **P1** | Real 5GC interoperability not verified in UniRANSim | Core-network interoperability gap | UniRANSim NR / External core |
| **P2** | QoS rate enforcement (LTE GBR/MBR/UE-AMBR, NR multi-QFI QoS rules) absent | Standards compliance limitation | UniRANSim LTE + NR |
| **P2** | LTE runtime CLI parity with `nr-cli` absent | Operational usability issue | UniRANSim LTE |
| **P2** | NR multi-UE scale (`nr-ue -n`) & failure isolation unverified; post-refactor LTE 512-UE revalidation | Missing regression evidence | UniRANSim NR / Missing auth |
| **P3** | `PERF-P1` (1 Gbps, PGW-U 1-core ceiling), `PERF-P2` live revalidation, UE TUN scheduling candidate (`BLOCKED_HOST_CO_TENANCY`) | Performance / Host & Auth blocked | External core / Host |

## 2. Candidate work packages

### Package 1 (Selected Primary Next Package — P0/P1): NR gNB Verification, Deterministic NR End-to-End Harness, and Standalone RAT CI Closure

- **Existing evidence**: `ue` NAS unit tests (48 cases), `nr-gnb`/`nr-ue` compile cleanly in both combined and NR-only builds, `UNIRANSIM_BUILD_LTE`/`UNIRANSIM_BUILD_NR` exist in `CMakeLists.txt`.
- **Missing capability**: Automated unit/integration tests for `src/nr/gnb/` (NGAP, `extractSliceInfoAndModifyPdu`, GTP-U session/AMBR lifecycle, gNB RRC), deterministic NR UE <-> gNB registration + PDU-session + N3 GTP-U test, fix for `GtpTask::handleSessionRelease` (`src/nr/gnb/gtp/task.cpp:140`), and CI verification of standalone LTE-only and NR-only builds.
- **Proposed outcome**: First deterministic automated test coverage for `nr-gnb` and end-to-end NR control/data plane, defect fix in multi-session DL rate limiting, and continuous CI enforcement of standalone single-RAT build closure.
- **Implementation scope**:
  - `src/nr/gnb/gtp/task.cpp` (fix `handleSessionRelease` rate-limiter call)
  - New NR unit/integration suites under `test/` (NGAP codec/dispatch, `extractSliceInfoAndModifyPdu`, GTP-U session/AMBR/QFI, gNB RRC, deterministic NR UE <-> gNB Attach + PDU Session + TUN/GTP-U)
  - `.github/workflows/test.yml` (add standalone `UNIRANSIM_BUILD_NR=OFF` and `UNIRANSIM_BUILD_LTE=OFF` configure/build steps)
- **Dependencies**: None (all NR libraries and `tun-platform` are already isolated).
- **Acceptance strategy**: CTest Release, ASan+UBSan, Coverage, deterministic NR E2E test, and hosted CI green without touching live 5GC/EPC.
- **Host & authorization**: Runs 100% locally on the shared host with zero external core-network authorization required.
- **Estimated complexity**: Medium.
- **Why first**: Directly closes P0 blind spots (0% gNB coverage, untested `extractSliceInfoAndModifyPdu`, real multi-session GTP-U bug, unguarded standalone RAT CI) and establishes the test harness required before touching NR PDCP/RLC or IPv6.

### Package 2 (P1): LTE Bearer Modification Runtime & Interoperability Hardening

- **Scope**: Wire `ModifyEpsBearerContextRequest` (`src/lte/ue/nas.cpp`) and `ErabModifyRequest` (`src/lte/enb/codec.cpp`) into production UE/eNB loops; separately prepare live AS SMC over Uu and live S1 handover prerequisites behind explicit authorization.
- **Dependencies**: Deterministic bearer-modify work needs no live EPC; live AS SMC and live S1 handover require separate Open5GS authorization.
- **Why after Package 1**: LTE already has 893 automated tests and real-EPC attach/user-plane acceptance, whereas NR gNB has zero automated test coverage.

### Package 3 (P1): NR PDCP & NR RLC (`nr-rlc`) Runtime Integration

- **Scope**: Design TS 38.323 NR PDCP entity, integrate `src/lib/rlc/` (`nr-rlc`) into `nr-ue`/`nr-gnb` (replacing raw IP-over-RLS transport or making profile explicit), and implement RRC `SecurityModeCommand` / `RRCReconfiguration`.
- **Dependencies**: Must follow Package 1 so regressions in gNB RRC/NGAP/GTP-U are caught deterministically. High complexity.

### Package 4 (P1/P2): Dual-Stack IPv6 / IPv4v6 User Plane (LTE & NR)

- **Scope**: Extend `lte::ip::Validate`, `lte::tft`, `tun-platform` IPv6 address/route setup, LTE `app.cpp` / `S1uEndpoint`, and NR `NasSm` / `UeAppTask` / `GtpTask` to handle IPv6 and IPv4v6 sessions.
- **Dependencies**: Package 1 (for NR verification) and deterministic IPv6 peer tests. Medium-High complexity.

### Package 5 (P2): Operational Observability, QoS Enforcement & Multi-RAT Control

- **Scope**: Multi-QFI QoS-rule packet classification in NR, optional runtime control CLI parity for LTE (`lte-enb`/`lte-ue`), NR multi-UE (`nr-ue -n`) isolation tests.
- **Dependencies**: Packages 1–3.

## 3. Deferred performance and scalability work

- **`PERF-P1` (Single-UE 1 Gbps)**: Remains below target (`941.4` Mbps UL / `947.24` Mbps DL on shared EPC legacy path, PGW-U 1-core ceiling; `144.12` / `153.72` Mbps on isolated Uu+PDCP+RLC AM). Deferred pending separate EPC/host authorization.
- **`PERF-P2` (512-UE Scale Revalidation)**: Historical isolated 512-UE acceptance (`5fe0334f`) is preserved; revalidation on modernized tree is deferred pending authorization and quiet host window.
- **UE TUN Scheduling Candidate**: Remains `BLOCKED_HOST_CO_TENANCY`; preserved verbatim in `docs/history/evidence/tun-scheduling-candidate/`. Future re-application will require trivial context reconciliation in `src/lte/ue/app.cpp` (`lte::identity::EncodePlmn`) and `src/lte/CMakeLists.txt` (explicit `tun-platform`/`common-*` target links).
