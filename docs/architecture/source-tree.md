# UniRANSim source tree and ownership

This record defines RAT ownership in the source tree, the build targets each
directory owns, and the rules for adding modules. It describes the tree after
the RAT-oriented reorganization and the later extraction of RAT-neutral Linux
TUN services; generated ASN.1 code and protocol behaviour were not changed by
either move.

## Layout

```text
src/
├── apps/
│   ├── nr-gnb/main.cpp
│   ├── nr-ue/main.cpp
│   ├── nr-cli/main.cpp
│   ├── lte-enb/main.cpp
│   └── lte-ue/main.cpp
├── nr/
│   ├── gnb/                 NR gNodeB: app, gtp, ngap, rls, rrc, sctp
│   └── ue/                  NR UE: app, nas, rls, rrc, tun
├── lte/
│   ├── enb/                 LTE eNB: S1AP, NAS pass-through, E-RAB, S1-U
│   ├── ue/                  LTE UE: NAS/ESM, PDCP, RLC, DRB, TUN
│   └── common/
│       ├── rrc/             TS 36.331 UPER codec
│       ├── rrc-runtime/     Uu transport, RLC AM, SRB1, DRB runtime
│       ├── security/        TS 33.401 AS key hierarchy and PDCP security
│       ├── radio-link/      LTE simulated-radio framing used by both sides
│       ├── user-plane/      IPv4 packet parsing and validation
│       └── tft/             Traffic Flow Template decoding and classification
├── asn/
│   ├── asn1c/               ASN.1 runtime
│   ├── ngap/                generated NGAP codec
│   ├── rrc/                 generated NR RRC codec
│   └── lte-rrc/             generated LTE RRC codec
├── platform/tun/            RAT-neutral Linux TUN services
├── lib/                     shared protocol and platform libraries
├── utils/                   configuration, logging, utility code
├── ext/                     vendored third-party libraries
└── integrations/devbnd/     LD_PRELOAD developer binder
```

## RAT ownership

### 5G NR

- `src/nr/gnb/` owns the NR gNodeB and builds the `gnb` library.
- `src/nr/ue/` owns the NR UE and builds the `ue` library.
- `src/apps/nr-gnb`, `nr-ue` and `nr-cli` own only process entrypoints.
- NR protocol state machines stay in `src/nr/`; they are not merged with LTE
  code.

### LTE

- `src/lte/enb/` owns the LTE eNB and builds `lte-enb-lib`.
- `src/lte/ue/` owns the LTE UE and builds `lte-ue-lib`.
- `src/lte/common/` owns components actually used by both LTE sides:
  - `rrc/` builds `lte-rrc`;
  - `rrc-runtime/` builds `lte-rrc-runtime`;
  - `security/` builds `lte-security`;
  - `radio-link/` builds `lte-radio-link`;
  - `user-plane/` builds `lte-user-plane-common`;
  - `tft/` builds `lte-tft`.
- `src/apps/lte-enb` and `src/apps/lte-ue` own only process entrypoints.

### Platform

- `src/platform/tun/` owns Linux TUN device creation and configuration,
  interface and namespace naming, the injectable system environment, and
  namespace ownership and cleanup.
- It builds `tun-platform` and depends only on `utils` and the platform thread
  library. It does not include NR or LTE headers and holds no RAT state.

`lte/ue/radio_link` was removed as an ownership anomaly: the file was stored
under the UE directory but compiled as a library used by both eNB and UE. It now
lives in `lte/common/radio-link/` and keeps the same target and behaviour.

## Build targets

| Target | Sources | Public dependencies |
|---|---|---|
| `gnb` | `src/nr/gnb` | `asn-ngap`, `asn-rrc`, `common-lib` |
| `ue` | `src/nr/ue` | `common-lib`, `tun-platform` |
| `lte-rrc` | `src/lte/common/rrc` | `asn-lte-rrc`, `asn-asn1c` |
| `lte-security` | `src/lte/common/security` | `common-lib`, `asn-lte-rrc` |
| `lte-rrc-runtime` | `src/lte/common/rrc-runtime` | `common-lib`, `asn-lte-rrc`, `lte-security` |
| `lte-radio-link` | `src/lte/common/radio-link` | none |
| `lte-user-plane-common` | `src/lte/common/user-plane` | none |
| `lte-tft` | `src/lte/common/tft` | `lte-user-plane-common` |
| `lte-enb-lib` | `src/lte/enb` | `common-lib`, `lte-security`, `lte-rrc-runtime`, `lte-radio-link`, `lte-user-plane-common`, `lte-tft` |
| `lte-ue-lib` | `src/lte/ue` | `common-lib`, `lte-security`, `lte-enb-lib`, `lte-radio-link`, `tun-platform`, `lte-tft` |
| `tun-platform` | `src/platform/tun` | `utils`, `pthread` |
| `common-lib` | `src/lib` | `utils`, `asn-ngap`, `asn-rrc`, `sctp` |
| `utils` | `src/utils` | `spdlog` and platform libraries |
| `ext` | `src/ext` | vendored libraries |

Executables are `nr-gnb`, `nr-ue`, `nr-cli`, `lte-enb`, `lte-ue` and
`libdevbnd.so`. Their names describe node roles and remain stable.

## Known dependency coupling

The reorganization did not split libraries merely to obtain symmetry. Two
couplings remain and are recorded here rather than hidden:

1. **`common-lib` links NR ASN.1.** `src/lib/` contains code used by both RATs,
   but its link interface includes `asn-ngap` and `asn-rrc`. It is therefore not
   RAT-neutral. LTE libraries that link `common-lib` inherit those codecs.
   Splitting `common-lib` requires a dependency audit and is not justified by
   this layout change alone.
2. **`lte-ue-lib` no longer links the NR `ue` library.** The former TUN
   dependency is gone: both RATs consume `tun-platform`. This is the expected
   end state, not a remaining coupling.
3. **`lte-ue-lib` links `lte-enb-lib`.** This is historical LTe-internal
   coupling between the UE and eNB libraries. It is preserved because removing
   it would require moving shared types and was outside this reorganization.

These remaining couplings are candidates for a future evidence-backed split;
they must not be removed by guesswork.

## Platform TUN boundary

```text
              tun-platform
                /      \
               /        \
          NR UE          LTE UE
```

- `tun-platform` owns `AllocateTun`, `ConfigureTun`, `CleanupTun`, naming,
  namespace ownership and the injectable `TunEnvironment`.
- The NR adapter `src/nr/ue/tun/` keeps `TunTask`, NTS delivery, PDU-session
  association, logs and namespace semantics. Its `tun.cpp` calls the platform
  and registers `CleanupAllOwnedNamespaces` through `app::RunAtExit` on the
  first namespaced allocation.
- The LTE adapter `src/lte/ue/tun.{hpp,cpp}` calls the platform directly,
  without a namespace, and keeps its non-blocking descriptor, route, read/write
  and cleanup behaviour.
- Namespace ownership rules are unchanged: only a namespace recorded as
  created here and still identical by device and inode may be deleted; absent,
  unknown, replaced or unowned namespaces are left intact; cleanup consumes
  the record so a repeat is a no-op; a failed delete is reported as a failure.

## Test organisation

- `test/nr/` contains NR unit tests.
- `test/lte/` contains LTE unit and integration tests.
- `test/platform/tun/` contains the platform TUN unit tests and a small NR
  adapter regression; the fake environment never creates a real device or
  namespace.
- `test/lib/`, `test/utils/` and `test/support/` contain shared harness code.
- `nr-tests` links `common-lib`, `ue`, `ext`, `lte-enb-lib`, `lte-rrc` and
  `lte-ue-lib`, and includes `src/asn/lte-rrc` and `src/asn/asn1c`.
- Tests include headers through the tree root (`#include <nr/ue/...>`,
  `#include <lte/...>`), never through a build-directory path.

## Rules for future modules

### RAT-specific modules

- Put a new NR module under `src/nr/gnb/` or `src/nr/ue/`; put a new LTE module
  under `src/lte/enb/`, `src/lte/ue/` or `src/lte/common/`.
- Do not add RAT-specific code to `src/lib/`, `src/utils/` or the other RAT's
  tree.
- Keep the RAT's existing namespace and build-target ownership.

### Shared components

- Add a component to `src/lte/common/` only when both LTE eNB and LTE UE use
  it, or when the protocol specification makes it a shared layer.
- A component shared by NR and LTE belongs in `src/lib/` or
  `src/platform/` only after a dependency audit shows it is genuinely
  RAT-neutral; otherwise keep two implementations.
- Never merge source files or state machines to make directories look
  symmetrical.
- Document a new shared component's owner and dependencies in this record.

### Generated code

- `src/asn/` is generated or hand-maintained protocol code. Do not move or
  rename its files without regenerating and recording the toolchain and
  checksums.
- LTE RRC is UPER; S1AP and NGAP are APER. Do not cross-encode.

### Entrypoints

- An executable entrypoint belongs in `src/apps/<executable>/main.cpp` and
  contains argument parsing and process startup only.
- Executable names, command-line arguments and configuration discovery remain
  stable across layout changes.
