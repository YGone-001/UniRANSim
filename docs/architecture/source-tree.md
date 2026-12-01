# UniRANSim source tree and ownership

This record defines RAT ownership in the source tree, the build targets each
directory owns, and the rules for adding modules. It describes the tree after
the RAT-oriented reorganization; generated ASN.1 code and protocol behaviour
were not changed by that move.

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

`lte/ue/radio_link` was removed as an ownership anomaly: the file was stored
under the UE directory but compiled as a library used by both eNB and UE. It now
lives in `lte/common/radio-link/` and keeps the same target and behaviour.

## Build targets

| Target | Sources | Public dependencies |
|---|---|---|
| `gnb` | `src/nr/gnb` | `asn-ngap`, `asn-rrc`, `common-lib` |
| `ue` | `src/nr/ue` | `common-lib` |
| `lte-rrc` | `src/lte/common/rrc` | `asn-lte-rrc`, `asn-asn1c` |
| `lte-security` | `src/lte/common/security` | `common-lib`, `asn-lte-rrc` |
| `lte-rrc-runtime` | `src/lte/common/rrc-runtime` | `common-lib`, `asn-lte-rrc`, `lte-security` |
| `lte-radio-link` | `src/lte/common/radio-link` | none |
| `lte-user-plane-common` | `src/lte/common/user-plane` | none |
| `lte-tft` | `src/lte/common/tft` | `lte-user-plane-common` |
| `lte-enb-lib` | `src/lte/enb` | `common-lib`, `lte-security`, `lte-rrc-runtime`, `lte-radio-link`, `lte-user-plane-common`, `lte-tft` |
| `lte-ue-lib` | `src/lte/ue` | `common-lib`, `lte-security`, `lte-enb-lib`, `lte-radio-link`, `ue`, `lte-tft` |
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
2. **`lte-ue-lib` links the NR `ue` library.** The LTE UE uses the NR TUN
   naming and device utilities (`src/nr/ue/tun/`). This is a real code
   dependency, not a name coincidence. Moving those utilities to a shared
   library is a separate ownership change.
3. **`lte-ue-lib` links `lte-enb-lib`.** This is historical LTe-internal
   coupling between the UE and eNB libraries. It is preserved because removing
   it would require moving shared types and was outside this reorganization.

These couplings are candidates for a future evidence-backed split; they must
not be removed by guesswork.

## Test organisation

- `test/nr/` contains NR unit tests.
- `test/lte/` contains LTE unit and integration tests.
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
- A component shared by NR and LTE belongs in `src/lib/` only after a dependency
  audit shows it is genuinely RAT-neutral; otherwise keep two implementations.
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
