# Test AF (Rx and N5)

Test-owned AF emulation for LTE Rx (TS 29.214 over Diameter) and NR N5
(Npcf_PolicyAuthorization, TS 29.514). It is used only to build, encode and
correlate application-policy requests during qualification work; it is **not**
compiled or linked into `lte-enb`, `lte-ue`, `nr-gnb`, `nr-ue` or `nr-cli`.

## Layout

| Module | Purpose |
|---|---|
| `diameter.py` | Dependency-free Diameter base + Rx message/AVP codec (RFC 6733). |
| `rx.py` | Rx AAR/AAA and STR/STA builders, IPFilterRule rendering, BER-style client (CER/CEA first). |
| `n5.py` | AppSessionContext builders (create/update/delete), response and notification parsing, optional HTTP/2 transport. |
| `session.py` | Attributable AF session manager with bounded lifecycle evidence. |
| `__main__.py` | Offline encoder CLI (`python3 -m tools.test_af encode-rx|encode-n5`). |

## Supported operations

Rx (`rx.RxRequest` / `rx.RxClient`):
- Create an application policy session (AAR) with Subscription-Id (IMSI or SIP
  URI), Framed-IP-Address/IPv6-Prefix and Media-Component-Description.
- Media-Sub-Component with Flow-Number and Flow-Description (IPFilterRule).
- Terminate the session (STR) with a Termination-Cause.
- Correlate the AAA/STA answers by Session-Id and Result-Code.

N5 (`n5.N5Request` / `n5.N5Client`):
- `POST /npcf-policyauthorization/v1/app-sessions` (create).
- `PATCH /.../{appSessionId}` (QoS reference or flow-description update).
- `DELETE /.../{appSessionId}` (remove).
- Parse `ascRespData`/`evsNotif` notifications and the `Location` header.

## Deterministic verification

`tools/tests/test_test_af.py` covers codec round-trips, AAR/STR field decoding,
a loopback Diameter CER/CEA + AAR/AAA + STR/STA handshake, N5 payload shape and
lifecycle against a fake transport, notification parsing and production
isolation. Run:

```bash
python3 -m unittest tools.tests.test_test_af -v
```

## Boundaries

- Do not link this package into production targets; an isolation unit test
  enforces that no `src/` file or CMake target references it.
- Real-core AF use (registering a Diameter peer, granting PCF AF permissions,
  binding via BSF, or mutating a shared subscriber policy) requires an explicit
  owner authorization captured in
  `reports/dual-rat-real-core-additional-policy-authorization.md`. The CLI is
  offline-only for this reason.
- The deployed PCF parses `qos_profiles` only inside the `pcf:` subtree; a
  root-level list is ignored and a `qosReference` the PCF does not know returns
  403. Verify the effective policy before relying on a mapping.
