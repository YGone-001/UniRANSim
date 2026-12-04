# NR Open5GS interoperability qualification

The source audit covers [Open5GS v2.8.0](https://github.com/open5gs/open5gs/tree/157f611a530e292e40ec50f9d23f0ef5d4fcd6a6).
Qualification records the exact source revision, SHA-256 of the isolated
executables and libraries, and running process identities separately.
Build or stage under a test-owned prefix. Use passive ELF and package
metadata for version inspection.

## Real-core result

Production UniRANSim at `337246f1515ea7c13110033267b30c45b357039f`
was exercised against an already-running, owner-authorized xcloud
deployment from the Open5GS 2.8.0 family. The running AMF, SMF and UPF
images were hashed in the local acceptance record; the stock upstream
build is separate from those images. The live run used a single
designated existing subscriber and a private UE TUN namespace. The
N6 application socket was bound to the UPF TUN. The core listeners,
binaries and configuration were used as provisioned.

| Profile | Real result |
|---|---|
| Legacy | NG Setup, native 5G-AKA and NAS Security Mode, standalone IPv4 session, exact UDP through TUN/N3/N6, PFCP creation/update/deletion and deregistration. |
| SRB-aware | The same registration and bidirectional UDP path, with authenticated RRC Security Mode, protected SRB1 and session/context release. |
| Full bearer-aware | Registration and authenticated RRC Security Mode completed. The actual NGAP Session Resource Setup Request carried no Security Indication. The gNB failed setup and the UE created no data TUN. |
| Protected real UP and dual-session lifecycle | Full bearer-aware admission is blocked by the deployed SMF security policy. |

The observed NAS algorithms were NIA2 and NEA0. The RRC AS protection in
the bearer-aware profiles used the separately verified NEA2/NIA2 context.
Observed N3 QFI was 1 for the tested session. The PFCP and N3 trace was
correlated by the negotiated F-TEID and UE IPv4 address. The full profile
continues to require explicit UP confidentiality and integrity. To repeat
negative qualification, use the authorized deployed policy. For positive
full-profile qualification, use a core with both requirements encoded in
NGAP; deployment policy changes require separate authorization.

For an owner-authorized existing lab, use the verified `nr-gnb` and
`nr-ue` with private configuration, a test UE TUN namespace and a
source address that can reach the AMF over SCTP. Use the current
supported `nr-cli` to request session release and then
`deregister disable-5g` for the designated test UE. This suppresses
automatic registration after the de-registration accept. Confirm
NGAP Complete, no owned TUN or simulator process remains and the
core-side session has been released. Capture scoped metadata rather
than raw key-bearing N2 packets on a shared service.

## Isolated deployment

Put the core and gNB, the UE, and the N6 peer in three separate private
network namespaces. Connect them with one RLS veth pair and one N6
veth pair. Placing the UE IP and UPF in separate network stacks prevents
local route delivery from bypassing the N3 path. Use test-owned TUNs.
Use a separate MongoDB instance, dbPath and database with a single
synthetic subscriber. The candidate profile uses NRF/SCP for discovery
and routing, NSSF for the slice, PCF/BSF for policy, AUSF/UDM/UDR for
authentication and subscription, and AMF/SMF/UPF for N2, N4 and N3/N6.

Obtain explicit authorization for the binaries, namespaces, endpoints,
database, synthetic subscriber, IP pools, protection policy, traffic
budget and cleanup before any network or database change. Establish a
resource reserve from planned incremental memory, swap and PSI. The
MemAvailable hard floor is 512 MiB. Use ordinary scheduler priority and
at most two local build workers.

## Qualification sequence

1. Check ownership and isolation. Verify real SBI registration and
   discovery, PFCP association, the synthetic subscription and N2/N3
   binds before starting the UE.
2. Run a bounded legacy reference, then SRB-aware using fresh AS
   state. For full bearer-aware mode enable `rlsFullBearer: true` at
   both nodes. Verify actual registration, NAS security, legitimate
   K_gNB handoff, RRC Security Mode, standalone NGAP session setup and
   protected DRB configuration with matching completion.
3. Use IPv4 and one non-GBR default flow per session. Configure both
   Open5GS SMF `security_indication` values as `required`, leave
   optional integrity-rate limits unset for the candidate, and check
   that both Security Result values are `performed`.
4. Bind application sockets to the actual TUN and N6 interfaces.
   Correlate exact payloads, IPv4, N3 TEIDs, QFI, DRB, PDCP COUNT and
   RLC delivery in both directions. Keep raw captures restricted and
   record their scope, packet counts, drops and hashes.
5. Release one session, verify its PFCP deletion and TUN teardown,
   and require the sibling to continue forwarding. Recreate the
   released session with a fresh DRB. Require three fresh full-profile
   runs with context and resource cleanup. Terminate only owned
   processes whose PID, start time and namespace match the manifest.

## Source compatibility findings

Open5GS `src/amf/nas-path.c` checks the Initial Context Setup sent state
to select standalone PDU Session Resource Setup. This matches UniRANSim's
candidate fresh-registration sequence. The embedded-session variant
requires a separate implementation. Open5GS `src/amf/gmm-sm.c` and
`src/amf/ngap-build.c` derive the initial K_gNB after NAS Security Mode
Complete and carry it through NGAP. The SMF's `gsm-build.c` builds a
default match-all QoS rule and a flow description. Its `ngap-build.c`
encodes the setup transfer. For downlink G-PDUs `lib/pfcp/handler.c`
uses DL PDU Session Information and the QER provides QFI. Verify the
real QFI and tunnel tuples from wire evidence.

Open5GS `src/smf/gsm-build.c` copies the session PTI into the NAS Release
Command. The combined RRC/NAS release gate accepts PTI 0 for network
initiation and requires a matching pending Release Request for an assigned
PTI. Protected NAS regression covers both cases, mismatches, duplicates
and session recreation. Live PTI correlation still requires a trace
of Release Request, Command and Complete for the protected session.
Multi-flow QoS, mobility and reestablishment are outside the candidate
profile.

The procedure anchors are [TS 23.502 V18.11.0](https://www.etsi.org/deliver/etsi_ts/123500_123599/123502/18.11.00_60/ts_123502v181100p.pdf)
§§4.2.2.2.2, 4.3.2.2.1 and 4.3.4.2, and [TS 29.244 V18.9.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129244/18.09.00_60/ts_129244v180900p.pdf)
§§6.2.6 and 6.3.2–6.3.4. RLS is the simulator transport. The
[deterministic acceptance](nr-deterministic-integration-testing.md)
and [protected user-plane profile](../user-plane/nr-protected-user-plane.md)
retain their distinct evidence. Real-core status is tracked per profile
in the [capability matrix](../architecture/product-capability-matrix.md).
