# NR RRC data radio bearer configuration

In the full bearer-aware profile the AMF sends a standalone NGAP PDU
Session Resource Setup after Initial Context Setup and authenticated RRC
Security Mode. Each supported request item has an IPv4 N3 endpoint, a
single non-GBR QFI, a protected NAS establishment accept, and a Security
Indication requiring confidentiality and integrity. The gNB NGAP task
stages the request and reserves a downlink TEID. RRC sends an actual UPER
RRCReconfiguration through protected SRB1. It carries RadioBearerConfig,
DRB-ToAddMod and SDAP mapping, plus the AM12 RLC bearer and logical
channel association in the master CellGroupConfig.

The UE validates the entire profile and checks the dedicated NAS accept
against the assigned PSI and QFI. RRC and NAS correlate the response
with the radio epoch and an internal transaction token. The UE emits
RRCReconfigurationComplete over protected SRB1 with the RRC transaction
identifier. The gNB checks that identifier and the pending epoch before
committing the bearer. NGAP publishes success and SecurityResult only
after the GTP task confirms it installed the complete tunnel batch.
The stand-alone release command uses RRCReconfiguration with DRB and RLC
logical-channel release lists. It can carry the corresponding protected
NAS Release Command. NGAP waits for the matching RRC completion and
removal of the GTP indexes and session limiter.

The supported setup and release use [TS 38.331 V18.4.0](https://www.etsi.org/deliver/etsi_ts/138300_138399/138331/18.04.00_60/ts_138331v180400p.pdf)
§5.3.5 and the associated ASN.1 information elements. This subset does
not implement DRB modification, mobility, reestablishment, split bearers,
or PDU session items embedded in Initial Context Setup. Timing failure
can trigger a context release, with cleanup spanning sibling sessions
under that context.

The gNB validates the complete setup batch before reserving DRB IDs 1–29.
A batch exceeding the available identities spends none. An issued
identity stays spent within the AS context, including after configuration
failure. The deterministic exhaustion case verifies protected sibling
delivery and COUNT continuity across a refused batch.
See the [real-core compatibility audit](../operations/nr-open5gs-interoperability.md)
for the setup and release boundaries of the Open5GS candidate.
