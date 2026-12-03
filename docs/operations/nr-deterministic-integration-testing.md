# NR deterministic integration testing

Build the combined configuration to obtain the production binaries and test peer.

```bash
cmake -S . -B cmake-build-nr-integration -DCMAKE_BUILD_TYPE=Release
cmake --build cmake-build-nr-integration --parallel 2 \
  --target nr-tests nr-gnb nr-ue nr-integration-peer
ctest --test-dir cmake-build-nr-integration -R 'nr/gnb/' --output-on-failure
sudo python3 tools/nr-deterministic-integration.py cmake-build-nr-integration \
  reports/evidence/nr-integration-local --repeat 3
```

The output path must be new. The runner uses an anonymous network/PID namespace
for each iteration, raises only its loopback interface, checks a real
`/dev/net/tun` and SCTP, and generates temporary synthetic configurations.
The production UE runs with CLI disabled and with `-r`, so TUN configuration
needs no host route-table file edits. Each application's UDP socket binds to
the assigned IPv4 address and to the session TUN. Destinations are unused peers
on the TUN links. Neither destination is a local address.

The C++ test peer provides a bounded AMF-side SCTP endpoint and a UPF-side UDP
endpoint. It verifies the N2 procedure and UE IDs, NAS COUNT and MAC, and
session setup, release and context release. At N3 it checks the GTP-U header,
TEID, QFI, IPv4/UDP addresses, ports and exact payload bytes. Each session
carries its own traffic. After releasing the first, the second still carries
traffic and rejects a probe above UE DL AMBR. A retired TEID probe requires an
explicit unknown-TEID observation from the production gNB. The peer and
runner verify that the UE received RRC Release, removed both TUNs, and that the
owned processes exited. The anonymous namespace is released when its process
tree exits.

The per-run evidence directory retains process logs and production/fixture
binary hashes. Both `UNIRANSIM-NR-INTEGRATION-EXECUTED` and
`UNIRANSIM-NR-INTEGRATION-COMPLETE` must appear for each successful invocation.
The hosted coverage job runs three independent iterations before collecting
gcov data from normal production process exit. The sanitizer job runs the
same production scenario once under ASan+UBSan. Ordinary gNB doctests run
without root. All jobs are blocking, and the standalone build matrix verifies
the required binaries and absence of archives from the other RAT.

See the [verified registration profile](../protocols/nr-registration-pdu-session-runtime.md)
and the [GTP-U lifecycle](../user-plane/nr-gtpu-session-lifecycle.md). Keep the
runner inside its isolated test environment. It has no dependency on a shared
EPC or 5GC.
