#!/usr/bin/env python3
"""Run the production NR acceptance scenario in fresh anonymous Linux namespaces."""

import argparse
import hashlib
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time

GNB = """mcc: '999'
mnc: '70'
nci: '0x000000010'
idLength: 32
tac: 1
linkIp: 127.0.0.2
ngapIp: 127.0.0.2
gtpIp: 127.0.0.2
amfConfigs:
  - address: 127.0.0.3
    port: 38412
slices:
  - sst: 1
ignoreStreamIds: false
"""
UE = """supi: 'imsi-999700000070001'
mcc: '999'
mnc: '70'
protectionScheme: 0
routingIndicator: '0000'
key: '00112233445566778899aabbccddeeff'
op: 'ffeeddccbbaa99887766554433221100'
opType: 'OPC'
amf: '8000'
imei: '356938035643803'
imeiSv: '4370816125816151'
tunName: nrtest
tunNetmask: '255.255.255.0'
useNamespace: false
gnbSearchList: [127.0.0.2]
uacAic: {mps: false, mcs: false}
uacAcc: {normalClass: 0, class11: false, class12: false, class13: false, class14: false, class15: false}
sessions:
  - {type: 'IPv4', apn: 'alpha', slice: {sst: 1}}
  - {type: 'IPv4', apn: 'beta', slice: {sst: 1}}
configured-nssai: [{sst: 1}]
default-nssai: [{sst: 1}]
integrity: {IA1: false, IA2: true, IA3: false}
ciphering: {EA1: false, EA2: true, EA3: false}
integrityMaxRate: {uplink: 'full', downlink: 'full'}
"""

BINARIES = ("nr-gnb", "nr-ue", "nr-integration-peer")


def read_log(path):
    return path.read_text(errors="replace")


def wait_for(producer, path, marker, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if marker in read_log(path):
            return
        if producer.poll() is not None:
            raise RuntimeError(f"{path.name} exited while waiting for {marker}")
        time.sleep(0.02)
    raise TimeoutError(f"{path.name} did not emit {marker}")


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
            raise
    if child.returncode:
        raise RuntimeError(f"{Path(child.args[0]).name} exited {child.returncode}")


def run_isolated(build, output, parent_namespace, runtime):
    if os.geteuid() or parent_namespace == os.readlink("/proc/self/ns/net"):
        raise RuntimeError("requires root in a new network namespace")
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("expected only loopback in the acceptance namespace")
    if not stat.S_ISCHR(os.stat("/dev/net/tun").st_mode):
        raise RuntimeError("/dev/net/tun is not a character device")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP):
        pass
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=5)
    print(f"UNIRANSIM-NR-INTEGRATION-EXECUTED {os.readlink('/proc/self/ns/net')}", flush=True)
    for kind, config in (("gnb", GNB), ("ue", UE)):
        path = runtime / f"{kind}.yaml"
        path.write_text(config)
        path.chmod(0o600)
    children = []

    def start(binary, log, *args, input_pipe=False):
        with (output / log).open("xb") as stream:
            child = subprocess.Popen(
                [build / binary, *args], cwd=runtime, stdout=stream,
                stderr=subprocess.STDOUT, stdin=subprocess.PIPE if input_pipe else subprocess.DEVNULL,
            )
        children.append(child)
        return child

    try:
        peer_log = output / "peer.log"
        peer = start("nr-integration-peer", peer_log.name, input_pipe=True)
        wait_for(peer, peer_log, "NR-CORE-PEER-READY", 4)
        gnb_log = output / "gnb.log"
        gnb = start("nr-gnb", gnb_log.name, "-l", "-c", "gnb.yaml")
        wait_for(peer, peer_log, "NG-SETUP", 8)
        ue_log = output / "ue.log"
        ue = start("nr-ue", ue_log.name, "-l", "-r", "-c", "ue.yaml")
        wait_for(peer, peer_log, "NR-UE-CONTEXT-RELEASE", 35)
        if gnb.poll() is not None or ue.poll() is not None:
            raise RuntimeError("a production process exited before shutdown")
        wait_for(ue, ue_log, "RRC Release received", 3)
        if "Paging received" not in read_log(gnb_log):
            raise RuntimeError("NGAP Paging did not reach the production gNB")
        stop(ue)
        stop(gnb)
        peer.stdin.write(b"q")
        peer.stdin.close()
        if peer.wait(timeout=5):
            raise RuntimeError("core peer cleanup acknowledgement failed")
        evidence = read_log(peer_log)
        for marker in ("NR-N3-ECHO", "NR-NAS-AUTHENTICATION-SECURITY", "NR-PRODUCTION-REGISTRATION",
                       "NR-PDU-SESSION psi=1", "NR-PDU-SESSION psi=2",
                       "NR-N3-UPLINK psi=1", "NR-N3-UPLINK psi=2", "NR-N3-DOWNLINK psi=1",
                       "NR-N3-DOWNLINK psi=2", "NR-MULTI-SESSION-ISOLATION",
                       "NR-TUN-REMOVED psi=1", "NR-TUN-REMOVED psi=2"):
            if marker not in evidence:
                raise RuntimeError(f"incomplete peer evidence: {marker}")
        for line in evidence.splitlines():
            if line.startswith("NR-PDU-SESSION "):
                teid = line.split("dl-teid=", 1)[1].split()[0]
                if f"TEID {teid} not found on GTP-U Downlink" not in read_log(gnb_log):
                    raise RuntimeError(f"gNB did not observe retired TEID {teid}")
        if "MM-REGISTERED/NORMAL-SERVICE" not in read_log(ue_log):
            raise RuntimeError("production UE did not log registered service")
        if socket.if_nameindex() != [(1, "lo")]:
            raise RuntimeError("a virtual interface was left behind")
    finally:
        for child in reversed(children):
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
            if child.stdin and not child.stdin.closed:
                child.stdin.close()
    print("UNIRANSIM-NR-INTEGRATION-COMPLETE: both sessions, UE context, processes and TUNs cleaned", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--repeat", type=int, choices=(1, 3), default=3)
    parser.add_argument("--isolated-from", help=argparse.SUPPRESS)
    parser.add_argument("--runtime-dir", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    build, output = args.build.resolve(), args.output.resolve()
    if args.isolated_from:
        if args.runtime_dir is None:
            parser.error("isolated run requires its parent-owned runtime directory")
        run_isolated(build, output, args.isolated_from, args.runtime_dir)
        return

    for name in BINARIES:
        binary = build / name
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"required production or fixture binary unavailable: {binary}")
    output.mkdir(parents=True, exist_ok=False)
    with (output / "binaries.sha256").open("w") as evidence:
        for name in BINARIES:
            evidence.write(f"{hashlib.sha256((build / name).read_bytes()).hexdigest()}  {name}\n")

    for i in range(1, args.repeat + 1):
        run = output / f"run-{i}"
        run.mkdir()
        print(f"NR deterministic integration {i}/{args.repeat}", flush=True)
        with tempfile.TemporaryDirectory(prefix="uniransim-nr-") as runtime:
            command = ["unshare", "--net", "--pid", "--fork", "--kill-child", "--mount-proc", "--",
                       sys.executable, Path(__file__).resolve(), build, run, "--runtime-dir", runtime,
                       "--isolated-from", os.readlink("/proc/self/ns/net")]
            subprocess.run(command, check=True, timeout=75)


if __name__ == "__main__":
    main()
