#!/usr/bin/env python3
"""Run the production NR acceptance scenario in fresh anonymous Linux namespaces."""

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time

from nr_fixture_bearer import RRC_CONFIG_FAULTS, Relay, verify_barred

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

DATA_CONTROL_FAULTS = ("drb-timeout", "drb-transaction", "drb-release-config", "drb-nas-qfi") + RRC_CONFIG_FAULTS
DATA_FAULTS = ("drb-loss", "drb-tamper", "drb-pressure", "drb-profile-mismatch") + DATA_CONTROL_FAULTS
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


def run_isolated(build, output, parent_namespace, runtime, bearer_aware, scenario, full):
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
    establish_via_cli = full and scenario == "success"
    if establish_via_cli:
        # nr-cli prunes entries unknown to its PID namespace. Give it a private table.
        table = Path("/tmp/UERANSIM.proc-table")
        table.mkdir(exist_ok=True)
        if table.is_symlink():
            raise RuntimeError("CLI process table must be a directory")
        private_table = runtime / "proc-table"
        private_table.mkdir(mode=0o700)
        subprocess.run(["mount", "--bind", private_table, table], check=True, timeout=5)
    for kind, config in (("gnb", GNB), ("ue", UE)):
        if establish_via_cli and kind == "ue":
            config = config.replace("  - {type: 'IPv4', apn: 'beta', slice: {sst: 1}}\n", "")
        path = runtime / f"{kind}.yaml"
        if bearer_aware and kind == "ue":
            config = config.replace("gnbSearchList: [127.0.0.2]", "gnbSearchList: [127.0.0.4]")
        enabled = bearer_aware and not (kind == "ue" and scenario == "mismatch")
        profile = "rlsFullBearer" if full else "rlsBearerAware"
        if kind == "ue" and scenario == "drb-profile-mismatch":
            profile = "rlsBearerAware"
        path.write_text(config + (f"{profile}: true\n" if enabled else ""))
        path.chmod(0o600)
    children = []

    def start(binary, log, *args, input_pipe=False):
        environment = os.environ.copy()
        environment.pop("UNIRANSIM_NR_FIXTURE_PROFILE", None)
        environment.pop("UNIRANSIM_NR_FIXTURE_DATA_SCENARIO", None)
        if binary == "nr-integration-peer" and bearer_aware:
            environment["UNIRANSIM_NR_FIXTURE_PROFILE"] = "success" if scenario in (
                "success", "loss", "release-pending", "mismatch") else scenario
            if full:
                environment["UNIRANSIM_NR_FIXTURE_PROFILE"] = "full"
                environment["UNIRANSIM_NR_FIXTURE_DATA_SCENARIO"] = scenario
        with (output / log).open("xb") as stream:
            child = subprocess.Popen(
                [build / binary, *args], cwd=runtime, stdout=stream,
                stderr=subprocess.STDOUT, stdin=subprocess.PIPE if input_pipe else subprocess.DEVNULL,
                env=environment,
            )
        children.append(child)
        return child

    with contextlib.ExitStack() as cleanup:
        cleanup.callback(cleanup_children, children)
        relay = cleanup.enter_context(Relay(output, scenario, full, runtime / "as-reference.key", build / "nr-integration-peer")) if bearer_aware else None
        peer_log = output / "peer.log"
        peer = start("nr-integration-peer", peer_log.name, input_pipe=True)
        wait_for(peer, peer_log, "NR-CORE-PEER-READY", 4)
        gnb_log = output / "gnb.log"
        gnb = start("nr-gnb", gnb_log.name, "-l", "-c", "gnb.yaml")
        if scenario == "barred":
            wait_for(peer, peer_log, "NG-SETUP-HELD", 8)
            result = verify_barred()
            (output / "rrc-reject.json").write_text(json.dumps(result) + "\n")
            stop(gnb)
            peer.stdin.write(b"q")
            peer.stdin.close()
            if peer.wait(timeout=5):
                raise RuntimeError("barred fixture cleanup failed")
            print("UNIRANSIM-NR-BEARER-NEGATIVE-COMPLETE barred", flush=True)
            return
        wait_for(peer, peer_log, "NG-SETUP", 8)
        ue_log = output / "ue.log"
        ue_args = ("-r", "-c", "ue.yaml")
        ue = start("nr-ue", ue_log.name, *(ue_args if establish_via_cli else ("-l", *ue_args)))

        def establish_beta_from_cli():
            subprocess.run(
                [build / "nr-cli", "imsi-999700000070001", "-e", "ps-establish IPv4 --dnn beta --sst 1"],
                cwd=runtime, check=True, timeout=6,
            )

        if establish_via_cli:
            wait_for(peer, peer_log, "NR-PRODUCTION-REGISTRATION", 12)
            establish_beta_from_cli()
            wait_for(peer, peer_log, "NR-PDU-SESSION psi=2 dnn=beta", 8)
        if scenario in DATA_CONTROL_FAULTS:
            wait_for(peer, peer_log, "NR-DRB-FAILED-SETUP-CLEANED", 15)
            if scenario == "drb-release-config":
                wait_for(gnb, gnb_log, "UE Context Release Command received", 5)
                # The same RLC delivery can reach NAS as configuration followed by release.
                # The UE application drains its queue independently of NGAP completion.
                wait_for(ue, ue_log, "NR UE session release applied PSI=1", 5)
                for line in read_log(ue_log).splitlines():
                    if ("Connection setup for PDU session[1] is successful" in line and
                            ", 10.70.1.2]" not in line):
                        raise RuntimeError("released PSI used an address other than its accepted NAS address")
            else:
                wait_for(gnb, gnb_log, "NR DRB RRCReconfiguration timed out", 5)
            wait_for(gnb, gnb_log, "NR signalling bearer resources cleared", 5)
            if scenario == "drb-transaction":
                wait_for(gnb, gnb_log, "NR DRB RRCReconfigurationComplete transaction mismatch", 5)
            if scenario in RRC_CONFIG_FAULTS:
                wait_for(ue, ue_log, "NR UE refused unsupported DRB configuration", 5)
            if scenario == "drb-nas-qfi":
                wait_for(ue, ue_log, "NR NAS rejected PDU session/DRB QFI mismatch", 5)
            if ("NR-PDU-SESSION psi=" in read_log(peer_log) or
                    any(event[0] == "drb-amd" for event in relay.events) or
                    (scenario != "drb-nas-qfi" and not any(event[0] == scenario for event in relay.events)) or
                    socket.if_nameindex() != [(1, "lo")]):
                raise RuntimeError("failed DRB negotiation committed forwarding or leaked a TUN")
            stop(ue)
            stop(gnb)
            peer.stdin.write(b"q")
            peer.stdin.close()
            if peer.wait(timeout=5):
                raise RuntimeError("DRB control-fault peer cleanup failed")
            print(f"UNIRANSIM-NR-DRB-NEGATIVE-COMPLETE {scenario}", flush=True)
            return
        if scenario == "drb-profile-mismatch":
            verify_negative("mismatch", relay, peer, peer_log, ue, ue_log, gnb, gnb_log)
            return
        if bearer_aware and not full and scenario not in ("success", "loss", "release-pending"):
            verify_negative(scenario, relay, peer, peer_log, ue, ue_log, gnb, gnb_log)
            return
        if establish_via_cli:
            wait_for(peer, peer_log, "NR-TUN-REMOVED psi=2", 30)
            establish_beta_from_cli()
        wait_for(peer, peer_log, "NR-UE-CONTEXT-RELEASE", 35)
        if gnb.poll() is not None or ue.poll() is not None:
            raise RuntimeError("a production process exited before shutdown")
        wait_for(ue, ue_log, "RRC Release received", 3)
        if "Paging received" not in read_log(gnb_log):
            raise RuntimeError("NGAP Paging did not reach the production gNB")
        if bearer_aware:
            wait_for(gnb, gnb_log, "NR signalling bearer resources cleared", 4)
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
        if bearer_aware:
            relay.verify_success(runtime / "as-reference.key")
            if scenario in ("success", "loss"):
                for marker in ("NR RLS rejected invalid bearer frame", "NR RLS rejected stale or misbound SRB1 frame",
                               "NR RLS dedicated frame rejected for configured radio profile"):
                    if marker not in read_log(gnb_log):
                        raise RuntimeError(f"missing production ingress refusal: {marker}")
            for log, markers in (
                (ue_log, ("NR SRB0 TM received CCCH", "NR SRB1 configured from RRCSetup",
                          "NR AS uplink Complete sealed", "NR SRB1 DL DCCH delivered protected=1")),
                (gnb_log, ("NR SRB0 TM received CCCH", "NR SRB1 PDCP12 AM12 SetupComplete accepted",
                           "NR AS downlink Command sealed", "NR AS active", "protected=1",
                           "NR signalling bearer resources cleared")),
                (peer_log, ("NR-INITIAL-CONTEXT-CONFIRMED UL-NAS-SMC-COUNT=0",)),
            ):
                for marker in markers:
                    if marker not in read_log(log):
                        raise RuntimeError(f"missing bearer-aware evidence in {log.name}: {marker}")
            print("UNIRANSIM-NR-BEARER-SECURITY-COMPLETE", flush=True)
        if full:
            relay.data.verify(runtime / "as-reference.key", evidence)
            if scenario == "drb-pressure" and ("NR UE DRB admission refused PSI=1" not in read_log(ue_log) or
                                               "NR-DRB-ADMISSION-RECOVERED" not in evidence):
                raise RuntimeError("production DRB admission refusal and recovery were not both observed")
            for marker in ("NR full bearer profile refused raw user DATA", "NR full profile refused inconsistent N3 QFI",
                           "NR gNB refused unbound DRB frame"):
                if marker not in read_log(gnb_log):
                    raise RuntimeError(f"missing DRB production refusal: {marker}")
            print("UNIRANSIM-NR-PROTECTED-USER-PLANE-COMPLETE", flush=True)
        if socket.if_nameindex() != [(1, "lo")]:
            raise RuntimeError("a virtual interface was left behind")
    print("UNIRANSIM-NR-INTEGRATION-COMPLETE: both sessions, UE context, processes and TUNs cleaned", flush=True)


def cleanup_children(children):
    for child in reversed(children):
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)
        if child.stdin and not child.stdin.closed:
            child.stdin.close()


def verify_negative(scenario, relay, peer, peer_log, ue, ue_log, gnb, gnb_log):
    if scenario == "mismatch":
        wait_for(ue, ue_log, "NR RLS profile mismatch", 5)
        wait_for(gnb, gnb_log, "NR RLS profile mismatch", 5)
    elif scenario == "protected-mac":
        wait_for(gnb, gnb_log, "NR AS active", 12)
        wait_for(ue, ue_log, "NR SRB1 downlink integrity check failed", 5)
        wait_for(peer, peer_log, "NR-PROTECTED-REGISTRATION-REJECTED", 5)
        wait_for(gnb, gnb_log, "NR signalling bearer resources cleared", 5)
    else:
        wait_for(peer, peer_log, "NR-INITIAL-CONTEXT-SECURITY-FAILURE", 12)
        wait_for(gnb, gnb_log, "NR signalling bearer resources cleared", 5)
        if scenario in ("command-mac", "unsupported-command", "wrong-key"):
            wait_for(ue, ue_log, "NR SecurityModeCommand refused before activation", 5)
        if scenario == "unsupported-command":
            wait_for(ue, ue_log, "reason=unsupported-algorithms", 5)
        if scenario in ("timeout", "transaction"):
            wait_for(gnb, gnb_log, "NR AS security procedure timed out", 5)
        if scenario == "transaction":
            wait_for(gnb, gnb_log, "NR AS security response transaction mismatch", 5)
    if scenario == "command-mac":
        wait_for(gnb, gnb_log, "RRC Setup for UE[2]", 2)
        relay.probe_neighbor()
        wait_for(gnb, gnb_log, "NR RLS ignored duplicate SRB0 with existing SRB1 UE[2]", 2)
        wait_for(gnb, gnb_log, "NR signalling bearer resources cleared UE[2]", 5)
        relay.probe_neighbor()
        wait_for(gnb, gnb_log, "NR RLS rejected stale SRB0 epoch UE[2]", 2)
        relay.probe_neighbor(epoch=2)
        deadline = time.monotonic() + 2
        while read_log(gnb_log).count("RRC Setup for UE[2]") < 2:
            if time.monotonic() >= deadline:
                raise RuntimeError("neighbor did not establish a newer radio epoch after cleanup")
            time.sleep(0.02)
    if ((scenario != "protected-mac" and "NR AS active" in read_log(gnb_log)) or
            "NR-PRODUCTION-REGISTRATION" in read_log(peer_log) or
            "protected=1" in read_log(gnb_log) or socket.if_nameindex() != [(1, "lo")]):
        raise RuntimeError(f"unauthorized protected signaling or leaked TUN in {scenario}")
    stop(ue)
    stop(gnb)
    if scenario != "mismatch":
        peer.stdin.write(b"q")
        peer.stdin.close()
        if peer.wait(timeout=5):
            raise RuntimeError("negative fixture cleanup failed")
    print(f"UNIRANSIM-NR-BEARER-NEGATIVE-COMPLETE {scenario}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--repeat", type=int, choices=(1, 3), default=3)
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--bearer-aware", action="store_true")
    profiles.add_argument("--full-bearer", action="store_true")
    parser.add_argument("--scenario", default="success", choices=("success", "loss", "mismatch",
                        "command-mac", "unsupported-command", "transaction", "timeout", "wrong-key",
                        "missing-key", "capability", "release-pending", "protected-mac", "barred") + DATA_FAULTS)
    parser.add_argument("--isolated-from", help=argparse.SUPPRESS)
    parser.add_argument("--runtime-dir", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.full_bearer and args.scenario not in ("success", *DATA_FAULTS):
        parser.error("this scenario belongs to the SRB-aware profile")
    if not args.full_bearer and args.scenario in DATA_FAULTS:
        parser.error("DRB faults require the full bearer profile")
    if args.scenario != "success" and not (args.bearer_aware or args.full_bearer):
        parser.error("fault scenarios require bearer-aware profile")
    build, output = args.build.resolve(), args.output.resolve()
    if args.isolated_from:
        if args.runtime_dir is None:
            parser.error("isolated run requires its parent-owned runtime directory")
        run_isolated(build, output, args.isolated_from, args.runtime_dir,
                     args.bearer_aware or args.full_bearer, args.scenario, args.full_bearer)
        return

    binaries = (*BINARIES, "nr-cli") if args.full_bearer and args.scenario == "success" else BINARIES
    for name in binaries:
        binary = build / name
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"required production or fixture binary unavailable: {binary}")
    output.mkdir(parents=True, exist_ok=False)
    with (output / "binaries.sha256").open("w") as evidence:
        for name in binaries:
            evidence.write(f"{hashlib.sha256((build / name).read_bytes()).hexdigest()}  {name}\n")

    for i in range(1, args.repeat + 1):
        run = output / f"run-{i}"
        run.mkdir()
        print(f"NR deterministic integration {i}/{args.repeat}", flush=True)
        with tempfile.TemporaryDirectory(prefix="uniransim-nr-") as runtime:
            command = ["unshare", "--net", "--pid", "--fork", "--kill-child", "--mount-proc", "--",
                       sys.executable, Path(__file__).resolve(), build, run, "--runtime-dir", runtime,
                       "--isolated-from", os.readlink("/proc/self/ns/net")]
            if args.full_bearer:
                command += ["--full-bearer", "--scenario", args.scenario]
            elif args.bearer_aware:
                command += ["--bearer-aware", "--scenario", args.scenario]
            subprocess.run(command, check=True, timeout=75)


if __name__ == "__main__":
    main()
