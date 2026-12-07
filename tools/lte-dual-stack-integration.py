#!/usr/bin/env python3
"""Run the production LTE UE and eNB with an isolated SCTP MME and UDP gateway."""

import argparse
import contextlib
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

from dual_stack_fixture import Tunnel, record_wire, require, tun_for, udp_packet


def wait_marker(proc, path, expected, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and expected in path.read_text(errors="replace"):
            return
        require(proc.poll() is None, f"{path.name} exited before {expected}")
        time.sleep(.04)
    raise TimeoutError(f"{path.name} did not reach {expected}")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def run_isolated(build, output, scenario, parent_netns):
    require(os.geteuid() == 0 and os.readlink("/proc/self/ns/net") != parent_netns
            and socket.if_nameindex() == [(1, "lo")], "a fresh private network namespace is required")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=4)
    print(f"UNIRANSIM-LTE-DUAL-STACK-EXECUTED {scenario} {os.readlink('/proc/self/ns/net')}", flush=True)
    with contextlib.ExitStack() as owned, tempfile.TemporaryDirectory(prefix="uniransim-dual-lte-") as tmp:
        runtime = Path(tmp)
        logs = {}

        def start(binary, log, *args):
            path = output / log
            with path.open("x") as f:
                child = subprocess.Popen([build / binary, *args], cwd=runtime, stdout=f, stderr=subprocess.STDOUT)
            owned.callback(stop, child)
            logs[binary] = path
            return child

        mmelog = output / "mme-result.txt"
        maps = output / "s1u-map.txt"
        ready = output / "mme-ready.txt"
        stop_file = runtime / "stop"
        enb_config, ue_config = runtime / "enb.yaml", runtime / "ue.yaml"
        enb_config.write_text("""mcc: '460'
mnc: '02'
enbId: 1
tac: 1
s1apIp: 127.0.0.2
mme: {address: 127.0.0.1, port: 36412}
pagingDrx: 128
uu: {address: 127.0.0.2, port: 4997}
ueLink: {address: 127.0.0.2, port: 4998}
s1u: {address: 127.0.0.2, port: 2152, allowLoopback: true}
""")
        ue_config.write_text(f"""imsi: '460020000000400'
mcc: '460'
mnc: '02'
ueId: 46001
k: '00112233445566778899aabbccddeeff'
opc: '00112233445566778899aabbccddeeff'
amf: '8000'
initialSqn: '000000000001'
pdnType: { {'ipv6':'IPv6', 'ipv4v6':'IPv4v6'}[scenario] }
enbLink: {{localAddress: 127.0.0.1, localPort: 4999, address: 127.0.0.2, port: 4998, tac: 1, timeoutMs: 15000}}
uu: {{localAddress: 127.0.0.1, localPort: 4996, address: 127.0.0.2, port: 4997}}
tun: {{required: true, namePrefix: iptest, mtu: 1400, routes: [10.70.1.9/32]}}
lifecycle: {{scenario: detach, triggerAfterMs: 6500, procedureTimeoutMs: 5000}}
""")
        sock = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sock.bind(("127.0.0.3", 2152))
        mme = start("lte-uu-user-plane-peer", "mme.log", "--mme-port", "36412", "--uu-port", "4997",
                    "--s1u-address", "127.0.0.2", "--sgw-address", "127.0.0.3",
                    "--ue-ip", "10.70.1.2", "--pdn-type", scenario, "--detach",
                    "--map-file", maps, "--ready-file", ready, "--result-file", mmelog, "--stop-file", stop_file)
        wait_marker(mme, ready, "ready", 3)
        enb = start("lte-enb", "enb.log", "-c", enb_config)
        wait_marker(enb, logs["lte-enb"], "S1 Setup accepted")
        ue = start("lte-ue", "ue.log", "-c", ue_config)
        wait_marker(mme, mmelog, "registered=1")
        wait_marker(enb, logs["lte-enb"], "DRB user plane ready for LTE UE")
        wait_marker(enb, logs["lte-enb"], "selected integrity=2 ciphering=2 up-ciphering=2")
        mapping = dict(line.split("=", 1) for line in maps.read_text().splitlines())
        require(mapping["ebi"] == "5", "unexpected negotiated EPS bearer identity")
        tunnel = Tunnel(sock, ("127.0.0.2", 2152), int(mapping["sgw_teid"]), int(mapping["enb_teid"]))
        local, assigned = "fe80::1234", "2001:db8:400:1::1234"
        device = tunnel.discover(local, assigned, "2001:db8:400:1::/64", output / "ipv6-tun.json", negative=True)
        flows = [(assigned, "2001:db8:400:1::9", "production-lte-ipv6")]
        if scenario == "ipv4v6":
            require(tun_for("10.70.1.2") == device, "LTE dual-stack addresses belong to different TUNs")
            flows.append(("10.70.1.2", "10.70.1.9", "production-lte-ipv4"))
        else:
            tun_for("10.70.1.2", present=False)
        tunnel.probe_flows(device, flows)
        record_wire(output, tunnel)
        require(ue.wait(timeout=12) == 0, "production UE did not complete EPS detach")
        wait_marker(mme, mmelog, "release_complete=1")
        wait_marker(ue, logs["lte-ue"], "EPS Detach accepted")
        tun_for(assigned, present=False)
        tun_for(local, present=False)
        require(socket.if_nameindex() == [(1, "lo")], "an LTE TUN survived the detach")
        tunnel.send(udp_packet("2001:db8:400:1::9", assigned, 42009, 49152, b"post-release"), evidence=False)
        wait_marker(enb, logs["lte-enb"], f"Dropped S1-U T-PDU for retired TEID 0x{tunnel.dl:08X}")
        radio = re.search(r"RLC state for LTE UE .* ebi=5 .* vrr=([0-9]+) .* txnew=([0-9]+)",
                          logs["lte-enb"].read_text(errors="replace"))
        require(radio is not None and all(int(value) >= len(flows) + 1 for value in radio.groups()),
                "production LTE RLC did not record both directions for UDP and router discovery")
        stop_file.touch(exist_ok=False)
        require(mme.wait(timeout=5) == 0 and "result=COMPLETE" in mmelog.read_text(), "fixture MME failed")
        stop(enb)
        require(enb.returncode == 0 and "Released the SRB1 access and DRB user plane of LTE UE" in logs["lte-enb"].read_text(errors="replace"),
                "production eNB did not cleanly retire its access")
    print(f"UNIRANSIM-LTE-DUAL-STACK-COMPLETE {scenario}", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=lambda path: Path(path).resolve())
    parser.add_argument("output", type=lambda path: Path(path).resolve())
    parser.add_argument("--scenario", choices=("ipv6", "ipv4v6"), required=True)
    parser.add_argument("--repeat", type=int, choices=(1, 3), default=3)
    parser.add_argument("--isolated-from", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.isolated_from:
        run_isolated(args.build, args.output, args.scenario, args.isolated_from)
        return
    args.output.mkdir(parents=True, exist_ok=False)
    for i in range(args.repeat):
        out = args.output / f"run-{i+1}"
        out.mkdir()
        subprocess.run(["unshare", "--net", "--pid", "--fork", "--kill-child", "--mount-proc", "--",
                        sys.executable, Path(__file__).resolve(), args.build, out,
                        "--scenario", args.scenario, "--isolated-from", os.readlink("/proc/self/ns/net")],
                       check=True, timeout=40)


if __name__ == "__main__":
    main()
