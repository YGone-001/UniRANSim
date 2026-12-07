#!/usr/bin/env python3
"""Run the production LTE UE and eNB with an isolated SCTP MME and UDP gateway."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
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


@contextlib.contextmanager
def capture_drb(output):
    events = []
    failure = []
    stop_capture = threading.Event()

    def receive(sock):
        try:
            while not stop_capture.is_set():
                try:
                    packet, address = sock.recvfrom(4096)
                except TimeoutError:
                    continue
                if address[2] == socket.PACKET_OUTGOING or len(packet) < 46 or packet[9] != 17:
                    continue
                ihl = (packet[0] & 15) * 4
                if ihl != 20 or {int.from_bytes(packet[i:i + 2], "big") for i in (20, 22)} != {4996, 4997}:
                    continue
                frame = packet[ihl + 8:]
                if frame[:4] != b"UU\x01\x00" or frame[9] != 3 or frame[12:14] != b"\x01\x06":
                    continue
                if int.from_bytes(frame[10:12], "big") != len(frame) - 12:
                    raise RuntimeError("unexpected LTE Uu frame extent")
                amd = frame[14:]
                if not amd[0] & 0x80 or amd[0] & 0x5c:
                    continue  # STATUS or a segmented/concatenated AMD PDU
                pdcp = int.from_bytes(amd[2:4], "big")
                require(pdcp & 0xf000 == 0x8000, "unexpected LTE DRB12 PDCP header")
                events.append({
                    "timestamp_ns": time.monotonic_ns(), "direction": frame[8], "drb": 6,
                    "am_sn": int.from_bytes(amd[:2], "big") & 1023, "pdcp_sn": pdcp & 4095, "wire": frame.hex(),
                })
                require(len(events) < 512, "LTE modification exceeded its bounded DRB capture")
        except Exception as error:
            failure.append(error)

    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800)) as sock:
        sock.bind(("lo", 0x0800))
        sock.settimeout(.05)
        worker = threading.Thread(target=receive, args=(sock,))
        worker.start()
        try:
            yield events
        finally:
            stop_capture.set()
            worker.join(timeout=2)
            (output / "dedicated-uu-wire.json").write_text(json.dumps(events, indent=2) + "\n")
            if failure:
                raise failure[0]


def run_isolated(build, output, scenario, parent_netns, modify=False):
    require(os.geteuid() == 0 and os.readlink("/proc/self/ns/net") != parent_netns
            and socket.if_nameindex() == [(1, "lo")], "a fresh private network namespace is required")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=4)
    print(f"UNIRANSIM-LTE-DUAL-STACK-EXECUTED {scenario} {os.readlink('/proc/self/ns/net')}", flush=True)
    with contextlib.ExitStack() as owned, tempfile.TemporaryDirectory(prefix="uniransim-dual-lte-") as tmp:
        runtime = Path(tmp)
        logs = {}
        capture = owned.enter_context(capture_drb(output)) if modify else None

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
pdnType: { {'ipv4':'IPv4', 'ipv6':'IPv6', 'ipv4v6':'IPv4v6'}[scenario] }
enbLink: {{localAddress: 127.0.0.1, localPort: 4999, address: 127.0.0.2, port: 4998, tac: 1, timeoutMs: 15000}}
uu: {{localAddress: 127.0.0.1, localPort: 4996, address: 127.0.0.2, port: 4997}}
tun: {{required: true, namePrefix: iptest, mtu: 1400, routes: [10.70.1.9/32, 10.70.1.10/32, 10.70.1.11/32]}}
lifecycle: {{scenario: detach, triggerAfterMs: {15000 if modify else 6500}, procedureTimeoutMs: 5000}}
""")
        sock = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sock.bind(("127.0.0.3", 2152))
        commands = output / "bearer-commands"
        if modify:
            commands.mkdir()
        mme = start("lte-uu-user-plane-peer", "mme.log", "--mme-port", "36412", "--uu-port", "4997",
                    "--s1u-address", "127.0.0.2", "--sgw-address", "127.0.0.3",
                    "--ue-ip", "10.70.1.2", "--pdn-type", scenario, "--detach",
                    "--map-file", maps, "--ready-file", ready, "--result-file", mmelog, "--stop-file", stop_file,
                    *(("--bearer-commands", commands) if modify else ()))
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
        if scenario == "ipv4":
            device = tun_for("10.70.1.2")
        else:
            device = tunnel.discover(local, assigned, "2001:db8:400:1::/64", output / "ipv6-tun.json", negative=True)
        if modify:
            run_modification(owned, commands, enb, logs, mme, scenario, device, tunnel, output, capture)
        else:
            flows = [(assigned, "2001:db8:400:1::9", "production-lte-ipv6")]
            if scenario == "ipv4v6":
                require(tun_for("10.70.1.2") == device, "LTE dual-stack addresses belong to different TUNs")
                flows.append(("10.70.1.2", "10.70.1.9", "production-lte-ipv4"))
            else:
                tun_for("10.70.1.2", present=False)
            tunnel.probe_flows(device, flows)
            record_wire(output, tunnel)
        require(ue.wait(timeout=18) == 0, "production UE did not complete EPS detach")
        wait_marker(mme, mmelog, "release_complete=1")
        wait_marker(ue, logs["lte-ue"], "EPS Detach accepted")
        tun_for(assigned, present=False)
        tun_for(local, present=False)
        require(socket.if_nameindex() == [(1, "lo")], "an LTE TUN survived the detach")
        retired = (udp_packet("10.70.1.9", "10.70.1.2", 42009, 49152, b"post-release") if scenario == "ipv4" else
                   udp_packet("2001:db8:400:1::9", assigned, 42009, 49152, b"post-release"))
        tunnel.send(retired, evidence=False)
        wait_marker(enb, logs["lte-enb"], f"Dropped S1-U T-PDU for retired TEID 0x{tunnel.dl:08X}")
        radio = re.search(r"RLC state for LTE UE .* ebi=5 .* vrr=([0-9]+) .* txnew=([0-9]+)",
                          logs["lte-enb"].read_text(errors="replace"))
        minimum = 2 if modify else len(flows) + 1
        require(radio is not None and all(int(value) >= minimum for value in radio.groups()),
                "production LTE RLC did not record both directions for the probe traffic")
        stop_file.touch(exist_ok=False)
        require(mme.wait(timeout=5) == 0 and "result=COMPLETE" in mmelog.read_text(), "fixture MME failed")
        stop(enb)
        require(enb.returncode == 0 and "Released the SRB1 access and DRB user plane of LTE UE" in logs["lte-enb"].read_text(errors="replace"),
                "production eNB did not cleanly retire its access")
    sentinel = "UNIRANSIM-LTE-MODIFICATION-COMPLETE" if modify else "UNIRANSIM-LTE-DUAL-STACK-COMPLETE"
    print(f"{sentinel} {scenario}", flush=True)


def run_modification(owned, commands, enb, logs, mme, scenario, device, default, output, capture):
    windows = {}

    def step(name):
        windows[name] = time.monotonic_ns()
        (commands / (name + ".request")).touch(exist_ok=False)
        status = commands / (name + ".complete")
        wait_marker(mme, status, "last_nas_ul_count=", 3)
        mapping = dict(line.split("=") for line in status.read_text().splitlines())
        require(mapping["ebi"] == "6" and mapping["linked_ebi"] == "5", "unexpected dedicated PDN ownership")
        return int(mapping["sgw_teid"]), int(mapping["enb_teid"])

    def probe(tunnel, host, tag, wrong=None):
        flows = [("10.70.1.2", f"10.70.1.{host}", "lte-" + tag + "-v4")]
        if scenario == "ipv4v6":
            flows.append(("2001:db8:400:1::1234", f"2001:db8:400:1::{host:x}", "lte-" + tag + "-v6"))
        tunnel.probe_flows(device, flows, wrong_tunnel=wrong)
        require(socket.if_nametoindex(device) == original, "bearer modification recreated the owning TUN")

    original = socket.if_nametoindex(device)
    probe(default, 9, "initial-default")
    uplink_teid, downlink_teid = step("setup")
    wait_marker(enb, logs["lte-enb"], "DRB user plane ready for LTE UE 46001 EBI=6")
    dedicated = Tunnel(default.sock, default.peer, uplink_teid, downlink_teid)
    probe(dedicated, 9, "initial-dedicated")
    require(step("replace") == (uplink_teid, downlink_teid), "TFT replacement changed tunnel identity")
    probe(default, 9, "old-tft")
    probe(dedicated, 10, "replacement")
    require(step("invalid") == (uplink_teid, downlink_teid), "invalid TFT modified a tunnel")
    probe(dedicated, 10, "rejected-update")
    step("add")
    probe(dedicated, 11, "added-filter")
    step("delete")
    probe(default, 11, "deleted-filter")

    new_sock = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    new_sock.bind(("127.0.0.6", 2152))
    new_ul, new_dl = step("transport")
    require(new_dl == downlink_teid and new_ul != uplink_teid, "S1-U replacement changed the eNB address binding")
    moved = Tunnel(new_sock, default.peer, new_ul, new_dl)
    probe(moved, 10, "updated-peer", wrong=dedicated)
    probe(default, 9, "default-sibling")
    step("release")
    moved.send(udp_packet("10.70.1.10", "10.70.1.2", 42009, 49152, b"dedicated-released"), evidence=False)
    wait_marker(enb, logs["lte-enb"], f"Dropped S1-U T-PDU for retired TEID 0x{new_dl:08X}")
    probe(default, 10, "released-dedicated")
    record_wire(output, default, dedicated, moved)
    groups = [("setup", "replace"), ("replace", "invalid"), ("invalid", "add"),
              ("add", "delete"), ("transport", "release")]
    for direction in (0, 1):
        positions = [[event for event in capture
                      if event["direction"] == direction and
                      windows[first] <= event["timestamp_ns"] < windows[last]] for first, last in groups]
        require(all(positions) and all(
            max(event["pdcp_sn"] for event in a) < min(event["pdcp_sn"] for event in b) and
            max(event["am_sn"] for event in a) < min(event["am_sn"] for event in b)
            for a, b in zip(positions, positions[1:])), "LTE dedicated bearer PDCP/RLC sequence reset during modification")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=lambda path: Path(path).resolve())
    parser.add_argument("output", type=lambda path: Path(path).resolve())
    parser.add_argument("--scenario", choices=("ipv4", "ipv6", "ipv4v6"), required=True)
    parser.add_argument("--modify", action="store_true")
    parser.add_argument("--repeat", type=int, choices=(1, 3), default=3)
    parser.add_argument("--isolated-from", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if (args.modify and args.scenario == "ipv6") or (not args.modify and args.scenario == "ipv4"):
        parser.error("use IPv4 or IPv4v6 for --modify, or IPv6/IPv4v6 for the dual-stack regression")
    if args.isolated_from:
        run_isolated(args.build, args.output, args.scenario, args.isolated_from, args.modify)
        return
    args.output.mkdir(parents=True, exist_ok=False)
    for i in range(args.repeat):
        out = args.output / f"run-{i+1}"
        out.mkdir()
        subprocess.run(["unshare", "--net", "--pid", "--fork", "--kill-child", "--mount-proc", "--",
                        sys.executable, Path(__file__).resolve(), args.build, out,
                        "--scenario", args.scenario, "--isolated-from", os.readlink("/proc/self/ns/net"),
                        *(("--modify",) if args.modify else ())],
                       check=True, timeout=40)


if __name__ == "__main__":
    main()
