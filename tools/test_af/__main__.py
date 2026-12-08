"""Offline CLI for the test AF. Encodes Rx/N5 policy requests without a core.

Live use is intentionally NOT enabled here: real-core AF operations require an
explicit owner authorization for AF identity, Diameter peer and PCF permissions
(see reports/dual-rat-real-core-additional-policy-authorization.md). This module
never opens a socket unless a caller passes --peer with an enabled transport.
"""
from __future__ import annotations

import argparse

from . import diameter as d
from .n5 import N5Request, MediaComponent as N5Media
from .rx import Flow, MediaComponent as RxMedia, RxRequest


def rx_encoder(args) -> bytes:
    flow = Flow(direction=args.direction, destination=args.destination,
                protocol=args.protocol, destination_port=args.port)
    media = RxMedia(number=1, media_type=d.MEDIA_TYPE_DATA,
                    qos_reference=args.qos_reference, flows=[flow])
    request = RxRequest(session_id=args.session_id, imsi=args.imsi, ue_address=args.ue_address,
                        af_application_id=args.af_app_id, origin_host=args.origin_host,
                        origin_realm=args.origin_realm, destination_realm=args.realm,
                        media=[media])
    return request.aar()


def n5_encoder(args) -> bytes:
    flow = f"permit {args.direction} {args.protocol} to {args.destination} {args.port}"
    media = N5Media(med_comp_n=1, med_type="DATA", qos_reference=args.qos_reference, flows=[flow])
    request = N5Request(af_app_id=args.af_app_id, dnn=args.dnn, notif_uri=args.notif_uri,
                        ue_ipv4=args.ue_address, media=[media])
    return request.create_body()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="test_af", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("encode-rx", "encode-n5"):
        item = sub.add_parser(name)
        item.add_argument("--session-id", default="uniransim-test-af;1")
        item.add_argument("--af-app-id", default="uniransim-test-af")
        item.add_argument("--imsi", default="")
        item.add_argument("--ue-address", default="")
        item.add_argument("--destination", default="10.45.0.1")
        item.add_argument("--direction", default="out", choices=("in", "out"))
        item.add_argument("--protocol", default="17")
        item.add_argument("--port", type=int, default=42009)
        item.add_argument("--qos-reference", default="standard-data")
        item.add_argument("--origin-host", default="uniransim-test-af.example")
        item.add_argument("--origin-realm", default="example.org")
        item.add_argument("--realm", default="example.org")
        item.add_argument("--dnn", default="cmnet")
        item.add_argument("--notif-uri", default="http://127.0.0.1:9999/notify")
    args = parser.parse_args(argv)
    wire = rx_encoder(args) if args.command == "encode-rx" else n5_encoder(args)
    import sys
    sys.stdout.buffer.write(wire if isinstance(wire, bytes) else wire)
    sys.stdout.buffer.write(b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
