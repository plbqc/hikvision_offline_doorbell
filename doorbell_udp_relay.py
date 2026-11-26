#!/usr/bin/env python3
"""
doorbell_udp_relay.py

Listens for the "DOORBELL_PRESS\n" UDP packet sent by the patched HSDB2
doorbell firmware (fired directly from the button-event dispatch code,
independent of the cloud/DAS channel) and relays it to a Home Assistant
webhook.

Run this on the same machine where Home Assitant is running

Usage:
    python3 doorbell_udp_relay.py \
        --listen 0.0.0.0:40000 \
        --webhook http://10.0.1.50:8123/api/webhook/doorbell_press \
        --dedupe-window 2.0
"""

import argparse
import socket
import threading
import time
import urllib.request
import urllib.error
import sys
import json
from datetime import datetime, timezone


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    print(f"[{ts}] {msg}", flush=True)


def post_json(url: str, payload: dict, timeout: float = 5.0) -> None:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            log(f"webhook POST -> {url} status={resp.status}")
    except urllib.error.HTTPError as e:
        log(f"webhook POST -> {url} HTTP error {e.code}: {e.reason}")
    except urllib.error.URLError as e:
        log(f"webhook POST -> {url} failed: {e.reason}")
    except Exception as e:
        log(f"webhook POST -> {url} unexpected error: {e}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--listen",
        default="0.0.0.0:40000",
        help="UDP bind address:port to listen on (default: 0.0.0.0:40000, "
             "matching the firmware patch's hardcoded destination port)",
    )
    ap.add_argument(
        "--webhook",
        required=True,
        help="Home Assistant webhook URL to POST to on each press "
             "(e.g. http://10.0.1.50:8123/api/webhook/doorbell_press)",
    )
    ap.add_argument(
        "--expect",
        default="DOORBELL_PRESS",
        help="Expected payload prefix from the firmware (default: DOORBELL_PRESS). "
             "Any UDP packet starting with this is treated as a valid press; "
             "anything else is logged and ignored.",
    )
    ap.add_argument(
        "--quiet-period",
        "--dedupe-window",
        dest="quiet_period",
        type=float,
        default=10.0,
        help="Burst-collapse: after a press fires, stay muted until this many "
             "seconds of SILENCE pass. Every retry packet (the firmware re-sends "
             "while an offline upload retries) pushes the mute out, so one press = "
             "one fire no matter how long the retry burst lasts. A genuine second "
             "ring, which arrives after real silence, still fires. Default 10.0s. "
             "(--dedupe-window kept as an alias.)",
    )
    ap.add_argument(
        "--source-allow",
        default=None,
        help="Optional: only accept packets from this source IP "
             "(e.g. the doorbell's own address, 10.0.2.194). "
             "Default: accept from anywhere on the bound interface.",
    )
    args = ap.parse_args()

    listen_host, listen_port_s = args.listen.rsplit(":", 1)
    listen_port = int(listen_port_s)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((listen_host, listen_port))

    log(f"listening on {listen_host}:{listen_port} for '{args.expect}' packets")
    log(f"relaying to webhook: {args.webhook}")
    if args.source_allow:
        log(f"filtering: only accepting packets from {args.source_allow}")

    last_seen_by_src: dict[str, float] = {}

    while True:
        try:
            data, addr = sock.recvfrom(1024)
        except KeyboardInterrupt:
            log("interrupted, exiting")
            return 0
        except Exception as e:
            log(f"recvfrom error: {e}")
            continue

        src_ip = addr[0]
        text = data.decode("utf-8", errors="replace").strip()

        if args.source_allow and src_ip != args.source_allow:
            log(f"ignored packet from unexpected source {src_ip}: {text!r}")
            continue

        if not text.startswith(args.expect):
            log(f"ignored unrecognized packet from {src_ip}: {text!r}")
            continue

        now = time.monotonic()
        last_seen = last_seen_by_src.get(src_ip, 0.0)
        in_burst = (now - last_seen) < args.quiet_period
        last_seen_by_src[src_ip] = now  # every packet extends the silence deadline
        if in_burst:
            log(f"dedupe: in-burst packet from {src_ip} suppressed "
                f"({now - last_seen:.2f}s since previous packet)")
            continue

        log(f"DOORBELL PRESS from {src_ip}: {text!r}")

        threading.Thread(
            target=post_json,
            args=(args.webhook, {"source_ip": src_ip, "raw": text}),
            daemon=True,
        ).start()


if __name__ == "__main__":
    sys.exit(main())
