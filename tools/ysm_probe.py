#!/usr/bin/env python3
"""Pure Minecraft protocol probe for the YSMSync/ModernYSM channel.

This deliberately bypasses Horizon's prepared assets, renderer and game state:
it opens a raw TCP connection, completes login (offline name), walks through
configuration, then records every clientbound CustomPayload frame. Frames on
the OpenYSM 2.6.0 channel are saved as hex for later inspection against the
Rust engine session codec.

Packet IDs mirror protocol 777 (Horizon 26.3). Unknown play/configuration
packets are skipped by frame length; only keep-alive, config finish and known
pack acknowledgements are answered so the connection stays alive long enough
to observe payloads.
"""

import argparse
import hashlib
import json
import socket
import struct
import sys
import time
import zlib
from pathlib import Path

YSM_CHANNEL = "yes_steve_model:2_6_0"

# Login state, clientbound -> packet id.
LOGIN_CB = {
    0: "disconnect",
    1: "hello",
    2: "login_finished",
    3: "compression",
    4: "custom_query",
    5: "cookie_request",
}
# Login state, serverbound -> packet id.
LOGIN_SB = {
    0: 0,
    1: 1,
    2: 2,
    3: 3,
    4: 4,
}
# Configuration state, clientbound.
CFG_CB = {
    0: "cookie_request",
    1: "custom_payload",
    2: "disconnect",
    3: "finish_configuration",
    4: "keep_alive",
    5: "ping",
    7: "registry_data",
    15: "select_known_packs",
}
# Configuration state, serverbound.
CFG_SB = {
    0: 0,
    2: 2,
    3: 3,
    4: 4,
    5: 5,
    7: 7,
}
# Play state, clientbound.
PLAY_CB = {
    24: "custom_payload",
    32: "disconnect",
    45: "keep_alive",
}
# Play state, serverbound.
PLAY_SB = {
    22: 22,
    28: 28,
}


def varint_encode(number: int) -> bytes:
    out = bytearray()
    while True:
        byte = number & 0x7F
        number >>= 7
        if number:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def varint_at(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7


def string_at(data: bytes, offset: int) -> tuple[str, int]:
    length, offset = varint_at(data, offset)
    raw = data[offset:offset + length]
    return raw.decode("utf-8", "replace"), offset + length


def offline_uuid(name: str) -> bytes:
    digest = hashlib.md5(f"OfflinePlayer:{name}".encode("utf-8")).digest()
    uuid = bytearray(digest)
    uuid[6] = (uuid[6] & 0x0F) | 0x30
    uuid[8] = (uuid[8] & 0x3F) | 0x80
    return bytes(uuid)


class Probe:
    def __init__(self, host: str, port: int, name: str, protocol: int,
                 timeout: float, dump_dir: Path | None):
        self.host = host
        self.port = port
        self.name = name
        self.protocol = protocol
        self.timeout = timeout
        self.dump_dir = dump_dir
        self.sock: socket.socket | None = None
        self.file = None
        self.threshold: int | None = None
        self.payloads: list[dict] = []
        self.sequence = 0
        self.deadline = 0.0

    def connect(self) -> None:
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.settimeout(self.timeout)
        self.file = self.sock.makefile("rb")
        self.deadline = time.monotonic() + self.timeout

    def close(self) -> None:
        if self.sock:
            self.sock.close()

    def read_exact(self, size: int) -> bytes:
        data = self.file.read(size)
        if len(data) < size:
            raise EOFError("connection closed by server")
        return data

    def read_varint(self) -> int:
        value = 0
        shift = 0
        while True:
            byte = self.read_exact(1)[0]
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7

    def encode_packet(self, packet_id: int, payload: bytes) -> bytes:
        packet = varint_encode(packet_id) + payload
        if self.threshold is None:
            return varint_encode(len(packet)) + packet
        if len(packet) < self.threshold:
            inner = varint_encode(0) + packet
        else:
            inner = varint_encode(len(packet)) + zlib.compress(packet)
        return varint_encode(len(inner)) + inner

    def send(self, packet_id: int, payload: bytes = b"") -> None:
        assert self.sock is not None
        self.sock.sendall(self.encode_packet(packet_id, payload))

    def read_packet(self) -> tuple[int, bytes]:
        length = self.read_varint()
        frame = self.read_exact(length)
        if self.threshold is None:
            packet = frame
        else:
            data_length, offset = varint_at(frame, 0)
            compressed = frame[offset:]
            packet = compressed if data_length == 0 else zlib.decompress(compressed)
        packet_id, offset = varint_at(packet, 0)
        return packet_id, packet[offset:]

    def handshake(self, next_state: int) -> None:
        host_bytes = self.host.encode("utf-8")
        payload = (
            varint_encode(self.protocol)
            + varint_encode(len(host_bytes))
            + host_bytes
            + struct.pack(">H", self.port)
            + varint_encode(next_state)
        )
        self.send(0, payload)

    def request_status(self) -> str | None:
        # Status uses its own short-lived connection; the login connection
        # stays fresh for the handshake/login phase.
        status_sock: socket.socket | None = None
        old_sock, old_file = self.sock, self.file
        try:
            status_sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            status_sock.settimeout(self.timeout)
            self.sock = status_sock
            self.file = status_sock.makefile("rb")
            self.handshake(1)
            self.send(0, b"")
            packet_id, body = self.read_packet()
            if packet_id != 0:
                return None
            text, _ = string_at(body, 0)
            return text
        except (EOFError, OSError, zlib.error, ValueError):
            return None
        finally:
            if status_sock is not None:
                status_sock.close()
            self.sock, self.file = old_sock, old_file

    def login(self) -> str:
        self.handshake(2)
        name_bytes = self.name.encode("utf-8")
        hello = (
            varint_encode(len(name_bytes))
            + name_bytes
            + offline_uuid(self.name)
        )
        self.send(LOGIN_SB[0], hello)

        while True:
            packet_id, body = self.read_packet()
            label = LOGIN_CB.get(packet_id, f"unknown_{packet_id}")
            if packet_id == 0:  # login disconnect
                reason, _ = string_at(body, 0)
                return f"login disconnect ({label}): {reason}"
            if packet_id == 1:  # encryption request
                return ("server requires online-mode encryption; this probe stops before "
                        "the RSA/AES handshake")
            if packet_id == 2:  # login finished
                self.send(LOGIN_SB[3], b"")
                return "logged in (offline name)"
            if packet_id == 3:  # compression threshold
                self.threshold, _ = varint_at(body, 0)
                print(f"[login] compression threshold = {self.threshold}", file=sys.stderr)
            elif packet_id == 4:  # login plugin query
                transaction, offset = varint_at(body, 0)
                self.send(LOGIN_SB[2], varint_encode(transaction) + b"\x00")
            elif packet_id == 5:  # cookie request
                key, _ = string_at(body, 0)
                self.send(LOGIN_SB[4], varint_encode(len(key.encode())) + key.encode() + b"\x00")
            else:
                print(f"[login] skipped {label} ({len(body)} bytes)", file=sys.stderr)

    def capture_payload(self, state: str, body: bytes) -> None:
        channel, offset = string_at(body, 0)
        data = body[offset:]
        record = {
            "state": state,
            "sequence": self.sequence,
            "channel": channel,
            "data_length": len(data),
            "data_hex": data.hex(),
        }
        self.sequence += 1
        self.payloads.append(record)
        matched = channel == YSM_CHANNEL
        prefix = "[ysm]" if matched else "[payload]"
        print(f"{prefix} {state} channel={channel} bytes={len(data)}", file=sys.stderr)
        if matched and self.dump_dir is not None:
            dump = self.dump_dir / f"ysm-{record['sequence']:04d}.bin"
            dump.write_bytes(data)

    def configuration(self) -> str:
        # Minimal client information so modern servers do not drop the session.
        info = (
            b"\x08en_us"
            + bytes([16])
            + varint_encode(0)
            + b"\x01"
            + bytes([0x7F])
            + varint_encode(1)
            + b"\x00\x00"
        )
        self.send(CFG_SB[0], info)

        while True:
            packet_id, body = self.read_packet()
            label = CFG_CB.get(packet_id, f"unknown_{packet_id}")
            if packet_id == 1:
                self.capture_payload("configuration", body)
            elif packet_id == 3:  # finish configuration
                self.send(CFG_SB[3], b"")
                return "entered play state"
            elif packet_id == 4:  # keep alive
                self.send(CFG_SB[4], body)
            elif packet_id == 5:  # ping
                self.send(CFG_SB[5], body)
            elif packet_id == 15:  # select known packs: empty list
                self.send(CFG_SB[7], varint_encode(0))
            elif packet_id == 2:  # configuration disconnect
                reason = printable(body)
                return f"configuration disconnect ({label}): {reason}"
            else:
                print(f"[configuration] skipped {label} ({len(body)} bytes)", file=sys.stderr)

    def play(self) -> str:
        while time.monotonic() < self.deadline:
            packet_id, body = self.read_packet()
            label = PLAY_CB.get(packet_id, f"unknown_{packet_id}")
            if packet_id == 24:
                self.capture_payload("play", body)
            elif packet_id == 45:  # keep alive
                self.send(PLAY_SB[28], body)
            elif packet_id == 32:  # play disconnect
                return f"play disconnect ({label}): {printable(body)}"
            else:
                print(f"[play] skipped {label} ({len(body)} bytes)", file=sys.stderr)
        return "probe timed out while observing play packets"

    def run(self) -> int:
        try:
            self.connect()
        except OSError as exc:
            print(f"connection failed: {exc}", file=sys.stderr)
            return 2

        status: str | None = None
        try:
            status = self.request_status()
            if status:
                print(f"[status] {status[:300]}", file=sys.stderr)

            login_result = self.login()
            print(f"[login] {login_result}", file=sys.stderr)
            if login_result.startswith(("login disconnect", "server requires")):
                self.write_summary(login_result, status)
                return 1

            config_result = self.configuration()
            print(f"[configuration] {config_result}", file=sys.stderr)

            play_result = self.play()
            print(f"[play] {play_result}", file=sys.stderr)
            self.write_summary(play_result, status)
            return 0
        except (EOFError, OSError, zlib.error, ValueError) as exc:
            message = f"{type(exc).__name__}: {exc}"
            print(f"[probe] {message}", file=sys.stderr)
            self.write_summary(message, status)
            return 1
        finally:
            self.close()

    def write_summary(self, result: str, status: str | None) -> None:
        if self.dump_dir is not None:
            self.dump_dir.mkdir(parents=True, exist_ok=True)
            summary = {
                "host": self.host,
                "port": self.port,
                "protocol": self.protocol,
                "player_name": self.name,
                "result": result,
                "status": status,
                "payload_count": len(self.payloads),
                "ysm_payloads": [p for p in self.payloads if p["channel"] == YSM_CHANNEL],
                "payloads": self.payloads,
            }
            (self.dump_dir / "summary.json").write_text(
                json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
            )


def printable(body: bytes) -> str:
    chars = [chr(byte) if 32 <= byte < 127 else "." for byte in body]
    return "".join(chars)[:200]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    parser.add_argument("--name", default="ysmsync-test")
    parser.add_argument("--protocol", type=int, default=777,
                        help="handshake protocol number (default 777 = MC 26.3 / Horizon)")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--dump", type=Path, default=None, help="directory for captured frames")
    args = parser.parse_args()

    probe = Probe(args.host, args.port, args.name, args.protocol, args.timeout, args.dump)
    return probe.run()


if __name__ == "__main__":
    raise SystemExit(main())
