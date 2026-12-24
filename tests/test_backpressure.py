"""Run timeout, cancellation and partial-handshake regressions with a native player."""

import argparse
import base64
import hashlib
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time


def read_exact(connection, length):
    data = b""
    while len(data) < length:
        part = connection.recv(length - len(data))
        if not part:
            raise AssertionError("unexpected EOF")
        data += part
    return data


def listener():
    result = socket.socket()
    result.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024)
    result.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 64 * 1024)
    result.bind(("127.0.0.1", 0))
    result.listen(1)
    result.settimeout(10)
    return result


def read_client_frame(connection):
    head = read_exact(connection, 2)
    assert head[0] & 128 and head[1] & 128, "bad masked frame"
    length = head[1] & 127
    if length == 126:
        length = struct.unpack("!H", read_exact(connection, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", read_exact(connection, 8))[0]
    mask = read_exact(connection, 4)
    data = bytes(value ^ mask[i % 4] for i, value in enumerate(read_exact(connection, length)))
    return head[0] & 15, data


def read_client_message(connection):
    opcode, data = read_client_frame(connection)
    assert opcode == 2, "expected binary frame"
    return data


class PrefixReader:
    def __init__(self, connection, prefix):
        self.connection = connection
        self.prefix = prefix

    def recv(self, length):
        if self.prefix:
            data, self.prefix = self.prefix[:length], self.prefix[length:]
            return data
        return self.connection.recv(length)


def send_ping_burst(connection, count):
    connection.sendall(b"".join(b"\x89\x04" + struct.pack("!I", i) for i in range(count)))


def pong_id(opcode, data, previous, count):
    assert opcode == 10 and len(data) == 4, "bad PONG payload"
    value = struct.unpack("!I", data)[0]
    assert previous < value < count, "PONG did not preserve the PING payload/order"
    return value


def send_binary_message(connection, data):
    if len(data) < 126:
        header = bytes([0x82, len(data)])
    elif len(data) < 65536:
        header = b"\x82\x7e" + struct.pack("!H", len(data))
    else:
        header = b"\x82\x7f" + struct.pack("!Q", len(data))
    connection.sendall(header + data)


def run_case(engine, project, mode, tls_context):
    direct_modes = ("stream", "ping", "duplex", "ping_duplex")
    size = 1024 if mode in direct_modes else (4 * 1024 * 1024 if mode == "resume" else 16 * 1024 * 1024)
    with listener() as server, listener() as control:
        started = threading.Event()
        release = threading.Event()
        stream_started = threading.Event()
        errors, signals, echoes, pongs, duplex, mixed = [], [], [], [], [], []

        def guarded(action):
            try:
                action()
            except Exception as error:
                errors.append(repr(error))

        def serve_control():
            with control.accept()[0] as connection:
                connection.settimeout(10)
                assert started.wait(6), "worker did not begin sending"
                ready_at = time.monotonic()
                connection.sendall(b"ready\n")
                if mode in direct_modes:
                    assert read_exact(connection, 10) == b"connected\n"
                    stream_started.set()
                assert read_exact(connection, 6) == b"alive\n"
                signals.append(time.monotonic() - ready_at)
                release.set()

        def serve_websocket():
            connection = server.accept()[0]
            connection.settimeout(10)
            if tls_context:
                connection = tls_context.wrap_socket(connection, server_side=True)
            with connection:
                request = bytearray(connection.recv(4096))
                assert request, "missing handshake"
                started.set()
                if mode not in direct_modes:
                    # The peer stays paused until the player's timer proves updates run.
                    assert release.wait(6), "main thread stalled while peer stopped reading"
                    if mode != "resume":
                        return
                if mode not in ("duplex", "ping_duplex"):
                    connection.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
                while b"\r\n\r\n" not in request:
                    part = connection.recv(64 * 1024)
                    assert part, "handshake stopped before completing"
                    request.extend(part)
                    assert len(request) < size + 4096, "duplicated handshake bytes"
                lines = bytes(request).split(b"\r\n")
                assert lines[0] == b"GET / HTTP/1.1"
                fields = dict(line.split(b": ", 1) for line in lines[1:-2])
                assert len(fields) == len(lines) - 3, "duplicated headers"
                assert fields[b"X-Fill"] == b"x" * size, "partial write lost its offset"
                assert fields[b"Sec-WebSocket-Protocol"] == b"backpressure"
                key = fields[b"Sec-WebSocket-Key"]
                assert len(base64.b64decode(key, validate=True)) == 16
                accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
                connection.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: backpressure\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
                if mode in direct_modes:
                    # Start only after CONNECTED to isolate polling from handshake data.
                    assert stream_started.wait(6), "missing connected callback"
                if mode == "ping":
                    send_ping_burst(connection, 8192)
                    last = -1
                    while last != 8191:
                        opcode, data = read_client_frame(connection)
                        last = pong_id(opcode, data, last, 8192)
                    pongs.append(last)
                    connection.sendall(b"\x82\x0apings-done")
                    while connection.recv(1024):
                        pass
                    return
                if mode in ("duplex", "ping_duplex"):
                    # The client already queued 256 sends. Both directions exceed
                    # socket buffers, and this peer writes before reading any data.
                    payload = b"d" * (4 * 1024 * 1024)
                    reader = connection
                    if mode == "ping_duplex":
                        # Force the first client frame to begin before PINGs arrive,
                        # then write before draining the rest of that frame.
                        reader = PrefixReader(connection, read_exact(connection, 8192))
                        send_ping_burst(connection, 256)
                    send_binary_message(connection, payload)
                    assert read_client_message(reader) == payload
                    messages, last = 0, -1
                    while messages < 255 or (mode == "ping_duplex" and last != 255):
                        opcode, data = read_client_frame(reader)
                        if opcode == 2:
                            assert data == b"q"
                            messages += 1
                        else:
                            assert mode == "ping_duplex"
                            last = pong_id(opcode, data, last, 256)
                    if mode == "ping_duplex":
                        mixed.append(last)
                    else:
                        duplex.append(256)
                    send_binary_message(connection, b"duplex-done")
                    while connection.recv(1024):
                        pass
                    return
                if mode == "stream":
                    try:
                        while not release.is_set():
                            connection.sendall(b"\x82\x00" * 4096)
                    except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError):
                        assert release.wait(2), "client closed before its timer ran"
                    return
                data = read_client_message(connection)
                assert data == b"e" * (2 * 1024 * 1024)
                send_binary_message(connection, data)
                echoes.append(True)
                # Wait for the client to disconnect, rather than initiating a close.
                while connection.recv(1024):
                    pass

        threads = [threading.Thread(target=guarded, args=(action,), daemon=True)
                   for action in (serve_control, serve_websocket)]
        for thread in threads:
            thread.start()
        scheme = "wss" if tls_context else "ws"
        command = [str(engine), "--config=resource.uri=" + str(project),
                   "--config=test.port=" + str(server.getsockname()[1]),
                   "--config=test.control=" + str(control.getsockname()[1]),
                   "--config=test.mode=" + mode, "--config=test.scheme=" + scheme,
                   "--config=test.header_size=" + str(size), str(project / "game.projectc")]
        environment = dict(os.environ, ASAN_OPTIONS="halt_on_error=1", TSAN_OPTIONS="halt_on_error=1")
        try:
            result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=12)
        finally:
            release.set()
            for thread in threads:
                thread.join(timeout=1)
        output = result.stdout + result.stderr
        assert result.returncode == 0 and "BACKPRESSURE_PASS" in output, output
        assert "Sanitizer" not in output and "ERROR:SCRIPT" not in output, output
        assert all(not thread.is_alive() for thread in threads), "test server did not finish"
        assert not errors, errors
        # Peer progress depends on the control message, not a host-speed cutoff.
        # Process/socket watchdogs bound failures; retain elapsed time for diagnostics.
        assert len(signals) == 1, ("missing timer progress", signals)
        assert bool(echoes) == (mode == "resume"), "missing echo"
        assert pongs == ([8191] if mode == "ping" else []), "missing latest PONG reply"
        assert duplex == ([256] if mode == "duplex" else []), "duplex transfer did not finish"
        assert mixed == ([255] if mode == "ping_duplex" else []), "PING/duplex transfer did not finish"
        print(f"{scheme} {mode}: pass (300 ms timer signaled after {signals[0]:.3f}s)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", required=True, type=Path, help="native player built with this extension")
    parser.add_argument("--bob", required=True, type=Path, help="matching bob.jar")
    parser.add_argument("--platform", default="arm64-macos")
    parser.add_argument("--tls", action="store_true", help="repeat over TLS using a temporary test certificate")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="websocket-backpressure-") as temporary:
        root = Path(temporary)
        project = root / "project"
        shutil.copytree(Path(__file__).parent / "backpressure", project)
        build = subprocess.run(["java", "-jar", str(args.bob.resolve()), "--root", str(project),
                                "--platform", args.platform, "build"], capture_output=True, text=True)
        assert build.returncode == 0, build.stdout + build.stderr
        tls_context = None
        if args.tls:
            certificate, key = root / "test.crt", root / "test.key"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(certificate)],
                           check=True, capture_output=True)
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.load_cert_chain(certificate, key)
        for mode in ("timeout", "cancel", "resume", "stream", "ping", "duplex", "ping_duplex"):
            run_case(args.engine.resolve(), project / "build/default", mode, tls_context)


if __name__ == "__main__":
    main()
