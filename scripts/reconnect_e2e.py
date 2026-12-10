"""push 重连回归：等待中的 CONNECT 收到失败，旧流关闭，新会话可双向收发。"""

from contextlib import ExitStack
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError("connection closed")
        data.extend(part)
    return bytes(data)


def exchange(scope, client, target, payload, early_data=False):
    client.sendall(b"\x05\x01\x00")
    assert read_exact(client, 2) == b"\x05\x00"
    addr = socket.inet_aton("127.0.0.1") + struct.pack("!H", target.getsockname()[1])
    client.sendall(b"\x05\x01\x00\x01" + addr + (payload if early_data else b""))
    assert read_exact(client, 10)[:2] == b"\x05\x00"
    if not early_data:
        client.sendall(payload)
    peer = scope.enter_context(target.accept()[0])
    peer.settimeout(5)
    assert read_exact(peer, len(payload)) == payload
    peer.sendall(payload)
    assert read_exact(client, len(payload)) == payload
    return peer


def stop_test_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait(timeout=5)


def test(binary):
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as target, ExitStack() as scope:
        target.bind(("127.0.0.1", 0))
        target.listen()
        target.settimeout(5)
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            proxy = reserve.getsockname()
        assert proxy[1] != 8086
        print(f"Test port {proxy[1]}", flush=True)

        # 直接 exec 真实的 push 自举命令，pid 文件只标识本次测试的传输。
        ssh = Path(tmp, "ssh")
        ssh.write_text('#!/bin/sh\nfor cmd do :; done\necho $$ > "$TMPDIR/peer"\nexec sh -c "$cmd"\n')
        ssh.chmod(0o755)
        env = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"], TMPDIR=tmp)
        proc = subprocess.Popen([binary, "-p", str(proxy[1]), "--push", "self", "test"],
                                env=env, start_new_session=True)
        scope.callback(stop_test_group, proc)
        peer_pid = Path(tmp, "peer")
        deadline = time.monotonic() + 10
        while not peer_pid.exists():
            assert proc.poll() is None and time.monotonic() < deadline
            time.sleep(0.02)
        with socket.create_connection(proxy, timeout=30) as old:
            old_peer = exchange(scope, old, target, b"before")
            control = scope.enter_context(socket.create_connection(proxy, timeout=5))
            control.sendall(bytes.fromhex("05 01 00  05 03 00 01 00 00 00 00 00 00"))
            udp_reply = read_exact(control, 12)
            assert udp_reply[:6] == bytes.fromhex("05 00 05 00 00 01")
            relay = (socket.inet_ntoa(udp_reply[6:10]), int.from_bytes(udp_reply[10:], "big"))

            handshake = scope.enter_context(socket.create_connection(proxy, timeout=5))
            handshake.sendall(bytes.fromhex("05 01 00"))
            assert read_exact(handshake, 2) == b"\x05\x00"

            # 暂停对端，使本地已经读到 CONNECT，但还没有远端应答。
            transport = int(peer_pid.read_text())
            os.kill(transport, signal.SIGSTOP)
            pending = scope.enter_context(socket.create_connection(proxy, timeout=5))
            pending.sendall(bytes.fromhex("05 01 00  05 01 00 01 7f 00 00 01")
                            + struct.pack("!H", target.getsockname()[1]))
            assert read_exact(pending, 2) == b"\x05\x00"
            # 让传输 EOF 与新连接同时就绪，消除 poll 调度时序的随机性。
            proc.send_signal(signal.SIGSTOP)
            os.waitpid(proc.pid, os.WUNTRACED)
            os.kill(transport, signal.SIGKILL)
            assert old_peer.recv(1) == b""
            with socket.create_connection(proxy, timeout=30) as queued:
                resumed = time.monotonic()
                proc.send_signal(signal.SIGCONT)
                for client in (pending, old, control, handshake):
                    client.settimeout(1)
                assert read_exact(pending, 10) == bytes.fromhex("05 01 00 01 00 00 00 00 00 00")
                assert pending.recv(1) == b""
                assert old.recv(1) == b""
                assert control.recv(1) == b""
                assert handshake.recv(1) == b""
                print(f"CONNECT failed and old clients closed in {time.monotonic() - resumed:.3f}s",
                      flush=True)
                exchange(scope, queued, target, b"during")
            with socket.socket(type=socket.SOCK_DGRAM) as check:
                check.bind(relay)
        with socket.create_connection(proxy, timeout=30) as fresh:
            exchange(scope, fresh, target, b"after reconnect", early_data=True)
        print("PASS: queued and fresh SOCKS5 connections exchanged data", flush=True)


if __name__ == "__main__":
    test(os.path.abspath(sys.argv[1]))
