"""Real sing-box routing test. All listeners and destinations stay on loopback."""
import contextlib
import ipaddress
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import bindings
import config_gen as gen


def local_socket(ip):
    sock = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET)
    sock.settimeout(3)
    sock.bind((ip, 0))
    return sock


def read_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("unexpected EOF")
        data += chunk
    return data


def check_stream(node, destination, reject):
    """Send a loopback-only test payload through this node and verify its source."""
    with socket.create_connection((node["listen_ip"], node["port"]), timeout=4) as client:
        client.sendall(bytes([5, 1, 2]))
        assert read_exact(client, 2) == bytes([5, 2])
        user, password = node["username"].encode(), node["password"].encode()
        client.sendall(bytes([1, len(user)]) + user + bytes([len(password)]) + password)
        assert read_exact(client, 2) == bytes([1, 0])
        host, port = destination.getsockname()[:2]
        ip = ipaddress.ip_address(host)
        assert ip.is_loopback
        try:
            client.sendall(bytes([5, 1, 0, 1 if ip.version == 4 else 4]) +
                           ip.packed + struct.pack("!H", port))
            response = read_exact(client, 4)
            if response[1] != 0:
                assert reject
                return
            read_exact(client, (4 if response[3] == 1 else 16) + 2)
            # The server may acknowledge SOCKS before it sniffs the first payload.
            client.sendall(b"hello")
            if reject:
                assert client.recv(32) == b""
                return
        except ConnectionError:
            if reject:
                return
            raise
        peer, addr = destination.accept()
        with peer:
            peer.settimeout(3)
            assert addr[0] == node["outbound_ip"], "unexpected outbound address"
            assert read_exact(peer, 5) == b"hello"
            peer.sendall(b"reply")
            assert read_exact(client, 5) == b"reply"


def run(binary):
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp)
        nodes, sinks = [], []
        for host in ("127.0.0.1", "::1"):
            while True:
                with local_socket(host) as sock:
                    port = sock.getsockname()[1]
                if all(m["port"] != port for m in nodes):
                    break
            # Linux has the whole 127/8 loopback range. Exercise an explicit
            # non-default source without changing the machine's interfaces.
            source = "127.0.0.2" if sys.platform == "linux" and ":" not in host else host
            tag, obj, meta = gen.build_inbound_and_meta(
                "socks", port, host, "TEST", "1.14.4", root, listen_ip=host, outbound_ip=source)
            nodes.append(meta)
            gen.atomic_write_json(root / "conf" / (tag + ".json"), obj)
            sink = stack.enter_context(local_socket(host))
            sink.listen()
            sinks.append(sink)
        for block in (False, True):
            cfg = {"log": {"level": "error"}, "outbounds": [{"tag": "direct", "type": "direct"}],
                   "route": {"rules": list(gen.BASE_RULES) if block else [], "final": "direct"}}
            bindings.apply_bindings(cfg, {m["tag"]: m["outbound_ip"] for m in nodes})
            gen.atomic_write_json(root / "config.json", cfg)
            args = ["-c", str(root / "config.json"), "-C", str(root / "conf")]
            subprocess.run([binary, "check", *args], check=True)
            proc = subprocess.Popen([binary, "run", *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(120):
                    if proc.poll() is not None:
                        raise RuntimeError("sing-box exited before listening")
                    try:
                        socket.create_connection(("127.0.0.1", nodes[0]["port"]), timeout=0.1).close()
                        break
                    except OSError:
                        time.sleep(0.03)
                for i, node in enumerate(nodes):
                    check_stream(node, sinks[i], block)
                    check_stream(node, sinks[1-i], True)
            finally:
                proc.terminate()
                proc.wait(5)
        print("IPv4/IPv6 loopback source, address-family isolation and private-address policy OK")


if __name__ == "__main__":
    run(sys.argv[1])
