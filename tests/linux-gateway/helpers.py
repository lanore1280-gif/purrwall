import http.server
import ipaddress
import json
import socket
import struct
import subprocess
import sys
import threading

# musl getaddrinfo may query DNS even for some textual addresses. Tests use IP
# literals and must never depend on the isolated container resolver.
_real_getaddrinfo = socket.getaddrinfo
def _numeric_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if isinstance(host, str):
        try:
            ipaddress.ip_address(host)
            flags |= socket.AI_NUMERICHOST
        except ValueError:
            pass
    return _real_getaddrinfo(host, port, family, type, proto, flags)
socket.getaddrinfo = _numeric_getaddrinfo
socket.getfqdn = lambda host="": host or "localhost"

def sockaddr(host, port, family, kind):
    address = str(ipaddress.ip_address(host))
    if family == socket.AF_INET6:
        return (address, int(port), 0, 0)
    return (address, int(port))

STATS = "/work/stats.json"
_lock = threading.Lock()


def record(key, peer):
    with _lock:
        try:
            with open(STATS) as f:
                stats = json.load(f)
        except Exception:
            stats = {"http_peers": [], "udp_peers": []}
        stats[key].append(peer)
        with open(STATS, "w") as f:
            json.dump(stats, f)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if not self.server.local_mode:
            record("http_peers", self.client_address[0])
        body = b"router-local-ok" if self.server.local_mode else b"origin-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class ThreadHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class V6HTTPServer(ThreadHTTPServer):
    address_family = socket.AF_INET6


def start_http(host, port, local=False):
    cls = V6HTTPServer if ":" in host else ThreadHTTPServer
    server = cls((host, port), Handler)
    server.local_mode = local
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def start_udp(host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    def loop():
        while True:
            data, peer = sock.recvfrom(65535)
            record("udp_peers", peer[0])
            sock.sendto(b"echo:" + data, peer)
    threading.Thread(target=loop, daemon=True).start()
    return sock


def dns_answer_name(packet, offset):
    labels = []
    while True:
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        labels.append(packet[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels), offset


def start_dns(host):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, 53))
    def loop():
        while True:
            packet, peer = sock.recvfrom(65535)
            try:
                _, end = dns_answer_name(packet, 12)
                qtype, _ = struct.unpack("!HH", packet[end:end + 4])
                question = packet[12:end + 4]
                if qtype == 28 and ":" in host:
                    address = socket.inet_pton(socket.AF_INET6, host)
                    rr_type = 28
                else:
                    address = socket.inet_pton(socket.AF_INET, host)
                    rr_type = 1
                header = packet[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                answer = b"\xc0\x0c" + struct.pack("!HHIH", rr_type, 1, 60, len(address)) + address
                sock.sendto(header + question + answer, peer)
            except Exception:
                pass
    threading.Thread(target=loop, daemon=True).start()
    return sock


def query_dns(host, port, qtype):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(3)
    qname = b"".join(bytes([len(label)]) + label.encode() for label in ["direct", "test"]) + b"\0"
    packet = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + struct.pack("!HH", qtype, 1)
    sock.sendto(packet, sockaddr(host, port, family, socket.SOCK_DGRAM))
    data, _ = sock.recvfrom(2048)
    sock.close()
    assert data[:2] == b"\x12\x34", "transaction ID mismatch"
    assert len(data) >= 12 and data[2] & 0x80, "not a DNS response"
    ancount = struct.unpack("!H", data[6:8])[0]
    assert ancount >= 1, f"DNS answer has no answers: header={data[:12].hex()} rcode={data[3] & 15}"
    _, end = dns_answer_name(data, 12)
    end += 4
    # Answer name is a compression pointer (2 bytes).
    rr_type, rr_class, _, rdlength = struct.unpack("!HHIH", data[end + 2:end + 12])
    rdata = data[end + 12:end + 12 + rdlength]
    assert rr_type == qtype, (rr_type, qtype)
    return socket.inet_ntop(socket.AF_INET6 if qtype == 28 else socket.AF_INET, rdata)


def http_get(host, port, timeout=3):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(sockaddr(host, port, family, socket.SOCK_STREAM))
        sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    assert b"200" in data.split(b"\r\n", 1)[0], data[:200]
    return data.split(b"\r\n\r\n", 1)[1].decode()


def proxy_get(host, port, url):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(4)
        sock.connect(sockaddr(host, port, family, socket.SOCK_STREAM))
        sock.sendall(f"GET {url} HTTP/1.1\r\nHost: direct.test\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    assert b"200" in data.split(b"\r\n", 1)[0], data[:200]
    assert b"origin-ok" in data, data
    return True


def udp_get(host, port, message=b"ns-udp"):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.sendto(message, sockaddr(host, port, family, socket.SOCK_DGRAM))
        data, _ = sock.recvfrom(4096)
    assert data == b"echo:" + message, data
    return True


def ping_ok(host):
    return subprocess.run(["ping", "-c", "1", "-W", "1", host], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def client(mode):
    server = sys.argv[3]
    router_lan = sys.argv[4]
    if mode == "direct-dns":
        qtype = 28 if ":" in server else 1
        assert query_dns(server, 53, qtype) == server
    elif mode == "verify4":
        address = query_dns("198.51.100.53", 53, 1)
        assert address == server, ("DNS was not hijacked", address)
        assert http_get(address, 8080) == "origin-ok"
        udp_get(address, 5300)
        assert http_get(router_lan, 8082) == "router-local-ok"
        proxy_get(router_lan, 17890, f"http://{address}:8080/")
        assert ping_ok(address), "normal ICMP forwarding must work before kill switch"
    elif mode == "fakeip":
        address = query_dns("198.51.100.53", 53, 1)
        assert address.startswith("198.18."), ("expected fake-ip", address)
        assert http_get(address, 8080) == "origin-ok"
        udp_get(address, 5300)
    elif mode == "verify6":
        address = query_dns("2001:4860:4860::9999", 53, 28)
        assert address == server, ("IPv6 DNS was not hijacked", address)
        assert http_get(address, 8080) == "origin-ok"
        udp_get(address, 5300)
        assert ping_ok(address), "IPv6 forwarding failed"
    elif mode == "http4":
        assert http_get(server, 8080) == "origin-ok"
    elif mode == "blocked":
        assert not ping_ok(server), "kill switch leaked ICMP forwarding"
        failed = False
        try:
            http_get(server, 8080, timeout=2)
        except Exception:
            failed = True
        assert failed, "kill switch leaked TCP traffic"
        udp_failed = False
        try:
            udp_get(server, 5300)
        except Exception:
            udp_failed = True
        assert udp_failed, "kill switch leaked UDP traffic"
        assert http_get(router_lan, 8082) == "router-local-ok", "local gateway services must stay reachable"


# --- Extra listeners for DoH/DoT/QUIC guard verification ---
EXTRA_STATS = "/work/extra-stats.json"
_extra_lock = threading.Lock()


def record_extra(kind):
    with _extra_lock:
        try:
            with open(EXTRA_STATS) as f:
                data = json.load(f)
        except Exception:
            data = {"tcp443": 0, "tcp853": 0, "udp443": 0, "udp853": 0}
        data[kind] = data.get(kind, 0) + 1
        with open(EXTRA_STATS, "w") as f:
            json.dump(data, f)


def tcp_listener(host, port, kind):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(32)
    def loop():
        while True:
            try:
                conn, _ = srv.accept()
                record_extra(kind)
                try:
                    conn.sendall(b"ok\n")
                except Exception:
                    pass
                conn.close()
            except Exception:
                pass
    threading.Thread(target=loop, daemon=True).start()
    return srv


def udp_listener(host, port, kind):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    def loop():
        while True:
            try:
                data, peer = sock.recvfrom(4096)
                record_extra(kind)
                sock.sendto(b"echo:" + data, peer)
            except Exception:
                pass
    threading.Thread(target=loop, daemon=True).start()
    return sock


def run_extra_server():
    tcp_listener("0.0.0.0", 443, "tcp443")
    tcp_listener("0.0.0.0", 853, "tcp853")
    udp_listener("0.0.0.0", 443, "udp443")
    udp_listener("0.0.0.0", 853, "udp853")
    threading.Event().wait()


def tcp_probe(host, port, timeout=3):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr(host, port, family, socket.SOCK_STREAM))
            return True
        except OSError:
            return False


if __name__ == "__main__":
    if sys.argv[1] == "server":
        host = sys.argv[2]
        start_http(host, 8080)
        start_udp(host, 5300)
        start_dns(host)
        threading.Event().wait()
    elif sys.argv[1] == "server-extra":
        run_extra_server()
    elif sys.argv[1] == "local":
        start_http(sys.argv[2], 8082, True)
        threading.Event().wait()
    elif sys.argv[1] == "client":
        client(sys.argv[2])
