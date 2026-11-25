import argparse
import base64
import contextlib
import datetime
import hashlib
import http.server
import json
import os
import pathlib
import select
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.error
import urllib.request
import uuid


DOWNLOAD = bytes(range(256)) * 8192
UPLOAD = bytes(range(251)) * 13000
PROXY_USER = "xhttp-test"
PROXY_PASSWORD = "disposable-proxy-password"
ROUTE_EVENTS = []


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def cloudflare_api(method, path, body=None, raw_body=None, content_type="application/json"):
    secret = os.environ.get("CLOUDFLARE_API_TOKEN")
    require(bool(secret), "CLOUDFLARE_API_TOKEN is required for a named tunnel")
    payload = raw_body if raw_body is not None else json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        "https://api.cloudflare.com/client/v4/" + path,
        data=payload,
        headers={"Authorization": "Bearer " + secret, "Content-Type": content_type},
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            result = json.load(response)
    except urllib.error.HTTPError as error:
        result = json.load(error)
        message = f"Cloudflare API {method} {path}: HTTP {error.code}, {result.get('errors', [])}"
        raise RuntimeError(message.replace(secret, "[REDACTED]")) from None
    message = f"Cloudflare API {method} {path}: {result.get('errors', [])}"
    require(result.get("success"), message.replace(secret, "[REDACTED]"))
    return result.get("result")


@contextlib.contextmanager
def worker_proxy(args, gateway_port):
    zones = cloudflare_api("GET", "zones?" + urllib.parse.urlencode({"name": args.worker_zone, "status": "active"}))
    require(len(zones) == 1, "expected one active zone for the isolated Worker CDN domain")
    zone = zones[0]
    suffix = uuid.uuid4().hex[:10]
    name = "mygw-xhttp-" + suffix
    hostname = f"{name}.{args.worker_zone}"
    origin_hostname = f"mygw-xhttp-origin-{suffix}.{args.worker_zone}"
    script_path = f"accounts/{zone['account']['id']}/workers/scripts/{name}"
    dns_path = f"zones/{zone['id']}/dns_records"
    route_path = f"zones/{zone['id']}/workers/routes"
    script_created = False
    dns_records = []
    route = None
    metadata = {"hostname": hostname, "origin_hostname": origin_hostname, "origin_ip": args.origin_ip, "origin_port": gateway_port, "script": name, "dns_records_deleted": False, "route_deleted": False, "script_deleted": False}
    try:
        for record_hostname, proxied in [(origin_hostname, False), (hostname, True)]:
            dns_records.append(cloudflare_api("POST", dns_path, {
                "type": "A", "name": record_hostname, "content": args.origin_ip, "proxied": proxied, "ttl": 1,
            }))
        source = """export default {
  async fetch(request) {
    const target = new URL(request.url);
    target.protocol = "http:";
    target.hostname = ORIGIN_HOST;
    target.port = ORIGIN_PORT;
    return fetch(new Request(target, request), { redirect: "manual" });
  }
};
""".replace("ORIGIN_HOST", json.dumps(origin_hostname)).replace("ORIGIN_PORT", json.dumps(str(gateway_port)))
        boundary = "mygw-xhttp-" + uuid.uuid4().hex
        metadata_json = json.dumps({"main_module": "index.js", "compatibility_date": "2026-11-25"})
        upload = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n{metadata_json}\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"index.js\"; filename=\"index.js\"\r\nContent-Type: application/javascript+module\r\n\r\n{source}\r\n"
            f"--{boundary}--\r\n"
        ).encode()
        cloudflare_api("PUT", script_path, raw_body=upload, content_type=f"multipart/form-data; boundary={boundary}")
        script_created = True
        route = cloudflare_api("POST", route_path, {"pattern": hostname + "/*", "script": name})
        (args.evidence / "cloudflare-worker.js").write_text(source)
        yield hostname, metadata
    finally:
        errors = []
        if route is not None:
            try:
                cloudflare_api("DELETE", route_path + "/" + route["id"])
                metadata["route_deleted"] = True
            except Exception as error:
                errors.append(str(error))
        for record in reversed(dns_records):
            try:
                cloudflare_api("DELETE", dns_path + "/" + record["id"])
            except Exception as error:
                errors.append(str(error))
        metadata["dns_records_deleted"] = not errors
        if script_created:
            try:
                cloudflare_api("DELETE", script_path)
                metadata["script_deleted"] = True
            except Exception as error:
                errors.append(str(error))
        metadata["errors"] = errors
        (args.evidence / "worker-cleanup.json").write_text(json.dumps(metadata, indent=2) + "\n")
        require(not errors, "Worker cleanup failed: " + str(errors))


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_port(port, process, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        require(process.poll() is None, f"process exited with {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"port {port} did not open")


def read_exact(connection, length):
    result = bytearray()
    while len(result) < length:
        chunk = connection.recv(length - len(result))
        if not chunk:
            raise EOFError("connection ended early")
        result.extend(chunk)
    return bytes(result)


def relay(first, second):
    readable = [first, second]
    while readable:
        ready, _, _ = select.select(readable, [], [], 45)
        if not ready:
            return
        for source in ready:
            destination = second if source is first else first
            data = source.recv(65536)
            if data:
                destination.sendall(data)
            else:
                readable.remove(source)
                with contextlib.suppress(OSError):
                    destination.shutdown(socket.SHUT_WR)


class ThreadedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ConnectProxy(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(45)
        header = bytearray()
        while not header.endswith(b"\r\n\r\n") and len(header) < 8192:
            chunk = self.request.recv(1)
            if not chunk:
                return
            header.extend(chunk)
        method, target, _ = bytes(header).split(b"\r\n", 1)[0].decode().split()
        require(method == "CONNECT", "expected CONNECT")
        expected = base64.b64encode(f"{PROXY_USER}:{PROXY_PASSWORD}".encode())
        require(b"Proxy-Authorization: Basic " + expected in header, "CONNECT auth missing")
        host, port = target.rsplit(":", 1)
        ROUTE_EVENTS.append({"route": "http", "target": target, "authenticated": True})
        with socket.create_connection((host.strip("[]"), int(port)), timeout=10) as upstream:
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            relay(self.request, upstream)


class SocksProxy(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(45)
        version = self.request.recv(1)
        if not version:
            return
        require(version == b"\x05", "invalid SOCKS greeting")
        methods = read_exact(self.request, read_exact(self.request, 1)[0])
        require(2 in methods, "SOCKS authentication unavailable")
        self.request.sendall(b"\x05\x02")
        version, user_length = read_exact(self.request, 2)
        user = read_exact(self.request, user_length).decode()
        password_length = read_exact(self.request, 1)[0]
        password = read_exact(self.request, password_length).decode()
        require(version == 1 and user == PROXY_USER and password == PROXY_PASSWORD, "invalid SOCKS credentials")
        self.request.sendall(b"\x01\x00")
        version, command, reserved, address_type = read_exact(self.request, 4)
        require((version, command, reserved) == (5, 1, 0), "invalid SOCKS CONNECT")
        if address_type == 1:
            host = socket.inet_ntop(socket.AF_INET, read_exact(self.request, 4))
        elif address_type == 4:
            host = socket.inet_ntop(socket.AF_INET6, read_exact(self.request, 16))
        else:
            require(address_type == 3, "invalid SOCKS address type")
            host = read_exact(self.request, read_exact(self.request, 1)[0]).decode()
        port = struct.unpack("!H", read_exact(self.request, 2))[0]
        ROUTE_EVENTS.append({"route": "socks5", "target": f"{host}:{port}", "authenticated": True})
        with socket.create_connection((host, port), timeout=10) as upstream:
            self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            relay(self.request, upstream)


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def reply(self, data, content_type="application/json"):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/download":
            self.reply(DOWNLOAD, "application/octet-stream")
        else:
            self.reply(json.dumps({"peer": self.client_address[0], "path": self.path}).encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.reply(json.dumps({"sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body), "peer": self.client_address[0]}).encode())


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(data)


def streaming_roundtrip(socks_port, target_host, target_port):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=10) as connection:
        connection.sendall(b"\x05\x01\x00")
        require(read_exact(connection, 2) == b"\x05\x00", "Xray SOCKS greeting failed")
        connection.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(target_host) + struct.pack("!H", target_port))
        reply = read_exact(connection, 4)
        require(reply[:2] == b"\x05\x00", "Xray SOCKS CONNECT failed")
        if reply[3] == 1:
            read_exact(connection, 6)
        elif reply[3] == 4:
            read_exact(connection, 18)
        else:
            read_exact(connection, read_exact(connection, 1)[0] + 2)
        for payload in [b"live-stream-first-message", b"\x00\xfflive-stream-second-message"]:
            connection.sendall(payload)
            require(read_exact(connection, len(payload)) == payload, "stream buffered until EOF or corrupted")


@contextlib.contextmanager
def running_server(server_class, handler):
    server = server_class(("127.0.0.1", 0), handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


@contextlib.contextmanager
def child(command, log_path, environment=None):
    with log_path.open("w") as logfile:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=logfile, stderr=subprocess.STDOUT, env=environment)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


@contextlib.contextmanager
def cloudflared_child(command, log_path, secret):
    redactions = {secret.encode(), urllib.parse.quote(secret).encode()}
    with log_path.open("w") as logfile:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

        def copy_output():
            for line in process.stdout:
                for value in redactions:
                    line = line.replace(value, b"[REDACTED]")
                logfile.write(line.decode(errors="replace"))
                logfile.flush()

        reader = threading.Thread(target=copy_output, daemon=True)
        reader.start()
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            reader.join(timeout=5)
            if process.stdout:
                process.stdout.close()


def curl(url, socks_port=None, data=None, retries=0, resolve=None, headers_path=None, extra_headers=(), max_time=45):
    command = ["curl", "--silent", "--show-error", "--fail", "--noproxy", "", "--max-time", str(max_time), "--connect-timeout", "15"]
    if socks_port is not None:
        command += ["--proxy", f"socks5h://127.0.0.1:{socks_port}"]
    if resolve is not None:
        command += ["--resolve", resolve]
    if headers_path is not None:
        command += ["--dump-header", str(headers_path)]
    for header in extra_headers:
        command += ["--header", header]
    if data is not None:
        command += ["--data-binary", "@-", "--header", "Content-Type: application/octet-stream"]
    command.append(url)
    for attempt in range(retries + 1):
        completed = subprocess.run(command, input=data, capture_output=True, timeout=max_time + 5)
        if completed.returncode == 0:
            return completed.stdout
        if attempt == retries:
            raise RuntimeError(f"curl {url}: {completed.stderr.decode().strip()}")
        time.sleep(1)


def sse_probe(hostname, evidence_path, user, origin_port, resolve=None):
    session_id = uuid.uuid4().hex
    request = (
        b"\x00"
        + uuid.UUID(user).bytes
        + b"\x00\x01"
        + struct.pack("!H", origin_port)
        + b"\x01\x7f\x00\x00\x01"
        + f"GET /whoami?xhttp-sse-probe={session_id} HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n".encode()
    )
    base_url = f"https://{hostname}/xhttp/{session_id}"
    curl(f"{base_url}/0", data=request, resolve=resolve, max_time=20)
    response_body = curl(base_url, resolve=resolve, headers_path=evidence_path, max_time=20)
    headers = evidence_path.read_text(errors="replace")
    require("content-type: text/event-stream" in headers.lower(), f"missing SSE response header; captured headers at {evidence_path}")
    require(b'"peer": "127.0.0.1"' in response_body, "SSE probe did not receive the tunneled origin response")
    return {
        "url": base_url,
        "content_type": "text/event-stream",
        "response_bytes": len(response_body),
        "tunneled_origin_response": True,
        "header_evidence": str(evidence_path),
    }


def wait_for_tunnel_dns(hostname, evidence_path):
    attempts = []
    addresses = []
    for attempt in range(3):
        response = curl(
            f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(hostname)}&type=A",
            retries=0,
            extra_headers=["accept: application/dns-json"],
        )
        dns = json.loads(response)
        attempts.append(dns)
        addresses = [answer["data"] for answer in dns.get("Answer", []) if answer.get("type") == 1]
        if addresses:
            break
        if attempt < 2:
            time.sleep(20)
    evidence_path.write_text(json.dumps(attempts, indent=2) + "\n")
    require(bool(addresses), f"Cloudflare DoH returned no A record after {len(attempts)} checks; see {evidence_path}")
    return addresses


@contextlib.contextmanager
def named_tunnel(args, gateway_port, sse_user, origin_port):
    zones = cloudflare_api("GET", "zones?" + urllib.parse.urlencode({"name": args.tunnel_zone, "status": "active"}))
    require(len(zones) == 1, "expected one active Cloudflare zone for the named tunnel")
    zone = zones[0]
    account_id = zone["account"]["id"]
    suffix = uuid.uuid4().hex[:12]
    name = "mygw-xhttp-tunnel-" + suffix
    hostname = f"{name}.{args.tunnel_zone}"
    tunnel_path = f"accounts/{account_id}/cfd_tunnel"
    tunnel = None
    dns_record = None
    connector_process = None
    connector_stopped = False
    metadata = {
        "name": name,
        "hostname": hostname,
        "tunnel_id": None,
        "zone_id": zone["id"],
        "account_id": account_id,
        "service": f"http://127.0.0.1:{gateway_port}",
        "config_src": "cloudflare",
        "connector_log": str(args.evidence / "cloudflared.log"),
        "connector_stopped": False,
        "dns_record_id": None,
        "dns_record_deleted": False,
        "tunnel_deleted": False,
        "cleanup_errors": [],
    }
    events_path = args.evidence / "tunnel-lifecycle.jsonl"

    def record(event, **details):
        entry = {"time_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "event": event, **details}
        with events_path.open("a") as events_file:
            events_file.write(json.dumps(entry) + "\n")

    try:
        tunnel = cloudflare_api("POST", tunnel_path, {"name": name, "config_src": "cloudflare"})
        metadata["tunnel_id"] = tunnel["id"]
        record("tunnel_created", tunnel_id=tunnel["id"], name=name, config_src="cloudflare", success=True)
        (args.evidence / "tunnel-created.json").write_text(json.dumps({
            "success": True,
            "id": tunnel["id"],
            "name": name,
            "created_at": tunnel.get("created_at"),
            "config_src": "cloudflare",
            "credential_material_saved": False,
        }, indent=2) + "\n")

        token_result = cloudflare_api("GET", f"{tunnel_path}/{tunnel['id']}/token")
        tunnel_token = token_result.get("token") if isinstance(token_result, dict) else token_result
        require(isinstance(tunnel_token, str) and bool(tunnel_token), "Cloudflare returned no connector token")
        cloudflare_api("PUT", f"{tunnel_path}/{tunnel['id']}/configurations", {
            "config": {
                "ingress": [
                    {"hostname": hostname, "service": metadata["service"]},
                    {"service": "http_status:404"},
                ]
            }
        })
        record("tunnel_configured", hostname=hostname, service=metadata["service"], ingress_catch_all="http_status:404", success=True)

        dns_record = cloudflare_api("POST", f"zones/{zone['id']}/dns_records", {
            "type": "CNAME",
            "name": hostname,
            "content": tunnel["id"] + ".cfargotunnel.com",
            "proxied": True,
            "ttl": 1,
        })
        metadata["dns_record_id"] = dns_record["id"]
        record("dns_created", record_id=dns_record["id"], type="CNAME", name=hostname, content=tunnel["id"] + ".cfargotunnel.com", proxied=True, success=True)
        (args.evidence / "dns-record-created.json").write_text(json.dumps({
            "success": True,
            "id": dns_record["id"],
            "type": dns_record["type"],
            "name": dns_record["name"],
            "content": dns_record["content"],
            "proxied": dns_record["proxied"],
            "deleted_after_test": False,
        }, indent=2) + "\n")

        command = [args.cloudflared, "tunnel", "run", "--token", tunnel_token]
        with cloudflared_child(command, args.evidence / "cloudflared.log", tunnel_token) as connector_process:
            metadata["connector_started"] = True
            record("connector_started", executable=args.cloudflared, process_id=connector_process.pid, token_saved=False)
            addresses = wait_for_tunnel_dns(hostname, args.evidence / "dns-resolution.json")
            metadata["edge_ips"] = addresses
            (args.evidence / "tunnel-created.json").write_text(json.dumps({
                "success": True,
                "id": tunnel["id"],
                "name": name,
                "created_at": tunnel.get("created_at"),
                "config_src": "cloudflare",
                "credential_material_saved": False,
                "edge_ips": addresses,
            }, indent=2) + "\n")
            tls_error = None
            for attempt in range(3):
                try:
                    curl(f"https://{hostname}/", retries=0, resolve=f"{hostname}:443:{addresses[0]}", headers_path=args.evidence / "tunnel-edge-response-headers.txt")
                    tls_error = None
                    break
                except Exception as error:
                    tls_error = error
                    if attempt < 2:
                        time.sleep(20)
            require(tls_error is None, f"Tunnel HTTPS edge did not become ready after 3 checks: {tls_error}")
            metadata["sse_probe"] = sse_probe(
                hostname,
                args.evidence / "sse-response-headers.txt",
                sse_user,
                origin_port,
                f"{hostname}:443:{addresses[0]}",
            )
            endpoint = {"host": hostname, "port": 443, "tls": True, "label": "named-tunnel", "ips": addresses}
            yield hostname, endpoint, metadata
    finally:
        if connector_process is not None:
            connector_stopped = connector_process.poll() is not None
            metadata["connector_stopped"] = connector_stopped
            record("connector_stopped", process_exit_code=connector_process.poll(), success=connector_stopped)
            if not connector_stopped:
                metadata["cleanup_errors"].append("cloudflared connector process did not stop")
        if dns_record is not None:
            try:
                cloudflare_api("DELETE", f"zones/{zone['id']}/dns_records/{dns_record['id']}")
                metadata["dns_record_deleted"] = True
                record("dns_deleted", record_id=dns_record["id"], success=True)
            except Exception as error:
                metadata["cleanup_errors"].append(f"DNS delete failed: {error}")
                record("dns_delete_failed", record_id=dns_record["id"], error=str(error))
        if tunnel is not None:
            try:
                cloudflare_api("DELETE", f"{tunnel_path}/{tunnel['id']}")
                metadata["tunnel_deleted"] = True
                record("tunnel_deleted", tunnel_id=tunnel["id"], success=True)
            except Exception as error:
                metadata["cleanup_errors"].append(f"Tunnel delete failed: {error}")
                record("tunnel_delete_failed", tunnel_id=tunnel["id"], error=str(error))
        (args.evidence / "tunnel-cleanup.json").write_text(json.dumps(metadata, indent=2) + "\n")
        if dns_record is not None and metadata["dns_record_deleted"]:
            dns_evidence = json.loads((args.evidence / "dns-record-created.json").read_text())
            dns_evidence["deleted_after_test"] = True
            (args.evidence / "dns-record-created.json").write_text(json.dumps(dns_evidence, indent=2) + "\n")
        require(not metadata["cleanup_errors"], "named Tunnel cleanup failed: " + str(metadata["cleanup_errors"]))


def xray_config(protocol, socks_port, endpoint, user, password, route_query):
    settings = {"address": endpoint["host"], "port": endpoint["port"]}
    if protocol == "vless":
        settings["users"] = [{"id": user, "encryption": "none"}]
        outbound_settings = {"vnext": [settings]}
    else:
        settings["password"] = password
        outbound_settings = {"servers": [settings]}
    stream = {
        "network": "xhttp",
        "security": "tls" if endpoint.get("tls") else "none",
        "xhttpSettings": {
            "path": "/xhttp" + ("?" + route_query if route_query else ""),
            "mode": "packet-up",
            "extra": {"scMaxEachPostBytes": 16384, "scMinPostsIntervalMs": 30},
        },
    }
    if endpoint.get("tls"):
        stream["tlsSettings"] = {"serverName": endpoint["host"], "alpn": ["h2"]}
        stream["sockopt"] = {"domainStrategy": "UseIPv4"}
    return {
        "log": {"loglevel": "debug"},
        "dns": {
            "hosts": {endpoint["host"]: endpoint["ips"]} if endpoint.get("ips") else {},
            "servers": ["localhost"],
            "queryStrategy": "UseIPv4",
        },
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [{"protocol": protocol, "settings": outbound_settings, "streamSettings": stream}],
    }


def run_case(args, stack, temporary, endpoint, protocol, route, route_query, origin_port, echo_port, user, password, public_ip):
    label = f"{endpoint['label']}-{protocol}-{route}"
    socks_port = free_port()
    config_path = temporary / f"{label}.json"
    config_path.write_text(json.dumps(xray_config(protocol, socks_port, endpoint, user, password, route_query)))
    process = stack.enter_context(child([args.xray, "run", "-config", str(config_path)], args.evidence / f"{label}.log"))
    wait_port(socks_port, process)
    target_host = "127.0.0.2" if route == "proxyip" else "127.0.0.1"
    target = f"http://{target_host}:{origin_port}"
    events_before = len([event for event in ROUTE_EVENTS if event["route"] == route])
    started = time.monotonic()
    streaming_roundtrip(socks_port, target_host, echo_port)
    peer = json.loads(curl(target + "/whoami", socks_port))
    require(peer["peer"] == "127.0.0.1", f"unexpected peer: {peer}")
    upload = json.loads(curl(target + "/upload", socks_port, data=UPLOAD))
    require(upload["sha256"] == hashlib.sha256(UPLOAD).hexdigest() and upload["bytes"] == len(UPLOAD), "upload corruption")
    download = curl(target + "/download", socks_port)
    require(download == DOWNLOAD, "download corruption")
    events_after = len([event for event in ROUTE_EVENTS if event["route"] == route])
    if route in ("http", "socks5"):
        require(events_after - events_before >= 4, f"{route} route was bypassed")
    result = {
        "case": label,
        "passed": True,
        "target": target,
        "peer": peer["peer"],
        "streaming_roundtrips_before_eof": 2,
        "upload_bytes": len(UPLOAD),
        "upload_sha256": upload["sha256"],
        "download_bytes": len(download),
        "download_sha256": hashlib.sha256(download).hexdigest(),
        "proxy_connections": events_after - events_before,
        "duration_seconds": round(time.monotonic() - started, 3),
    }
    if route == "direct":
        observed_ip = curl("https://api.ipify.org", socks_port, retries=2).decode().strip()
        require(observed_ip == public_ip, f"wrong exit: expected {public_ip}, observed {observed_ip}")
        result["expected_public_ip"] = public_ip
        result["observed_public_ip"] = observed_ip
    print(json.dumps(result), flush=True)
    return result


def run(args):
    if args.named_tunnel and args.evidence == pathlib.Path(__file__).resolve().parents[2] / "XHTTP-EVIDENCE":
        args.evidence = args.evidence / "named-tunnel"
    args.evidence.mkdir(parents=True, exist_ok=True)
    result = {"started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "cases": [], "no_sse_header": args.no_sse_header}
    result["xray_version"] = subprocess.check_output([args.xray, "version"], text=True).strip()
    result["public_ip"] = curl("https://api.ipify.org", retries=2).decode().strip()
    if args.origin_ip is None:
        args.origin_ip = result["public_ip"]
    print(json.dumps({"public_ip": result["public_ip"], "xray_version": result["xray_version"]}), flush=True)
    try:
        require(not (args.cloudflare and args.named_tunnel), "choose either --cloudflare or --named-tunnel")
        require(not args.cloudflare or bool(args.worker_zone), "--cloudflare requires --worker-zone with an authorized test zone")
        require(not args.worker_zone or args.cloudflare, "--worker-zone requires --cloudflare")
        require(not args.named_tunnel or bool(args.tunnel_zone), "--named-tunnel requires --tunnel-zone")
        require(not args.tunnel_zone or args.named_tunnel, "--tunnel-zone requires --named-tunnel")
        require(not (args.named_tunnel and args.no_sse_header), "named Tunnel verification requires the SSE response header")
        if args.named_tunnel:
            require(bool(os.environ.get("CLOUDFLARE_API_TOKEN")), "CLOUDFLARE_API_TOKEN is required for a named tunnel")
            require(pathlib.Path(args.cloudflared).is_file(), f"cloudflared executable not found: {args.cloudflared}")
        with contextlib.ExitStack() as stack:
            temporary = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mygw-xhttp-e2e-")))
            origin_port = stack.enter_context(running_server(http.server.ThreadingHTTPServer, Origin))
            echo_port = stack.enter_context(running_server(ThreadedServer, Echo))
            http_port = stack.enter_context(running_server(ThreadedServer, ConnectProxy))
            socks_port = stack.enter_context(running_server(ThreadedServer, SocksProxy))
            gateway_port = args.worker_origin_port if args.worker_zone else free_port()
            user = str(uuid.uuid4())
            password = uuid.uuid4().hex
            config_path = temporary / "gateway.json"
            config_path.write_text(json.dumps({
                "listen": f"{'0.0.0.0' if args.worker_zone else '127.0.0.1'}:{gateway_port}",
                "users": {"vless": [user], "trojan": [password]},
                "ws_path": "/ws",
                "xhttp": {"no_sse_header": args.no_sse_header},
            }))
            environment = dict(os.environ, RUST_LOG="mygw=debug")
            gateway = stack.enter_context(child([str(args.binary), str(config_path)], args.evidence / "gateway.log", environment))
            wait_port(gateway_port, gateway)
            result["gateway_listen"] = f"{'0.0.0.0' if args.worker_zone else '127.0.0.1'}:{gateway_port}"
            local = {"host": "127.0.0.1", "port": gateway_port, "label": "local"}
            routes = {
                "direct": "",
                "http": urllib.parse.urlencode({"http": f"{PROXY_USER}:{PROXY_PASSWORD}@127.0.0.1:{http_port}"}),
                "socks5": urllib.parse.urlencode({"socks5": f"{PROXY_USER}:{PROXY_PASSWORD}@127.0.0.1:{socks_port}"}),
                "proxyip": "proxyip=127.0.0.1",
            }
            if not args.skip_local:
                for protocol in args.protocols:
                    for route in args.routes:
                        with contextlib.ExitStack() as case_stack:
                            result["cases"].append(run_case(args, case_stack, temporary, local, protocol, route, routes[route], origin_port, echo_port, user, password, result["public_ip"]))
            if args.cloudflare:
                hostname, resources = stack.enter_context(worker_proxy(args, gateway_port))
                edge_port = 443
                endpoint = {"host": hostname, "port": edge_port, "tls": True, "label": "cloudflare"}
                result["cloudflare"] = {
                    "type": "Cloudflare proxied DNS domain with a streaming Worker reverse proxy",
                    "url": f"https://{hostname}:{edge_port}",
                    "origin": f"http://{resources['origin_hostname']}:{gateway_port}",
                    "edge_transport": "HTTP/2 TLS with certificate validation",
                    "origin_transport": "HTTP/1.1",
                    "temporary": True,
                    "resources": resources,
                    "test_dns": "Cloudflare DoH answers are pinned in the disposable Xray process dns.hosts with UseIPv4; curl uses --resolve. System DNS configuration unchanged.",
                }
                print(json.dumps(result["cloudflare"]), flush=True)
                deadline = time.monotonic() + 120
                dns_attempts = []
                addresses = []
                while time.monotonic() < deadline:
                    dns = json.loads(curl(f"https://cloudflare-dns.com/dns-query?name={hostname}&type=A", retries=2, extra_headers=["accept: application/dns-json"]))
                    dns_attempts.append(dns)
                    addresses = [answer["data"] for answer in dns.get("Answer", []) if answer["type"] == 1]
                    if addresses:
                        break
                    time.sleep(2)
                require(bool(addresses), f"no Cloudflare DoH answer: {dns}")
                (args.evidence / "cloudflare-dns.json").write_text(json.dumps(dns_attempts, indent=2) + "\n")
                result["cloudflare"]["edge_ips"] = addresses
                endpoint["ips"] = addresses
                curl(f"https://{hostname}:{edge_port}/", retries=2, resolve=f"{hostname}:{edge_port}:{addresses[0]}", headers_path=args.evidence / "cloudflare-response-headers.txt")
                for protocol in args.protocols:
                    for route in args.routes:
                        with contextlib.ExitStack() as case_stack:
                            result["cases"].append(run_case(args, case_stack, temporary, endpoint, protocol, route, routes[route], origin_port, echo_port, user, password, result["public_ip"]))
            if args.named_tunnel:
                hostname, endpoint, tunnel_info = stack.enter_context(named_tunnel(args, gateway_port, user, origin_port))
                result["named_tunnel"] = {
                    "type": "Cloudflare named Tunnel with remotely managed hostname ingress",
                    "url": f"https://{hostname}",
                    "edge_transport": "HTTP/2 TLS with certificate validation",
                    "origin_transport": "cloudflared to local HTTP gateway",
                    "temporary": True,
                    "resources": tunnel_info,
                    "dns_resolution": "Cloudflare DoH A answers pinned in each disposable Xray process; curl uses --resolve.",
                }
                print(json.dumps({"named_tunnel": result["named_tunnel"]}), flush=True)
                for protocol in args.protocols:
                    for route in args.routes:
                        with contextlib.ExitStack() as case_stack:
                            result["cases"].append(run_case(args, case_stack, temporary, endpoint, protocol, route, routes[route], origin_port, echo_port, user, password, result["public_ip"]))
                expected_cases = len(args.protocols) * len(args.routes)
                require(len(result["cases"]) == expected_cases, f"expected {expected_cases} named Tunnel cases; got {len(result['cases'])}")
            result["route_events"] = ROUTE_EVENTS
            result["passed"] = True
    except Exception as error:
        result["passed"] = False
        result["error"] = str(error)
        raise
    finally:
        result["finished_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        result["processes_cleaned_up"] = True
        (args.evidence / "standard-client-results.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Xray packet-up interoperability with optional isolated Cloudflare Worker or named Tunnel verification.")
    parser.add_argument("--binary", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[1] / "target/debug/mygw")
    parser.add_argument("--xray", default=shutil.which("xray") or "/tmp/xray")
    parser.add_argument("--cloudflare", action="store_true")
    parser.add_argument("--named-tunnel", action="store_true", help="Create, test, and delete a temporary Cloudflare named Tunnel")
    parser.add_argument("--tunnel-zone", help="Active Cloudflare zone for the temporary Tunnel hostname")
    parser.add_argument("--cloudflared", default=shutil.which("cloudflared") or "/usr/local/bin/cloudflared")
    parser.add_argument("--skip-local", action="store_true")
    parser.add_argument("--no-sse-header", action="store_true")
    parser.add_argument("--origin-ip")
    parser.add_argument("--worker-zone", help="Create and clean up a new proxied CDN hostname and an isolated streaming Worker reverse proxy")
    parser.add_argument("--worker-origin-port", type=int, default=18083)
    parser.add_argument("--protocols", nargs="+", choices=["vless", "trojan"], default=["vless", "trojan"])
    parser.add_argument("--routes", nargs="+", choices=["direct", "http", "socks5", "proxyip"], default=["direct", "http", "socks5", "proxyip"])
    parser.add_argument("--evidence", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2] / "XHTTP-EVIDENCE")
    arguments = parser.parse_args()
    try:
        run(arguments)
    except Exception as error:
        if arguments.named_tunnel:
            print(f"TUNNEL-VERDICT: FAIL - {error}", flush=True)
            raise SystemExit(1) from None
        raise
    else:
        if arguments.named_tunnel:
            print("TUNNEL-VERDICT: PASS", flush=True)
