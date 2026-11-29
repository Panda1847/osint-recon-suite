#!/usr/bin/env python3
"""NOVA RECON active assessment engine for one explicitly scoped private lab host."""
from __future__ import annotations
import argparse, concurrent.futures, hashlib, ipaddress, json, socket, ssl
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_PORTS = (21,22,25,53,80,110,143,443,445,3306,3389,5432,5900,5985,5986,6379,8080,8443,2375,27017)
MAX_PORTS, MAX_WORKERS, TIMEOUT = 256, 32, 1.25

def normalize_target(value):
    try: addr = ipaddress.ip_address(value.strip())
    except ValueError as exc: raise ValueError("target must be one literal private/loopback IP") from exc
    if not (addr.is_private or addr.is_loopback) or addr.is_multicast or addr.is_unspecified:
        raise ValueError("target must be a private or loopback IP")
    return str(addr)

def parse_ports(value):
    if not value: return list(DEFAULT_PORTS)
    ports = set()
    try:
        for token in value.split(","):
            token = token.strip()
            if "-" in token:
                lo, hi = (int(x) for x in token.split("-", 1))
                if lo > hi: raise ValueError
                ports.update(range(lo, hi + 1))
            else: ports.add(int(token))
    except ValueError as exc: raise ValueError("ports must be comma-separated integers or ranges") from exc
    if not ports or min(ports) < 1 or max(ports) > 65535 or len(ports) > MAX_PORTS:
        raise ValueError("select 1-256 valid TCP ports")
    return sorted(ports)

def connect(target, port):
    family = socket.AF_INET6 if ":" in target else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM); sock.settimeout(TIMEOUT)
    try: sock.connect((target, port)); return sock
    except OSError: sock.close(); return None

def recv_some(sock, limit=512):
    try: return sock.recv(limit).decode("utf-8", "replace").strip()
    except (OSError, TimeoutError): return ""

def http_probe(target, port, use_tls):
    result = {"protocol": "https" if use_tls else "http", "status": None}
    raw = connect(target, port)
    if raw is None: return result
    conn = raw
    try:
        if use_tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            conn = ctx.wrap_socket(raw, server_hostname=target)
            cert = conn.getpeercert(binary_form=True)
            result.update({"tls_version": conn.version(), "cipher": conn.cipher()[0] if conn.cipher() else None,
                           "certificate_der_sha256": hashlib.sha256(cert).hexdigest() if cert else None})
        request = "HEAD / HTTP/1.0\\r\\nHost: " + target + "\\r\\nUser-Agent: nova-recon/2.0\\r\\nConnection: close\\r\\n\\r\\n"
        conn.sendall(request.encode("ascii"))
        data = conn.recv(4096).decode("iso-8859-1", "replace")
        first = data.splitlines()[0] if data else ""
        result["status_line"] = first[:200]
        parts = first.split()
        result["status"] = parts[1] if first.startswith("HTTP/") and len(parts) > 1 else None
        allowed = {"server", "allow", "www-authenticate", "x-powered-by"}
        result["headers"] = {}
        for line in data.split("\\r\\n")[1:]:
            if ":" in line:
                key, val = line.split(":", 1)
                if key.lower() in allowed: result["headers"][key.lower()] = val.strip()[:256]
    except (OSError, ssl.SSLError, TimeoutError) as exc: result["error"] = str(exc)[:240]
    finally:
        try: conn.close()
        except OSError: pass
    return result

def probe_service(target, port):
    row = {"port": port, "state": "closed_or_filtered", "service": "unknown"}
    sock = connect(target, port)
    if sock is None: return row
    row["state"] = "open"
    try:
        if port in (80, 8080, 8000, 8008):
            row["service"] = "http"; row["http"] = http_probe(target, port, False)
        elif port in (443, 8443, 9443):
            row["service"] = "https"; row["http"] = http_probe(target, port, True)
        elif port == 6379:
            row["service"] = "redis"; sock.sendall(b"*1\\r\\n$4\\r\\nPING\\r\\n")
            reply = recv_some(sock); row["redis_ping"] = reply[:120]
            row["unauthenticated_ping"] = reply.startswith("+PONG")
            if reply.startswith("+PONG"):
                sock.sendall(b"*2\\r\\n$4\\r\\nINFO\\r\\n$6\\r\\nserver\\r\\n")
                info = recv_some(sock, 2048)
                for line in info.splitlines():
                    if line.startswith(("redis_version:", "redis_mode:", "role:")):
                        row.setdefault("redis_server_facts", []).append(line[:160])
        elif port == 2375:
            row["service"] = "docker_api"; row["http"] = http_probe(target, port, False)
        elif port in (22,21,25):
            row["service"] = {22:"ssh",21:"ftp",25:"smtp"}[port]; row["banner"] = recv_some(sock)[:200]
        elif port == 3306:
            row["service"] = "mysql"; row["banner_hex"] = sock.recv(128).hex()
        elif port == 5432:
            row["service"] = "postgresql"; row["note"] = "TCP open; no startup/auth packet sent"
        elif port == 445:
            row["service"] = "smb"; row["note"] = "TCP open; no SMB negotiation sent"
        elif port in (3389,5900):
            row["service"] = "rdp" if port == 3389 else "vnc"; row["note"] = "TCP open; no login attempt"
        else: row["banner"] = recv_some(sock)[:200]
    except (OSError, TimeoutError) as exc: row["probe_error"] = str(exc)[:240]
    finally:
        try: sock.close()
        except OSError: pass
    return row

def scan(target, ports, workers=16):
    workers = max(1, min(int(workers), MAX_WORKERS))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(lambda p: probe_service(target, p), ports))
    return {"tool":"NOVA RECON", "schema_version":"2.0", "generated_at":datetime.now(timezone.utc).isoformat(),
            "scope":{"target":target,"ports":ports,"workers":workers,"mode":"active_tcp_read_only_service_discovery"},
            "summary":{"scanned":len(rows),"open":sum(r["state"]=="open" for r in rows)},
            "results":[r for r in rows if r["state"]=="open"]}

def main():
    p=argparse.ArgumentParser(description="Bounded active TCP/service assessment of one private lab VM")
    p.add_argument("--target",required=True); p.add_argument("--ports"); p.add_argument("--workers",type=int,default=16); p.add_argument("--out",type=Path)
    a=p.parse_args()
    try: target=normalize_target(a.target); ports=parse_ports(a.ports)
    except ValueError as exc: p.error(str(exc))
    report=scan(target,ports,a.workers); data=json.dumps(report,indent=2,sort_keys=True)
    if a.out: a.out.parent.mkdir(parents=True,exist_ok=True); a.out.write_text(data+"\\n",encoding="utf-8")
    else: print(data)
    return 0
if __name__=="__main__": raise SystemExit(main())
