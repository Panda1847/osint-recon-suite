#!/usr/bin/env python3
"""NOVA RECON: scoped domain inventory; Python standard library only."""
import argparse, json, socket, ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

def normalize_domain(value):
    raw = value.strip().lower().rstrip(".")
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("provide a hostname, not a URL path/query")
        raw = parsed.hostname or ""
    if not raw or len(raw) > 253 or "/" in raw or ":" in raw or "@" in raw:
        raise ValueError("invalid hostname")
    raw = raw.encode("idna").decode("ascii")
    labels = raw.split(".")
    if len(labels) < 2 or any(not x or len(x) > 63 or x.startswith("-") or x.endswith("-") or not all(c.isalnum() or c == "-" for c in x) for x in labels):
        raise ValueError("provide a fully-qualified domain name")
    return raw

def resolve_domain(domain):
    try:
        rows = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
        return {"status":"ok","addresses":sorted({r[4][0] for r in rows})}
    except socket.gaierror as exc:
        return {"status":"error","error":str(exc),"addresses":[]}

def inspect_tls(domain):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain,443),timeout=5) as raw:
            with ctx.wrap_socket(raw,server_hostname=domain) as conn:
                cert=conn.getpeercert()
                return {"status":"ok","protocol":conn.version(),"cipher":conn.cipher()[0] if conn.cipher() else None,
                        "subject":cert.get("subject",[]),"issuer":cert.get("issuer",[]),
                        "not_before":cert.get("notBefore"),"not_after":cert.get("notAfter"),
                        "subject_alt_names":[v for k,v in cert.get("subjectAltName",[]) if k=="DNS"]}
    except (OSError,ssl.SSLError) as exc:
        return {"status":"error","error":str(exc)}

def build_report(domain, tls=False):
    result={"tool":"NOVA RECON","schema_version":"1.0","generated_at":datetime.now(timezone.utc).isoformat(),
            "scope":{"domain":domain,"mode":"dns_and_tls" if tls else "dns_only"},"dns":resolve_domain(domain)}
    if tls: result["tls"]=inspect_tls(domain)
    return result

def main():
    p=argparse.ArgumentParser(description="Scoped domain inventory; no crawling, brute force, or port scanning.")
    p.add_argument("--domain",required=True,help="exact authorized domain")
    p.add_argument("--tls",action="store_true",help="one TLS handshake to this hostname on TCP/443")
    p.add_argument("--out",type=Path,help="JSON output path")
    a=p.parse_args()
    try: domain=normalize_domain(a.domain)
    except ValueError as exc: p.error(str(exc))
    report=build_report(domain,a.tls)
    data=json.dumps(report,indent=2,sort_keys=True)
    if a.out:
        a.out.parent.mkdir(parents=True,exist_ok=True)
        a.out.write_text(data+"\n",encoding="utf-8")
    else: print(data)
    return 0 if report["dns"]["status"]=="ok" else 2

if __name__=="__main__": raise SystemExit(main())
