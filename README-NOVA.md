# NOVA RECON

Python 3.10+; standard library only.

## Active lab assessment (v2)

The active engine makes real TCP connections to one explicitly supplied private or loopback IP. It does not expand targets, resolve hostnames, scan CIDRs, authenticate, upload files, execute commands, or change target state.

~~~bash
python nova_active.py --target 192.168.56.10 --out reports/lab-vm.json
python nova_active.py --target 10.0.2.15 --ports 22,80,443,445,3389,5985,8080,8443
python nova_active.py --target 192.168.56.10 --ports 8000-8100 --workers 24
~~~

### Implemented probes
- Bounded TCP connect scan (maximum 32 workers and 256 ports per run).
- SSH, FTP, SMTP greeting/banner collection.
- HTTP(S) HEAD / response status and selected headers.
- TLS version, cipher, and certificate SHA-256 fingerprint.
- Redis unauthenticated PING; if PONG, restricted INFO server fields (version/mode/role only).
- MySQL greeting fingerprint; PostgreSQL, SMB, RDP, and VNC exposure identification without login attempts.
- Docker API port identification with a generic HTTP HEAD request only.
- Timestamped JSON evidence containing exact target, ports, open-port count, and observations.

## Existing domain inventory
~~~bash
python nova_recon.py --domain example.com
python nova_recon.py --domain example.com --tls --out reports/domain.json
~~~

## Tests
~~~bash
python -m unittest discover -s tests -v
~~~

## Scope contract
- Only systems you own or have written authorization to assess.
- Active target must be one literal private/loopback IP. Public IPs, hostnames, and CIDRs are rejected.
- TCP only; no UDP, brute force, credential testing, persistence, evasion, exploit payloads, or destructive actions.
- No telemetry or third-party API calls.
- Open ports are observations, not proof of a vulnerability.
