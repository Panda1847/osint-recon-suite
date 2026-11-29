# NOVA RECON

Auditable starter for authorized domain exposure assessments. Python 3.10+; standard library only.

## Capabilities
- Strictly normalizes one explicitly supplied fully-qualified domain.
- Resolves that exact hostname.
- Optional single TLS handshake to that hostname on TCP/443.
- Emits timestamped JSON to stdout or a file.
- Offline unit tests mock DNS and require no network.

## Quick start
```bash
python nova_recon.py --domain example.com
python nova_recon.py --domain example.com --tls --out reports/example-com.json
python -m unittest discover -s tests -v
```

Only assess domains you own or are explicitly authorized to test. DNS resolution makes a network query; TLS mode makes one connection to port 443. This starter does not crawl, enumerate people, brute-force names, scan ports, exploit services, collect credentials, or bypass access controls.

## Design contract
- One explicit domain per invocation; no implicit target expansion.
- No wildcard expansion, subdomain brute force, or CIDR probing.
- No third-party API keys or telemetry.
- UTC timestamp and operation scope included in each report.
- Network failures are recorded, not silently discarded.

## Roadmap
1. Passive CT/DNS provider adapters with attribution and rate limits.
2. Signed scope manifests and allowlists.
3. Evidence provenance, deduplication, confidence scoring.
4. SARIF/HTML reporting and CI tests.
