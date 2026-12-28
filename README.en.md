[Français](README.md) | **English**

# Q-Ready Lab

**R&D prototype for auditing post-quantum readiness**, educational and open.

**▶ [Open the live demo](https://rominasr.github.io/q-ready-lab/)** (interface in French), nothing to install: the audit runs in the browser and your answers stay on your machine.

[![Q-Ready Lab preview: readiness score, domains and Mosca calculation](docs/apercu.jpg)](https://rominasr.github.io/q-ready-lab/)

Q-Ready Lab connects two worlds that rarely talk to each other: development lifecycle security (SBOM, SAST, PSIRT) and the post-quantum transition. The core idea: **the CBOM is to post-quantum what the SBOM is to CVEs**.

## What the prototype does

| Step | Tool | Result |
|---|---|---|
| Discover | `scanner/qready_scan.py` | CycloneDX 1.6 CBOM: accepted TLS 1.3 groups, SSH key exchanges, certificates, cryptography in the code |
| Assess | `index.html`, guided audit | 21 controls in 6 domains, each linked to its source (ANSSI, BSI, NIST, NSA, EU, ETSI, ISO, IETF, GSMA, CRA) |
| Prioritise | Mosca calculation | Late or on time, depending on how long data must stay secret (X), how long migration takes (Y) and an assumed break date (Z) |
| Plan | Roadmap | Actions sorted by deadline: 2026-2027, end of 2030, 2035 |
| Explain | "Comprendre" (Understand) section | Shor and Grover, HNDL, ML-KEM / ML-DSA / SLH-DSA / LMS, hybridisation, crypto-agility, cost in bytes |

Three audit profiles: **network equipment vendor** (IKEv2, firmware signing, root of trust, long-lived devices), **organisation (IT department)** and **web / SaaS vendor**.

## What sets it apart

- **Native CBOM.** The scanner produces CycloneDX, the same format as the SBOM, so it fits into the tools and CI/CD pipeline a team already uses.
- **Crypto-agility is measured, not just "is it PQC?".** After the break of SIKE (2022) and the December 2026 work on structured lattices, the real question is: how long does it take to change algorithm?
- **Dated and sourced monitoring.** Each control cites its source and date; sources read only through third parties are flagged (`veille/`, in French).
- **Extended Mosca.** Z is no longer only "the arrival of the quantum computer": since the ANSSI notice of 4 December 2026, the break may also come from AI or from research.
- **Ethical safeguard.** The scanner refuses public targets without `--authorized`.

## Usage

```bash
# Inventory of a lab (private addresses: --authorized not needed)
python3 scanner/qready_scan.py --tls 192.168.56.10:443 --ssh 192.168.56.20:22 --code ./mon-projet -o cbom.json
```

Then open `index.html`, go to the "Scan et CBOM" section and import `cbom.json`.

Requirements: Python 3.9+, OpenSSL 3.5+ (to probe ML-KEM), OpenSSH 9.9+ (for `mlkem768x25519-sha256`).

## Known limitations (v0.1)

- Code analysis is pattern-based: false positives and false negatives are possible. Next step: plug in PQCA's *sonar-cryptography* or Semgrep rules.
- IKEv2 is not probed automatically yet (planned: `ike-scan` and strongSwan 6).
- The score is a decision aid, not a certification.

## Roadmap

1. "Policy-as-code" CI check that blocks the addition of vulnerable cryptography.
2. Automated monitoring (n8n): NIST, ANSSI, IETF, IACR → changelog of the control set.
3. Test bench: classical or hybrid TLS and IKEv2 on constrained hardware (latency, fragmentation).
4. IKEv2 probe and PDF export of the report.

## Licence

[Apache 2.0](LICENSE). Chosen over MIT for its explicit patent licence, which matters in a field where patents have weighed on post-quantum standardisation; it is also the licence of OpenSSL 3.

---
R&D prototype by Romina Romay. Educational self-assessment tool, not a certified audit.
