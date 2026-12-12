#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Romina Romay
"""Q-Ready Lab scanner: inventaire cryptographique -> CBOM CycloneDX 1.6.

Sondes :
  --tls HOTE:PORT   groupes TLS 1.3 acceptés (hybrides ML-KEM ou classiques), certificat
  --ssh HOTE:PORT   échanges de clés SSH acceptés (mlkem768x25519, sntrup761, curve25519...)
  --code DOSSIER    usages cryptographiques dans le code source (analyse par motifs)

N'utilise que les outils système : openssl (3.5 ou plus pour ML-KEM) et ssh (OpenSSH 9.9 ou plus).
Les cibles publiques sont refusées sans --authorized : ne scannez que ce qui vous appartient.
"""
import argparse, datetime, ipaddress, json, os, re, socket, subprocess, sys, uuid

TLS_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "secp256r1", "secp384r1"]
SSH_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
           "curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256",
           "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group1-sha1"]
LEGACY = re.compile(r"sha1$|^SSLv|^TLSv1(\.1)?$")
HYBRID = re.compile(r"mlkem|kyber|sntrup", re.I)

CODE_RULES = [  # (nom, motif, statut, primitive)
    ("RSA", r"rsa\.generate_private_key|RSA\.generate|getInstance\(\s*\"RSA\"|generateKeyPair(Sync)?\(\s*['\"]rsa", "vul", "pke"),
    ("ECDSA / ECDH", r"ec\.generate_private_key|\bECDSA\b|\bECDH\b|secp256r1|prime256v1", "vul", "signature"),
    ("Ed25519 / X25519", r"\bEd25519\b|\bX25519\b", "vul", "key-agree"),
    ("Clé privée PEM", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "vul", "other"),
    ("3DES / DES", r"TripleDES|DESede|des-ede|\bDES3\b", "weak", "block-cipher"),
    ("MD5", r"\bmd5\b", "weak", "hash"),
    ("SHA-1", r"\bsha1\b|SHA-1\b", "weak", "hash"),
    ("RC4", r"\bRC4\b|\bARC4\b", "weak", "stream-cipher"),
    ("ML-KEM", r"ML-?KEM|mlkem|Kyber", "pq", "kem"),
    ("ML-DSA", r"ML-?DSA|mldsa|Dilithium", "pq", "signature"),
    ("AES", r"\bAESGCM\b|AES-?256|\bAES\b", "ok", "ae"),
]
CODE_EXT = {".py", ".js", ".ts", ".java", ".go", ".c", ".h", ".cpp", ".rs", ".rb", ".php", ".cs",
            ".conf", ".cnf", ".yaml", ".yml", ".toml", ".ini", ".pem", ".key", ".sh"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}
COMMENT = re.compile(r"^\s*(#|//|/?\*|--|;)|\s+(#|//)\s.*$")


def run(cmd, timeout=12, stdin=""):
    try:
        p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout,
                           encoding="utf-8", errors="replace")
        return p.returncode, p.stdout + p.stderr
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return -1, str(e)


def split_target(t, default):
    host, _, port = t.rpartition(":") if ":" in t else (t, "", str(default))
    return host.strip("[]"), int(port or default)


def is_private(host):
    try:
        infos = {i[4][0] for i in socket.getaddrinfo(host, None)}
    except socket.gaierror:
        return True  # non résolu : le scan échouera de toute façon
    return all(ipaddress.ip_address(a.split("%")[0]).is_private or ipaddress.ip_address(a.split("%")[0]).is_loopback
               for a in infos)


def asset(ref, name, asset_type, endpoint, status, extra=None, props=None):
    c = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
         "cryptoProperties": {"assetType": asset_type, **(extra or {})},
         "properties": [{"name": "qready:endpoint", "value": endpoint},
                        {"name": "qready:status", "value": status}]}
    for k, v in (props or {}).items():
        c["properties"].append({"name": "qready:" + k, "value": str(v)})
    return c


def probe_tls(host, port):
    out, base = [], ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host, "-tls1_3"]
    ok_groups = []
    for g in TLS_GROUPS:
        code, txt = run(base + ["-groups", g])
        if re.search(r"Cipher is (?!\(NONE\))", txt):
            ok_groups.append(g)
    code, txt = run(base + ["-showcerts"])
    if not re.search(r"Cipher is (?!\(NONE\))", txt):
        return probe_tls_legacy(host, port)
    neg = re.search(r"(?:Negotiated TLS1\.3 group|Server Temp Key):\s*([^\s,]+)", txt)
    cipher = re.search(r"Cipher is (\S+)", txt)
    hyb = [g for g in ok_groups if HYBRID.search(g)]
    ep = f"{host}:{port}"
    out.append(asset(f"tls-{host}-{port}", "TLS 1.3", "protocol", ep, "hyb" if hyb else "vul",
                     {"protocolProperties": {"type": "tls", "version": "1.3",
                                             "cipherSuites": [{"name": cipher.group(1)}] if cipher else []}},
                     {"kex": ", ".join(hyb) if hyb else (neg.group(1) if neg else ", ".join(ok_groups)),
                      "groups": " ".join(ok_groups), "default-group": neg.group(1) if neg else "?"}))
    out += cert_asset(txt, host, port)
    if cipher:
        out.append(asset(f"cipher-{host}-{port}", cipher.group(1), "algorithm", ep, "ok",
                         {"algorithmProperties": {"primitive": "ae"}}))
    return out


def probe_tls_legacy(host, port):
    """Pas de TLS 1.3 : on mesure quand même ce que le serveur parle (parc ancien)."""
    _, txt = run(["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host,
                  "-cipher", "ALL:@SECLEVEL=0", "-showcerts"])
    proto = re.search(r"Protocol\s*:\s*(\S+)", txt)
    cipher = re.search(r"Cipher is (?!\(NONE\))(\S+)", txt) or re.search(r"Cipher\s*:\s*(?!0000)(\S+)", txt)
    if not (proto and cipher):
        print(f"  ! TLS {host}:{port} injoignable (ni TLS 1.3 ni version ancienne)", file=sys.stderr)
        return []
    ep, v = f"{host}:{port}", proto.group(1)
    out = [asset(f"tls-{host}-{port}", v.replace("TLSv", "TLS ").replace("SSLv", "SSL "), "protocol", ep,
                 "weak" if LEGACY.search(v) else "vul",
                 {"protocolProperties": {"type": "tls", "version": v.replace("TLSv", "").replace("SSLv", "ssl")}},
                 {"kex": "classique (pas de TLS 1.3)", "cipher": cipher.group(1)})]
    return out + cert_asset(txt, host, port)


def cert_asset(txt, host, port):
    ep = f"{host}:{port}"
    pem = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", txt, re.S)
    if not pem:
        return []
    _, x = run(["openssl", "x509", "-noout", "-text"], stdin=pem.group(0))
    pk = re.search(r"Public Key Algorithm:\s*(\S+)", x)
    bits = re.search(r"Public-Key:\s*\((\d+) bit", x)
    sig = re.search(r"Signature Algorithm:\s*(\S+)", x)
    na = re.search(r"Not After\s*:\s*(.+)", x)
    alg = {"rsaEncryption": "RSA-", "id-ecPublicKey": "ECDSA P-", "ED25519": "Ed25519", "ED448": "Ed448"}
    raw = pk.group(1) if pk else "?"
    name = alg.get(raw, raw + "-") + (bits.group(1) if bits and raw in ("rsaEncryption", "id-ecPublicKey") else "")
    name = name.rstrip("-")
    st = "pq" if pk and re.search(r"ML-?DSA|SLH-?DSA", pk.group(1), re.I) else "vul"
    return [asset(f"cert-{host}-{port}", name, "certificate", ep + " (certificat)", st,
                  {"certificateProperties": {"certificateFormat": "X.509",
                                             "notValidAfter": na.group(1).strip() if na else ""}},
                  {"signature": sig.group(1) if sig else "?"})]


def probe_ssh(host, port):
    base = ["ssh", "-v", "-p", str(port), "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={os.devnull}",
            "-o", "PreferredAuthentications=none", "-o", "HostKeyAlgorithms=+ssh-rsa",
            "-o", "Ciphers=+aes128-cbc,3des-cbc", "-o", "MACs=+hmac-sha1", f"qready-probe@{host}", "exit"]
    ok, hostkey = [], None
    for k in SSH_KEX:
        _, txt = run(base[:1] + ["-o", f"KexAlgorithms={k}"] + base[1:])
        m = re.search(r"kex: algorithm: (\S+)", txt)
        if m and m.group(1) == k:
            ok.append(k)
        hk = re.search(r"Server host key: (\S+)", txt)
        hostkey = hostkey or (hk.group(1) if hk else None)
    if not ok:
        print(f"  ! SSH {host}:{port} injoignable ou aucun KEX connu", file=sys.stderr)
        return []
    ep = f"{host}:{port}"
    hyb = [k for k in ok if HYBRID.search(k)]
    out = [asset(f"ssh-{host}-{port}", "SSH 2.0", "protocol", ep,
                 "hyb" if hyb else "weak" if all(LEGACY.search(k) for k in ok) else "vul",
                 {"protocolProperties": {"type": "ssh", "version": "2.0"}},
                 {"kex": ", ".join(hyb) if hyb else ok[0], "kex-accepted": " ".join(ok)})]
    if hostkey:
        out.append(asset(f"hostkey-{host}-{port}", hostkey, "algorithm", ep + " (clé d'hôte)", "vul",
                         {"algorithmProperties": {"primitive": "signature"}}))
    return out


def scan_code(root):
    out, n = [], 0
    rules = [(a, re.compile(b, re.I if a in ("MD5", "SHA-1") else 0), c, d) for a, b, c, d in CODE_RULES]
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for f in files:
            if os.path.splitext(f)[1].lower() not in CODE_EXT:
                continue
            path = os.path.join(d, f)
            try:
                lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
            except OSError:
                continue
            code = [COMMENT.sub("", l) if not COMMENT.match(l) else "" for l in lines]  # ignore les commentaires
            for name, rx, st, prim in rules:
                for i, line in enumerate(code, 1):
                    if rx.search(line):
                        n += 1
                        loc = f"{os.path.relpath(path, root)}:{i}".replace("\\", "/")
                        out.append(asset(f"code-{n}", name, "algorithm", loc, st,
                                         {"algorithmProperties": {"primitive": prim}}))
                        break  # une occurrence par règle et par fichier suffit pour l'inventaire
    return out


def main():
    ap = argparse.ArgumentParser(description="Inventaire cryptographique -> CBOM CycloneDX 1.6")
    ap.add_argument("--tls", action="append", default=[], metavar="HOTE:PORT")
    ap.add_argument("--ssh", action="append", default=[], metavar="HOTE:PORT")
    ap.add_argument("--code", action="append", default=[], metavar="DOSSIER")
    ap.add_argument("--authorized", action="store_true",
                    help="j'atteste être propriétaire des cibles publiques ou autorisé·e à les tester")
    ap.add_argument("-o", "--output", default="cbom.json")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if a.tls:
        m = re.search(r"OpenSSL (\d+)\.(\d+)", run(["openssl", "version"])[1])
        if not m or (int(m.group(1)), int(m.group(2))) < (3, 5):
            print("Attention : OpenSSL < 3.5, les groupes ML-KEM ne peuvent pas être sondés "
                  "(un serveur hybride apparaîtra comme vulnérable).", file=sys.stderr)
    if not (a.tls or a.ssh or a.code):
        ap.error("donnez au moins une cible : --tls, --ssh ou --code")

    comps = []
    for kind, targets, port, fn in (("TLS", a.tls, 443, probe_tls), ("SSH", a.ssh, 22, probe_ssh)):
        for t in targets:
            host, p = split_target(t, port)
            if not is_private(host) and not a.authorized:
                sys.exit(f"Refusé : {host} est une adresse publique. Ajoutez --authorized seulement si "
                         "vous en êtes propriétaire ou si vous avez une autorisation écrite.")
            print(f"- {kind} {host}:{p}", flush=True)
            comps += fn(host, p)
    for root in a.code:
        print(f"- code {root}", flush=True)
        comps += scan_code(root)

    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": {"timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "tools": {"components": [{"type": "application", "name": "qready_scan.py", "version": "0.1"}]}},
           "components": comps}
    with open(a.output, "w", encoding="utf-8") as f:
        json.dump(bom, f, ensure_ascii=False, indent=2)

    labels = {"vul": "VULNÉRABLE", "weak": "OBSOLÈTE", "hyb": "HYBRIDE", "pq": "POST-QUANTIQUE", "ok": "OK"}
    print(f"\n{len(comps)} actifs -> {a.output}")
    for c in comps:
        props = {p["name"]: p["value"] for p in c["properties"]}
        kex = f"  [KEX {props['qready:kex']}]" if "qready:kex" in props else ""
        print(f"  {labels[props['qready:status']]:<15} {c['name']:<28} {props['qready:endpoint']}{kex}")


if __name__ == "__main__":
    main()
