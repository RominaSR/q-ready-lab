**Français** | [English](README.en.md)

# Q-Ready Lab

**Prototype R&D d'audit de préparation post-quantique**, pédagogique et ouvert.

**▶ [Ouvrir la démo en ligne](https://rominasr.github.io/q-ready-lab/)**, sans installation : l'audit tourne dans le navigateur et les réponses restent sur votre poste.

[![Aperçu de Q-Ready Lab : score de préparation, domaines et calcul de Mosca](docs/apercu.jpg)](https://rominasr.github.io/q-ready-lab/)

Q-Ready Lab relie deux mondes qui se parlent peu : la sécurité du cycle de développement (SBOM, SAST, PSIRT) et la transition post-quantique. L'idée centrale : **le CBOM est au post-quantique ce que le SBOM est aux CVE**.

## Ce que fait le prototype

| Étape | Outil | Résultat |
|---|---|---|
| Découvrir | `scanner/qready_scan.py` | CBOM CycloneDX 1.6 : groupes TLS 1.3 acceptés, échanges de clés SSH, certificats, crypto dans le code |
| Évaluer | `index.html`, audit guidé | 21 contrôles en 6 domaines, chacun relié à sa source (ANSSI, BSI, NIST, NSA, UE, ETSI, ISO, IETF, GSMA, CRA) |
| Prioriser | Calcul de Mosca | Retard ou marge, selon la durée de secret (X), la durée de migration (Y) et une hypothèse de rupture (Z) |
| Planifier | Feuille de route | Actions classées par échéance : 2026-2027, fin 2030, 2035 |
| Expliquer | « Comprendre » | Shor et Grover, HNDL, ML-KEM / ML-DSA / SLH-DSA / LMS, hybridation, crypto-agilité, coût en octets |

Trois profils d'audit : **équipementier réseau** (IKEv2, signature de firmware, racine de confiance, parc à longue durée de vie), **organisation (DSI)** et **éditeur web / SaaS**.

## Ce qui le distingue

- **CBOM natif.** Le scanner produit du CycloneDX, le même format que le SBOM : il entre dans les outils et le pipeline CI/CD qu'une équipe utilise déjà.
- **Crypto-agilité mesurée, pas seulement « est-ce PQC ? ».** Après la cassure de SIKE (2022) et les travaux de décembre 2026 sur les réseaux structurés, la vraie question est : combien de temps pour changer d'algorithme ?
- **Veille datée et sourcée.** Chaque contrôle cite sa source et sa date ; les sources lues seulement via des tiers sont signalées (`veille/`).
- **Mosca étendu.** Z n'est plus seulement « l'arrivée de l'ordinateur quantique » : depuis l'avis ANSSI du 4/12/2026, la rupture peut aussi venir de l'IA ou de la recherche.
- **Garde-fou éthique.** Le scanner refuse les cibles publiques sans `--authorized`.

## Utilisation

```bash
# Inventaire d'un laboratoire (adresses privées : pas besoin de --authorized)
python3 scanner/qready_scan.py --tls 192.168.56.10:443 --ssh 192.168.56.20:22 --code ./mon-projet -o cbom.json
```

Puis ouvrir `index.html`, section « Scan et CBOM », et importer `cbom.json`.

Prérequis : Python 3.9+, OpenSSL 3.5+ (pour sonder ML-KEM), OpenSSH 9.9+ (pour `mlkem768x25519-sha256`).

## Limites connues (v0.1)

- L'analyse de code fonctionne par motifs : faux positifs et faux négatifs possibles. Étape suivante : brancher le *sonar-cryptography* de la PQCA ou des règles Semgrep.
- IKEv2 n'est pas encore sondé automatiquement (prévu : `ike-scan` et strongSwan 6).
- Le score est une aide à la décision, pas une certification.

## Feuille de route

1. Contrôle CI « policy-as-code » qui bloque l'ajout de cryptographie vulnérable.
2. Veille automatisée (n8n) : NIST, ANSSI, IETF, IACR → changelog du référentiel.
3. Banc de mesure : TLS et IKEv2 classiques ou hybrides sur matériel contraint (latence, fragmentation).
4. Sonde IKEv2 et export du rapport en PDF.

## Licence

[Apache 2.0](LICENSE). Choisie plutôt que MIT pour sa licence de brevets explicite, qui compte dans un domaine où des brevets ont pesé sur la normalisation post-quantique ; c'est aussi la licence d'OpenSSL 3.

---
Prototype R&D de Romina Romay. Outil pédagogique d'auto-évaluation, pas un audit certifié.
