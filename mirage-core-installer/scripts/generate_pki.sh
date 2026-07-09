#!/usr/bin/env bash
# Génère un PKI frais (CA + certificat serveur VM2 + certificat client VM1) pour une
# installation Mission Mirage donnée. Remplace la CA figée de mirage-vm1-stunnel-bundle/,
# dont la clé privée n'est plus disponible : chaque installation doit avoir son propre PKI,
# jamais réutilisé entre déploiements (même principe que la clé SSH dédiée par installation).
#
# Usage: generate_pki.sh <output_dir> <server_cn_or_ip>
#
# Produit dans <output_dir> :
#   ca.crt                    (à distribuer aux deux côtés, jamais la clé CA elle-même)
#   server.crt server.key     (VM2 — stunnel-server)
#   client.crt client.key     (VM1 — stunnel-client + file-pusher, mTLS)
set -euo pipefail

OUT_DIR="${1:?Usage: generate_pki.sh <output_dir> <server_cn_or_ip>}"
SERVER_CN="${2:?Usage: generate_pki.sh <output_dir> <server_cn_or_ip>}"

mkdir -p "$OUT_DIR"
cd "$OUT_DIR"

# --- CA ---
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
chmod 600 ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 \
    -subj "/CN=mirage-ca/O=MissionMirage" \
    -out ca.crt

# --- Certificat serveur (VM2 — stunnel-server) ---
openssl ecparam -name prime256v1 -genkey -noout -out server.key
chmod 600 server.key
openssl req -new -key server.key -subj "/CN=${SERVER_CN}/O=MissionMirage" -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 1825 -sha256 \
    -extfile <(printf "subjectAltName=DNS:%s,IP:%s" "$SERVER_CN" "$SERVER_CN" 2>/dev/null || true) \
    -out server.crt
rm -f server.csr

# --- Certificat client (VM1 — stunnel-client + file-pusher) ---
openssl ecparam -name prime256v1 -genkey -noout -out client.key
chmod 600 client.key
openssl req -new -key client.key -subj "/CN=vm1-sensor.mirage/O=MissionMirage" -out client.csr
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 1825 -sha256 \
    -out client.crt
rm -f client.csr

# La clé privée de la CA ne sert plus une fois les deux certs signés : elle est gardée dans
# <output_dir> pour permettre une re-signature future (ex. renouvellement), mais n'est jamais
# incluse dans le bundle transmis à VM1 (voir wizard.py — seul ca.crt y est copié).
rm -f ca.srl

echo "PKI généré dans $OUT_DIR :"
ls -la "$OUT_DIR"
