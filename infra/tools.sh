#!/usr/bin/env bash
# Outils de l'hôte, téléchargés depuis les releases officielles et vérifiés par SHA-256 (versions.yaml) :
#   k3s   : sert de client kubectl (« k3s kubectl »), même version que le cluster
#   crane : lecture des digests (make pins, make deploy)
#   syft  : SBOM CycloneDX ; copié sur s7-forge par make registry pour la CI (ADR-003)
#   trivy : scan de vulnérabilités bloquant ; copié sur s7-forge par make registry pour la CI (ADR-003)
#   cosign: signature et attestations (clé statique, sans Rekor) ; copié sur s7-forge par make registry (ADR-003)
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"
need curl sha256sum tar

K3S_V="$(ver k3s)"; K3S_VU="${K3S_V/+/%2B}"
fetch_verified "https://github.com/k3s-io/k3s/releases/download/$K3S_VU/k3s" "$S7_CACHE/k3s-$K3S_V" "$(ver checksums.k3s)"
install -m 0755 "$S7_CACHE/k3s-$K3S_V" "$S7_BIN/k3s"

CRANE_V="$(ver crane)"
fetch_verified "https://github.com/google/go-containerregistry/releases/download/$CRANE_V/go-containerregistry_Linux_x86_64.tar.gz" \
  "$S7_CACHE/crane-$CRANE_V.tar.gz" "$(ver checksums.crane)"
tar -xzf "$S7_CACHE/crane-$CRANE_V.tar.gz" -C "$S7_BIN" crane
chmod 0755 "$S7_BIN/crane"

SYFT_V="$(ver syft)"
fetch_verified "https://github.com/anchore/syft/releases/download/$SYFT_V/syft_${SYFT_V#v}_linux_amd64.tar.gz" \
  "$S7_CACHE/syft-$SYFT_V.tar.gz" "$(ver checksums.syft)"
tar -xzf "$S7_CACHE/syft-$SYFT_V.tar.gz" -C "$S7_BIN" syft
chmod 0755 "$S7_BIN/syft"

TRIVY_V="$(ver trivy)"
fetch_verified "https://github.com/aquasecurity/trivy/releases/download/$TRIVY_V/trivy_${TRIVY_V#v}_Linux-64bit.tar.gz" \
  "$S7_CACHE/trivy-$TRIVY_V.tar.gz" "$(ver checksums.trivy)"
tar -xzf "$S7_CACHE/trivy-$TRIVY_V.tar.gz" -C "$S7_BIN" trivy
chmod 0755 "$S7_BIN/trivy"

COSIGN_V="$(ver cosign)"
fetch_verified "https://github.com/sigstore/cosign/releases/download/$COSIGN_V/cosign-linux-amd64" \
  "$S7_CACHE/cosign-$COSIGN_V" "$(ver checksums.cosign)"
install -m 0755 "$S7_CACHE/cosign-$COSIGN_V" "$S7_BIN/cosign"
ok "outils de l'hôte dans $S7_BIN : k3s $K3S_V (kubectl), crane $CRANE_V, syft $SYFT_V, trivy $TRIVY_V, cosign $COSIGN_V"
