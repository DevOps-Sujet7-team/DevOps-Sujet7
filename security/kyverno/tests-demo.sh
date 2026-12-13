#!/usr/bin/env bash
# Tests des politiques de demo (ADR-004, règle 9) : chaque cas est envoyé à l'API en --dry-run=server. L'admission
# (Pod Security, webhooks Kyverno) s'exécute comme pour un vrai déploiement, mais rien n'est créé.
# Cas : image signée par la CI (par tag : admise et réécrite par digest) ; image non signée ; image d'un autre
# registre ; image signée par une autre clé ; conteneur d'initialisation non signé ; Deployment d'un autre registre.
# Images de test : celles de security/kyverno/s4/images.sh (registry.s7.internal/s7/s4-test:signe, signée avec la clé
# de test du spike S4, et :non-signe), à recréer après une reconstruction du registre.
# Les pods de test respectent Pod Security restricted : un refus vient donc de Kyverno, pas de Pod Security.
# Usage : bash security/kyverno/tests-demo.sh [fichier-rapport]   (sortie standard, et copie dans le fichier)
# Code de sortie : 0 si chaque cas donne le résultat attendu.
# shellcheck source=../../infra/lib.sh
source "$(dirname "$0")/../../infra/lib.sh"

NS=demo
IMAGE=registry.s7.internal/s7/demo-app
AUTRE_CLE=registry.s7.internal/s7/s4-test:signe
NON_SIGNE=registry.s7.internal/s7/s4-test:non-signe
AUTRE_REGISTRE=docker.io/library/nginx:1.27
MSG_ORIGINE="seules les images de registry.s7.internal/s7/"
MSG_SIGNATURE="signature Cosign absente ou invalide"

[[ -f "$S7_KUBECONFIG" ]] || die "kubeconfig absent : $S7_KUBECONFIG (make cluster)"
SHA="$(kctl -n "$NS" get deploy demo-app -o jsonpath='{.spec.template.metadata.annotations.s7\.insa/git-sha}')"
DEPLOYEE="$(kctl -n "$NS" get deploy demo-app -o jsonpath='{.spec.template.spec.containers[0].image}')"
[[ "$SHA" =~ ^[0-9a-f]{40}$ && "$DEPLOYEE" == "$IMAGE@sha256:"* ]] || die "demo-app absente ou non déployée par digest (make deploy)"
SIGNE_TAG="$IMAGE:$SHA"

# Conteneur conforme à Pod Security restricted
conteneur() {
  cat <<EOF
      - name: $1
        image: $2
        securityContext:
          allowPrivilegeEscalation: false
          capabilities: { drop: [ALL] }
EOF
}
pod() {   # pod <nom> <image> [image d'initialisation]
  cat <<EOF
apiVersion: v1
kind: Pod
metadata: { name: test-$1, namespace: $NS }
spec:
  securityContext: { runAsNonRoot: true, runAsUser: 10001, seccompProfile: { type: RuntimeDefault } }
  containers:
$(conteneur app "$2")
EOF
  if [[ -n "${3:-}" ]]; then echo "  initContainers:"; conteneur init "$3"; fi
}
deployment() {   # deployment <nom> <image>
  cat <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: test-$1, namespace: $NS }
spec:
  replicas: 1
  selector: { matchLabels: { app: test-$1 } }
  template:
    metadata: { labels: { app: test-$1 } }
    spec:
      securityContext: { runAsNonRoot: true, runAsUser: 10001, seccompProfile: { type: RuntimeDefault } }
      containers:
$(conteneur app "$2" | sed 's/^/    /')
EOF
}

RAPPORT="${1:-/dev/null}"
: > "$RAPPORT"
dire() { printf '%s\n' "$@" | tee -a "$RAPPORT"; }   # sortie standard et rapport

echecs=0
cas() {   # cas <nom> <attendu : admis|refuse> <message attendu ou motif d'image> <manifeste>
  local nom="$1" attendu="$2" motif="$3" sortie rc debut ms resultat
  debut=$(date +%s%N)
  rc=0   # lib.sh active set -e : un refus (code non nul) ne doit pas arrêter le script
  sortie="$(kctl apply --dry-run=server -o jsonpath='{.spec.containers[*].image}{.spec.template.spec.containers[*].image}' \
            -f - <<<"$4" 2>&1)" || rc=$?
  ms=$(( ($(date +%s%N) - debut) / 1000000 ))
  [[ $rc -eq 0 ]] && resultat=admis || resultat=refuse
  if [[ "$resultat" == "$attendu" && "$sortie" == *"$motif"* ]]; then dire "ok     [$nom] $resultat ($ms ms)"
  else dire "ECHEC  [$nom] $resultat, attendu $attendu avec « $motif » ($ms ms)"; echecs=$((echecs + 1)); fi
  dire "$(sed -E 's/^Error from server[^:]*: //; s/^/       /' <<<"$sortie")"
}

dire "# Tests des politiques de demo - $(date '+%Y-%m-%d %H:%M %Z')" "# Politiques :"
dire "$(kctl get validatingpolicies,imagevalidatingpolicies \
  -o custom-columns='NOM:.metadata.name,MODE:.spec.validationActions,ECHEC:.spec.failurePolicy,PRETE:.status.conditionStatus.ready' \
  | sed 's/^/#   /')"
dire "# Image déployée : $DEPLOYEE (commit $SHA)"
if kctl get validatingpolicies,imagevalidatingpolicies -o jsonpath='{.items[*].spec.validationActions}' | grep -q Audit; then
  dire "# ATTENTION : politique en Audit, les cas « refuse » seront admis (rapports de politique seulement)"
fi
dire ""
cas signe-par-tag   admis  "$IMAGE:$SHA@sha256:" "$(pod signe-par-tag "$SIGNE_TAG")"
cas non-signe       refuse "$MSG_SIGNATURE"      "$(pod non-signe "$NON_SIGNE")"
cas autre-registre  refuse "$MSG_ORIGINE"        "$(pod autre-registre "$AUTRE_REGISTRE")"
cas autre-cle       refuse "$MSG_SIGNATURE"      "$(pod autre-cle "$AUTRE_CLE")"
cas init-non-signe  refuse "$MSG_SIGNATURE"      "$(pod init-non-signe "$DEPLOYEE" "$NON_SIGNE")"
cas deployment-autre-registre refuse "$MSG_ORIGINE" "$(deployment autre-registre "$AUTRE_REGISTRE")"
dire "" "# Résultat : $echecs échec(s)"
[[ $echecs -eq 0 ]]
