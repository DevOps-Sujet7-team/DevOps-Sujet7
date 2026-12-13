#!/usr/bin/env bash
# make policies (après install.sh) : applique les politiques finales du namespace demo (security/kyverno/politiques/,
# ADR-004) : origine des images (ValidatingPolicy) et signature Cosign (ImageValidatingPolicy).
# - La clé publique est lue dans security/cosign/cosign.pub et remplace __COSIGN_PUB__ (même indentation) : une
#   rotation de clé (ADR-003) ne modifie que ce fichier.
# - Deny par défaut. --audit applique les mêmes politiques en Audit : mise en place progressive (ADR-004, règle 4)
#   ou procédure de secours si la politique bloque demo (R7 : pod admis 0,5 s après le passage en Audit, spike S4).
# Relançable : kubectl apply affiche created, configured ou unchanged ; le script attend que chaque politique soit prête.
# Usage : bash security/kyverno/politiques.sh [--audit]
# shellcheck source=../../infra/lib.sh
source "$(dirname "$0")/../../infra/lib.sh"
need awk

MODE=Deny
case "${1:-}" in
  "") ;;
  --audit) MODE=Audit ;;
  *) die "usage : $0 [--audit]" ;;
esac
PUB="$S7_ROOT/security/cosign/cosign.pub"
DIR="$S7_ROOT/security/kyverno/politiques"

step_start "kyverno : politiques de demo ($MODE)"
[[ -f "$S7_KUBECONFIG" ]] || die "kubeconfig absent : $S7_KUBECONFIG (make cluster)"
grep -q 'BEGIN PUBLIC KEY' "$PUB" || die "clé publique absente : $PUB"
kctl get crd validatingpolicies.policies.kyverno.io imagevalidatingpolicies.policies.kyverno.io >/dev/null 2>&1 \
  || die "Kyverno absent : lancer d'abord security/kyverno/install.sh (make policies)"

rendu="$(for f in "$DIR"/*.yaml; do
  echo "---"
  awk -v pub="$PUB" -v mode="$MODE" '
    /__COSIGN_PUB__/ { pad = substr($0, 1, index($0, "__COSIGN_PUB__") - 1)
                       while ((getline l < pub) > 0) print pad l
                       close(pub); next }
    /^  validationActions: \[Deny\]/ { sub(/\[Deny\]/, "[" mode "]") }
    { print }' "$f"
done)"
grep -q '__COSIGN_PUB__' <<<"$rendu" && die "clé publique non injectée dans les politiques"
[[ "$(grep -c "^  validationActions: \[$MODE\]" <<<"$rendu")" -eq "$(grep -c '^kind:' <<<"$rendu")" ]] \
  || die "une politique n'est pas en $MODE (validationActions: [Deny] attendu dans chaque fichier)"

mapfile -t noms < <(kctl apply -f - -o name <<<"$rendu")
[[ "${#noms[@]}" -gt 0 ]] || die "aucune politique appliquée"
for n in "${noms[@]}"; do
  pret=""
  for _ in $(seq 1 30); do
    pret="$(kctl get "$n" -o jsonpath='{.status.conditionStatus.ready}' 2>/dev/null || true)"
    [[ "$pret" == true ]] && break
    sleep 2
  done
  [[ "$pret" == true ]] || die "$n pas prête après 60 s (kctl describe $n)"
  ok "$n : prête, $MODE"
done
step_end
