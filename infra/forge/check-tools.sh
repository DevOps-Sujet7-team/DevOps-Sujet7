#!/usr/bin/env bash
# Exécuté par la CI sur s7-forge : refuse de construire si les outils installés ne sont pas ceux de versions.yaml.
set -euo pipefail
cd "$(dirname "$0")/../.."
want() { grep -E "^$1:" versions.yaml | sed -E 's/^[^:]*:[[:space:]]*"?([^"#]*)"?.*$/\1/' | sed -E 's/[[:space:]]+$//'; }
bk_want="$(want buildkit)"; crane_want="$(want crane)"; syft_want="$(want syft)"; trivy_want="$(want trivy)"; cosign_want="$(want cosign)"
command -v syft >/dev/null || { echo "::error::syft absent de la forge : relancer make registry"; exit 1; }
command -v trivy >/dev/null || { echo "::error::trivy absent de la forge : relancer make registry"; exit 1; }
command -v cosign >/dev/null || { echo "::error::cosign absent de la forge : relancer make registry"; exit 1; }
bk_have="$(buildctl --version | awk '{print $3}')"
crane_have="v$(crane version)"
syft_have="v$(SYFT_CHECK_FOR_APP_UPDATE=false syft version -o json | jq -r .version)"
trivy_have="v$(trivy --config "" --version -f json | jq -r .Version)"   # --config "" : pas de trivy.yaml lu dans le dépôt
cosign_have="$(cosign version --json 2>/dev/null | jq -r .gitVersion)"
echo "buildctl : $bk_have (attendu $bk_want) ; crane : $crane_have (attendu $crane_want) ; syft : $syft_have (attendu $syft_want) ; trivy : $trivy_have (attendu $trivy_want) ; cosign : $cosign_have (attendu $cosign_want)"
[ "$bk_have" = "$bk_want" ] || { echo "::error::buildctl $bk_have au lieu de $bk_want : relancer make registry"; exit 1; }
[ "$crane_have" = "$crane_want" ] || { echo "::error::crane $crane_have au lieu de $crane_want : relancer make registry"; exit 1; }
[ "$syft_have" = "$syft_want" ] || { echo "::error::syft $syft_have au lieu de $syft_want : relancer make registry"; exit 1; }
[ "$trivy_have" = "$trivy_want" ] || { echo "::error::trivy $trivy_have au lieu de $trivy_want : relancer make registry"; exit 1; }
[ "$cosign_have" = "$cosign_want" ] || { echo "::error::cosign $cosign_have au lieu de $cosign_want : relancer make registry"; exit 1; }
buildctl debug workers >/dev/null || { echo "::error::buildkitd injoignable (groupe buildkit ?)"; exit 1; }
curl -fsS -o /dev/null https://registry.s7.internal/v2/ || { echo "::error::registre injoignable en TLS"; exit 1; }
echo "outils et registre conformes"
