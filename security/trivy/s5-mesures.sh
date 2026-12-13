#!/usr/bin/env bash
# Spike S5 (docs/spikes/S5.md) : coût de Trivy et blocage de la variante vulnérable, mesurés sur s7-forge.
# Lancé depuis debian222. Sur la forge, tout se passe dans /tmp/s5, supprimé à la fin : rien n'est poussé
# dans le registre, rien n'est signé, le cache Trivy du runner (/home/runner/.cache/trivy) n'est pas touché.
# Mêmes options que la CI (--config "", --scanners vuln, archive OCI construite par BuildKit, pas de Docker).
#   1. base de vulnérabilités téléchargée dans un cache vide : durée, taille, date
#   2. build sans cache des deux variantes (app/Dockerfile, app/Dockerfile.vuln), cible runtime, répertoire OCI
#      (tar=false, comme la CI : Trivy 0.76.1 n'ouvre pas une archive OCI en un seul .tar, et sort alors avec le
#      code 1) ; plus un build de la variante saine AVEC le cache de BuildKit, sans GIT_SHA (couche apt périmée)
#   3. scan bloquant, 3 fois par variante : durée et code de sortie (attendu 0 / 1)
#   4. rapports complets : ce que bloque le seuil, ce que masque --ignore-unfixed
#   5. format cosign-vuln (attestation de la CI) ; 6. SBOM Syft (nombre de composants)
#   7. image déployée dans demo (construite par la CI), rescannée avec la base du jour (lecture seule du registre)
# Usage : bash security/trivy/s5-mesures.sh [fichier-rapport]
# shellcheck source=../../infra/lib.sh
source "$(dirname "$0")/../../infra/lib.sh"
need tar

RAPPORT="${1:-/dev/null}"
step_start "S5 : mesures Trivy sur s7-forge"
DEPLOYEE="$(kctl -n demo get deploy demo-app -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null || true)"
[[ "$DEPLOYEE" == registry.s7.internal/s7/*@sha256:* ]] || { warn "image déployée introuvable : section 7 sautée"; DEPLOYEE=""; }
tar -C "$S7_ROOT" -cf - app | vssh s7-forge 'rm -rf /tmp/s5 && mkdir -p /tmp/s5 && tar -C /tmp/s5 -xf -'

# Le script distant n'utilise pas set -e : un scan qui bloque (code 1) est un résultat attendu.
vssh s7-forge "bash -s -- '$DEPLOYEE'" <<'DISTANT' | tee "$RAPPORT"
set -u
DEPLOYEE="${1:-}"
W=/tmp/s5
cd "$W" || exit 1
export TRIVY_CACHE_DIR="$W/cache"
ms() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
SCAN=(trivy --config "" image --scanners vuln --skip-version-check --no-progress)

echo "# Spike S5 - $(date '+%Y-%m-%d %H:%M %Z') - $(hostname) ($(nproc) vCPU, $(free -m | awk '/^Mem/ {print $2}') Mo)"
echo "# trivy $(trivy --version -f json | jq -r .Version), syft $(syft version -o json | jq -r .version), $(buildctl --version | awk '{print $1, $3}')"
echo

echo "## 1. Base de vulnérabilités, cache vide"
rm -rf "$TRIVY_CACHE_DIR"
d=$(date +%s%N)
trivy --config "" image --download-db-only --no-progress --skip-version-check >"$W/db.log" 2>&1; rc=$?
echo "téléchargement : $(ms "$d") ms (code $rc)"
grep -iE 'download|mirror|ghcr|error' "$W/db.log" | sed 's/^/  /' | head -5
echo "taille sur disque : $(du -sh "$TRIVY_CACHE_DIR/db" | cut -f1) ($(du -sb "$TRIVY_CACHE_DIR/db" | cut -f1) octets)"
echo "taille téléchargée (couche de mirror.gcr.io/aquasec/trivy-db:2) : $(crane manifest mirror.gcr.io/aquasec/trivy-db:2 2>/dev/null | jq '[.layers[].size] | add') octets"
trivy --config "" --version -f json | jq -r '.VulnerabilityDB | "base : version \(.Version), mise à jour \(.UpdatedAt), suivante \(.NextUpdate)"'
echo

echo "## 2. Build (cible runtime, répertoire OCI comme la CI)"
echo "(saine et vuln : sans cache, donc correctifs Debian du jour ; saine-cache : cache de BuildKit, GIT_SHA par défaut)"
for v in saine-cache saine vuln; do
  f=Dockerfile; [ "$v" = vuln ] && f=Dockerfile.vuln
  cache=(--no-cache); [ "$v" = saine-cache ] && cache=()
  d=$(date +%s%N)
  sudo buildctl build --frontend dockerfile.v0 --local context=app --local dockerfile=app "${cache[@]}" \
    --opt filename="$f" --opt target=runtime --output type=oci,dest="$W/$v",tar=false >"$W/build-$v.log" 2>&1; rc=$?
  echo "$v ($f) : build $(ms "$d") ms, code $rc, image $(du -sh "$W/$v" 2>/dev/null | cut -f1) ($(du -sb "$W/$v" 2>/dev/null | cut -f1) octets, couches compressées)"
  [ "$rc" -eq 0 ] || tail -15 "$W/build-$v.log"
done
sudo chown -R "$(id -u):$(id -g)" "$W/saine-cache" "$W/saine" "$W/vuln"
echo

echo "## 3. Scan bloquant (HIGH,CRITICAL corrigeables), base en cache, 3 essais par variante"
echo "(l'essai 1 remplit aussi le cache d'analyse des couches ; les essais 2 et 3 sont entièrement à chaud)"
for v in saine vuln saine-cache; do
  n=3; [ "$v" = saine-cache ] && n=1
  for i in $(seq "$n"); do
    d=$(date +%s%N)
    "${SCAN[@]}" --input "$W/$v" --skip-db-update --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 \
      --format table >"$W/scan-$v-$i.txt" 2>&1; rc=$?
    grep -q FATAL "$W/scan-$v-$i.txt" && etat="ERREUR DU SCAN" || etat="scan complet"
    echo "$v essai $i : $(ms "$d") ms, code $rc ($etat)"
  done
done
echo "--- piège : la même image en archive OCI .tar (un seul fichier)"
tar -C "$W/saine" -cf "$W/saine-oci.tar" .
"${SCAN[@]}" --input "$W/saine-oci.tar" --skip-db-update --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 >"$W/piege.txt" 2>&1
echo "code $? ; $(grep -o 'unable to open [^:]*: [^*]*' "$W/piege.txt" | head -2 | tr '\n' ' ')"
echo "--- tableau du scan bloquant, variante vulnérable :"
grep -vE '^\s*$' "$W/scan-vuln-3.txt" | grep -vE 'INFO|WARN' | head -30
echo

echo "## 4. Rapports complets (sans seuil)"
for v in saine vuln saine-cache; do
  "${SCAN[@]}" --input "$W/$v" --skip-db-update --format json -o "$W/$v.json" 2>/dev/null
  echo "$v : vulnérabilités par sévérité (total / avec correctif)"
  jq -r '[.Results[]?.Vulnerabilities[]?] as $v | ["CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN"][] as $s
    | "  \($s) : \([$v[] | select(.Severity == $s)] | length) / \([$v[] | select(.Severity == $s and (.FixedVersion // "") != "")] | length)"' "$W/$v.json"
  jq -r '.Metadata.OS | "  système : \(.Family) \(.Name)"' "$W/$v.json"
done
for v in saine vuln saine-cache; do
  echo "HIGH/CRITICAL avec correctif, $v (ce qui bloque) :"
  jq -r '.Results[]? | .Target as $t | .Vulnerabilities[]? | select((.Severity == "HIGH" or .Severity == "CRITICAL") and (.FixedVersion // "") != "")
    | "  \(.VulnerabilityID) \(.Severity) \(.PkgName) \(.InstalledVersion) -> \(.FixedVersion) [\($t | split(" ")[0])] \(.Title // "" | .[0:60])"' "$W/$v.json"
done
echo "HIGH/CRITICAL sans correctif, variante saine (masquées par --ignore-unfixed) :"
jq -r '.Results[]? | .Vulnerabilities[]? | select((.Severity == "HIGH" or .Severity == "CRITICAL") and (.FixedVersion // "") == "")
  | "  \(.VulnerabilityID) \(.Severity) \(.PkgName) \(.InstalledVersion) (\(.Status // "?"))"' "$W/saine.json" | sort -u
echo

echo "## 5. Format cosign-vuln (prédicat de l'attestation vuln de la CI)"
trivy --config "" convert --format cosign-vuln -o "$W/vuln.cosign.json" "$W/vuln.json" 2>/dev/null
jq -c '{cles: keys, scanner: .scanner.uri, version: .scanner.version, base: .scanner.db.uri, debut: .metadata.scanStartedOn}' "$W/vuln.cosign.json"
echo "taille : $(stat -c %s "$W/vuln.cosign.json") octets"
echo

echo "## 6. SBOM CycloneDX (Syft)"
for v in saine vuln; do
  d=$(date +%s%N)
  syft scan -q "oci-dir:$W/$v" -o cyclonedx-json="$W/$v.cdx.json"
  echo "$v : $(jq '.components | length' "$W/$v.cdx.json") composants dont $(jq '[.components[] | select(.type == "file")] | length' "$W/$v.cdx.json") fichiers ($(ms "$d") ms) ; paquets :" \
    "$(jq -r '[.components[].purl // "" | capture("^pkg:(?<t>[a-z]+)/").t] | group_by(.) | map("\(.[0]) \(length)") | join(", ")' "$W/$v.cdx.json")"
done

echo
echo "## 7. Image déployée dans demo, rescannée avec la base du jour"
if [ -n "$DEPLOYEE" ]; then
  echo "image : $DEPLOYEE"
  d=$(date +%s%N)
  "${SCAN[@]}" --skip-db-update --format json -o "$W/deployee.json" "$DEPLOYEE" 2>"$W/deployee.log"; rc=$?
  echo "scan complet : $(ms "$d") ms (code $rc, couches lues dans le registre)"
  jq -r '[.Results[]?.Vulnerabilities[]?] as $v | "HIGH/CRITICAL : \([$v[] | select(.Severity == "HIGH" or .Severity == "CRITICAL")] | length), dont avec correctif : \([$v[] | select((.Severity == "HIGH" or .Severity == "CRITICAL") and (.FixedVersion // "") != "")] | length)"' "$W/deployee.json"
  jq -r '.Results[]? | .Vulnerabilities[]? | select((.Severity == "HIGH" or .Severity == "CRITICAL") and (.FixedVersion // "") != "")
    | "  \(.VulnerabilityID) \(.Severity) \(.PkgName) \(.InstalledVersion) -> \(.FixedVersion)"' "$W/deployee.json"
  "${SCAN[@]}" --skip-db-update --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --format table "$DEPLOYEE" >/dev/null 2>&1
  echo "seuil de la CI appliqué aujourd'hui : code $?"
else
  echo "sautée (image déployée introuvable)"
fi

cd / && sudo rm -rf "$W" && echo && echo "# /tmp/s5 supprimé sur $(hostname)"
DISTANT
step_end
