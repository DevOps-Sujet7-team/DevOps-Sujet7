#!/usr/bin/env bash
# Controle automatique du jalon J3 (make check). Reprend les regles de J2 (donc de J1), puis :
# cle publique et configuration de signature sans service, ordre de la chaine dans la CI (SBOM et scan bloquant
# avant le push, signature apres), outils sans action tierce, politique d'admission finale sur demo conforme a
# l'ADR-004, checklist J3 remplie.
# Controle statique du depot : il ne remplace ni la demonstration sur le cluster ni la relecture croisee.
set -u
fail=0
warn() { echo "ATTENTION  $*"; }
ko()   { echo "ECHEC      $*"; fail=1; }
ok()   { echo "ok         $*"; }

echo "--- regles de J2 (et de J1)"
j2_out="$(bash scripts/check-j2.sh)"; j2_rc=$?
grep -v -E '^$|^J2 :' <<<"$j2_out"
[ "$j2_rc" -eq 0 ] || fail=1
echo "--- regles de J3"

ci=.github/workflows/ci.yml
pr=.github/workflows/pr.yml
pub=security/cosign/cosign.pub
cfg=security/cosign/signing-config.json

# 1. Fichiers de J3
manque=0
for f in "$pub" "$cfg" "$ci" "$pr" infra/forge/check-tools.sh security/kyverno/install.sh security/kyverno/values.yaml \
         docs/jalons/j3.md docs/spikes/S4.md docs/spikes/S5.md; do
  [ -f "$f" ] || { ko "fichier manquant : $f"; manque=1; }
done
[ "$manque" -eq 0 ] && ok "fichiers de J3 presents"

# 2. Cle publique Cosign (ECDSA P-256, ADR-003) et configuration de signature sans service (R19)
if [ -f "$pub" ]; then
  if ! command -v openssl >/dev/null 2>&1; then warn "openssl absent : cle publique non controlee"
  elif openssl pkey -pubin -in "$pub" -noout -text 2>/dev/null | grep -q 'prime256v1'; then
    ok "cle publique Cosign ECDSA P-256 ($pub)"
  else ko "$pub n'est pas une cle publique ECDSA P-256 lisible"; fi
fi
if [ -f "$cfg" ]; then
  if ! python3 -c 'import json, sys; json.load(open(sys.argv[1]))' "$cfg" 2>/dev/null; then
    ko "$cfg n'est pas un JSON valide"
  elif grep -q -i 'url' "$cfg"; then
    ko "$cfg declare un service (Rekor, TSA ou Fulcio) : signature publiee hors du labo (R19)"
  else ok "configuration de signature sans service ($cfg)"; fi
fi

# 3. Chaine de la CI : SBOM et scan bloquant avant le push, signature apres (ADR-003, ordre des etapes)
if [ -f "$ci" ]; then
  # Numero de la premiere ligne (hors commentaire) qui correspond au motif
  ligne() { grep -n -E "$1" "$ci" | grep -v -E '^[0-9]+:[[:space:]]*#' | head -1 | cut -d: -f1; }
  l_sbom=$(ligne '^[[:space:]]*syft scan ')
  l_scan=$(ligne '^[[:space:]]*trivy .*--exit-code 1')
  l_push=$(ligne '^[[:space:]]*crane push ')
  l_sign=$(ligne '^[[:space:]]*cosign sign ')
  if [ -z "$l_sbom" ] || [ -z "$l_scan" ] || [ -z "$l_push" ] || [ -z "$l_sign" ]; then
    ko "$ci : etape absente (syft scan : ${l_sbom:-absent}, trivy bloquant : ${l_scan:-absent}, crane push : ${l_push:-absent}, cosign sign : ${l_sign:-absent})"
  elif [ "$l_sbom" -lt "$l_push" ] && [ "$l_scan" -lt "$l_push" ] && [ "$l_push" -lt "$l_sign" ]; then
    ok "ordre de la CI : SBOM (l. $l_sbom) et scan bloquant (l. $l_scan) avant le push (l. $l_push), signature apres (l. $l_sign)"
  else
    ko "ordre de la CI : SBOM l. $l_sbom, scan l. $l_scan, push l. $l_push, signature l. $l_sign (attendu : SBOM et scan < push < signature)"
  fi

  # Seuil du scan bloquant
  scan=""; [ -n "$l_scan" ] && scan=$(sed -n "${l_scan}p" "$ci")
  if [[ "$scan" == *"--severity HIGH,CRITICAL"* && "$scan" == *"--ignore-unfixed"* ]]; then
    ok "scan Trivy bloquant : HIGH,CRITICAL corrigeables (ADR-003)"
  else ko "scan Trivy bloquant sans --severity HIGH,CRITICAL --ignore-unfixed (ADR-003)"; fi

  # Signature et attestations : sans Rekor, cle lue en memoire, digest et non tag
  cmds=$(grep -h -E '^[[:space:]]*cosign (sign|attest) ' .github/workflows/*.yml || true)
  if [ -z "$cmds" ]; then ko "aucune commande cosign sign ou attest dans les workflows"
  else
    bad=$(grep -v -e '--signing-config' <<<"$cmds" || true)
    [ -z "$bad" ] && ok "signature et attestations avec --signing-config (sans Rekor, R19)" \
      || { echo "$bad"; ko "cosign sign/attest sans --signing-config : la signature partirait vers Rekor (R19)"; }
    bad=$(grep -v -e '--key env://' <<<"$cmds" || true)
    [ -z "$bad" ] && ok "cle privee passee par env:// (jamais ecrite sur le disque)" \
      || { echo "$bad"; ko "cosign sign/attest sans --key env:// (ADR-003)"; }
    if grep -q -E ':\$GITHUB_SHA|:\$\{\{ *github\.sha' <<<"$cmds"; then ko "signature d'un tag : seul le digest doit etre signe (ADR-003)"
    else ok "aucune signature par tag"; fi
  fi
  grep -n -e '--tlog-upload' .github/workflows/*.yml && ko "option --tlog-upload depreciee (S3) : utiliser --signing-config"
  grep -q -E '^[[:space:]]*environment:[[:space:]]*signing([[:space:]]|$)' "$ci" \
    && ok "job de signature dans l'environment signing" || ko "$ci : job sans environment: signing (R4)"
  if grep -q -E '^[[:space:]]*cosign verify .*--key' "$ci" && grep -q "$pub" "$ci"; then
    ok "signature verifiee dans le job avec $pub"
  else ko "$ci : pas de cosign verify avec $pub apres la signature"; fi
fi

# 4. Outils de la chaine : aucune action tierce, versions et sommes figees, controle sur la forge (R9)
bad=$(grep -h -n -E '^[[:space:]]*-?[[:space:]]*uses:' .github/workflows/*.yml \
      | grep -i -E 'trivy-action|cosign-installer|sbom-action|anchore|sigstore/' || true)
[ -z "$bad" ] && ok "aucune action tierce pour Syft, Trivy ou Cosign" || { echo "$bad"; ko "action tierce de supply chain (ADR-003, R9)"; }
outils=0
for t in syft trivy cosign; do
  grep -q -E "^$t:[[:space:]]*\"v[0-9]" versions.yaml || { ko "versions.yaml : version de $t absente"; outils=1; }
  grep -q -E "^  $t:[[:space:]]*\"[0-9a-f]{64}\"" versions.yaml || { ko "versions.yaml : somme SHA-256 de $t absente"; outils=1; }
  grep -q "(want $t)" infra/forge/check-tools.sh 2>/dev/null \
    || { ko "infra/forge/check-tools.sh ne controle pas la version de $t"; outils=1; }
done
grep -n -E '^trivy:.*v0\.69\.[456]"' versions.yaml && { ko "version de Trivy compromise (mars 2026)"; outils=1; }
[ "$outils" -eq 0 ] && ok "versions de syft, trivy et cosign figees et controlees sur la forge"

# 5. Pull requests : ni secret, ni push, ni signature (ADR-002, regle 1)
if [ -f "$pr" ]; then
  if grep -n -E 'secrets\.|cosign |crane (push|auth)' "$pr"; then ko "$pr utilise un secret, pousse ou signe"
  else ok "workflow de PR sans secret, sans push ni signature"; fi
fi

# 6. Politique d'admission finale : fichiers YAML de security/kyverno/ hors brouillons de S4 et valeurs Helm
mapfile -t pols < <(find security/kyverno -name '*.yaml' -not -path '*/s4/*' -not -name values.yaml 2>/dev/null | sort)
ivpol=()
[ "${#pols[@]}" -gt 0 ] && mapfile -t ivpol < <(grep -l -E '^kind:[[:space:]]*ImageValidatingPolicy' "${pols[@]}")
if [ "${#ivpol[@]}" -eq 0 ]; then
  ko "aucune ImageValidatingPolicy finale dans security/kyverno/ (hors s4/) : politique sur demo a ecrire (ADR-004)"
else
  ok "politique(s) finale(s) : ${pols[*]}"
  # Regles de conception de l'ADR-004, sur toutes les politiques finales (origine et signature peuvent etre separees)
  tout=$(grep -h -v -E '^[[:space:]]*#' "${pols[@]}")
  img=$(grep -h -v -E '^[[:space:]]*#' "${ivpol[@]}")
  grep -q -E '(^|[^a-z0-9-])demo([^a-z0-9-]|$)' <<<"$tout" \
    && ok "perimetre : namespace demo" || ko "la politique ne vise pas le namespace demo (ADR-004, regle 3)"
  grep -q 's4-test' <<<"$tout" && ko "la politique finale vise encore le namespace de test s4-test"
  grep -q 'registry.s7.internal/s7/' <<<"$tout" \
    && ok "regle d'origine : registry.s7.internal/s7/" || ko "regle d'origine absente (ADR-004, regle 1)"
  grep -q 'initContainers' <<<"$tout" \
    && ok "conteneurs d'initialisation couverts" || ko "initContainers non couverts (R16)"
  if grep -A2 -E '^[[:space:]]*validationActions:' <<<"$img" | grep -q 'Deny'; then ok "politique d'images en Deny"
  else ko "politique d'images encore en Audit : passer en Deny pour J3 (ADR-004, regle 4)"; fi
  for f in "${pols[@]}"; do
    grep -q -E '^kind:[[:space:]]*(Image)?ValidatingPolicy' "$f" || continue
    grep -q -E '^[[:space:]]*failurePolicy:[[:space:]]*Fail' "$f" || ko "$f : failurePolicy: Fail absent (echec ferme, ADR-004, regle 5)"
  done
  for k in mutateDigest verifyDigest required insecureIgnoreTlog; do
    grep -q -E "^[[:space:]]*$k:[[:space:]]*true" <<<"$img" || ko "politique d'images : $k: true absent (ADR-003, ADR-004 regle 2)"
  done
  # Cle de la politique : celle du projet, ecrite en clair ou injectee depuis security/cosign/cosign.pub
  cle=$(sed -n '2p' "$pub" 2>/dev/null)
  if [ -n "$cle" ] && grep -q -F "$cle" <<<"$img"; then ok "cle de la politique = $pub"
  elif grep -q '__COSIGN_PUB__' <<<"$img" && grep -l -F "$pub" security/kyverno/*.sh >/dev/null 2>&1; then
    ok "cle injectee depuis $pub au moment de l'application"
  else ko "la politique ne porte pas la cle de $pub"; fi
fi
if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -x -S warning security/kyverno/*.sh >/dev/null; then ok "shellcheck : security/kyverno/*.sh sans avertissement"
  else ko "shellcheck signale des problemes (shellcheck -x security/kyverno/*.sh)"; fi
fi

# 7. Reconstructibilite : Kyverno et la politique rejoues par script (R22)
if sed -n '/^socle:/,/^[a-z-]*:/p' Makefile | grep -q 'policies'; then ok "make socle installe Kyverno et la politique"
else warn "make socle n'appelle pas make policies : Kyverno et la politique sont a rejouer a part (R22)"; fi

# 8. Decisions et checklist
for f in docs/adr/ADR-003-signature-sbom-scan.md docs/adr/ADR-004-moteur-politiques.md; do
  grep -q -E '^- \*\*Statut\*\* : valid' "$f" || warn "$f : statut pas encore valide (relecture par l'autre etudiant)"
done
if grep -n -E 'A COMPLETER|A RELEVER' docs/jalons/j3.md; then ko "marqueurs restants dans docs/jalons/j3.md"
else ok "checklist J3 sans marqueur"; fi
n=$(grep -c -E '^\| \[ \] \|' docs/jalons/j3.md)
if [ "$n" -gt 0 ]; then
  warn "$n point(s) non coche(s) dans docs/jalons/j3.md (make check et tag se cochent apres coup) :"
  grep -E '^\| \[ \] \|' docs/jalons/j3.md | cut -d'|' -f3 | sed -E 's/^ +| +$//g; s/^/             - /'
fi

echo
[ "$fail" -eq 0 ] && echo "J3 : controle automatique OK (il ne remplace ni la demonstration sur le cluster ni la relecture croisee)" \
  || echo "J3 : corrigez les points ci-dessus"
exit "$fail"
