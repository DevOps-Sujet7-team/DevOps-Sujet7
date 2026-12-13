# ADR-004 : Moteur de politiques d'admission

- **Date** : 2026-11-05 (mises à jour le 2026-12-03 : résultats de S4 ; le 2026-12-13 : état de la mise en œuvre,
  maintien de Kyverno 1.19.2, validation)
- **Statut** : validée le 2026-12-13 par l'étudiant B ; option confirmée sur le cluster par S4 (2026-11-28) puis par
  les politiques finales en Deny (13/12). Les PR #3 et #4 ont été fusionnées sans relecture : relecture a posteriori
  suivie dans [j3.md](../jalons/j3.md) (R25).
- **Auteur** : Étudiant A — **Relecteur** : Étudiant B
- **Spikes liés** : [S4](../spikes/S4.md) (comparaison des deux API Kyverno) ; dépend de S3 (signature Cosign 3, étudiant B)

## Contexte

La CI signe les images qui passent le scan (ADR-003). Le cluster doit vérifier lui-même cette preuve et **refuser à
l'admission** tout pod dont l'image n'est pas signée par la clé du projet : c'est le second niveau de la défense en
profondeur. En J4, il devra aussi exiger une attestation de provenance SLSA.

Faits établis au 05/11/2026 :

- Kyverno 1.19 (août 2026) déprécie `ClusterPolicy` et `Policy` au profit des politiques CEL ; la 1.19 est la dernière
  version qui les prend complètement en charge, et leur retrait est annoncé pour la 1.20
  ([annonce de la 1.19](https://kyverno.io/blog/2026/08/20/announcing-kyverno-release-1.19)). Dans les CRD de la
  v1.19.2, `kyverno.io/v1 ClusterPolicy` est marquée `deprecated` avec un avertissement à chaque `kubectl apply`.
- Dans la même version, l'API `ImageValidatingPolicy` est servie en `policies.kyverno.io/v1`. Son schéma (vérifié
  dans le CRD de la v1.19.2) prévoit un attesteur Cosign à clé publique (`attestors[].cosign.key.data`), la
  désactivation du journal de transparence (`ctlog.insecureIgnoreTlog`), les attestations in-toto et OCI 1.1
  (`attestations[].intoto`, `attestations[].referrer`) et `validationConfigurations` (`mutateDigest`,
  `verifyDigest`, `required`) ([documentation](https://main.kyverno.io/docs/policy-types/image-validating-policy/)).
- Dernière version au 05/11/2026 : **Kyverno v1.19.2**, chart Helm **3.9.2** (21/10/2026). Kyverno 1.19 prend en
  charge Kubernetes 1.33 à 1.35, et seule la dernière version mineure reçoit les correctifs communautaires
  ([endoflife.date](https://endoflife.date/kyverno)).
- **Kyverno v1.20.0** est sorti le 2026-11-12 (relevé le 18/11). **Décision du 13/12 : rester en v1.19.2 jusqu'à la
  fin du projet** (règle 10). S4 et les tests des politiques finales (`tests-demo.sh`, 6 cas en Deny) ont été mesurés
  sur la 1.19.2 : changer de version deux jours avant J3 obligerait à tout rejouer. Nos politiques utilisent l'API
  CEL (`policies.kyverno.io/v1`), pas `ClusterPolicy`, dont le retrait est annoncé pour la 1.20. Prix accepté : la
  1.19.2 ne reçoit plus de correctifs communautaires (R15). Un passage en 1.20 en J4 passerait par un nouvel ADR et
  le rejeu de `tests-demo.sh`.

Faits mesurés :

- **Pré-test en CLI** (`kyverno apply`, Kyverno CLI v1.19.2, fait par B pendant le spike S3 le 05/11/2026, avec de
  vraies signatures Cosign 3.1.4 dans un registre Zot) : la politique `ImageValidatingPolicy` de S4 admet le pod à
  l'image signée et refuse les images non signées avec son message. Trois points ont été corrigés ou relevés :
  - les conteneurs d'initialisation n'étaient refusés que par `required: true`, avec un message générique. La
    politique couvre désormais `initContainers` ;
  - restreindre `matchImageReferences` au registre du projet désactive la règle d'origine (une image `docker.io`
    est alors admise) : il faut garder `glob: '*'` ;
  - en CLI, une image référencée par tag est refusée (`does not have a digest`), car la réécriture par digest n'a
    lieu que dans le webhook.

  Détails : [S3](../spikes/S3.md).
- **Spike S4 sur le cluster** (2026-11-28, vrai webhook, protocole joué deux fois, clé de test) : détails et
  messages exacts dans [S4](../spikes/S4.md).
  - `ImageValidatingPolicy` en Deny : l'image signée est admise et réécrite `tag@sha256:…` ; l'image non signée et le
    conteneur d'initialisation non signé sont refusés avec le message de la politique. En Audit, les mêmes cas sont
    admis et notés `fail` dans les rapports.
  - `ClusterPolicy` (avec ou sans `cosignOCI11`) refuse **même l'image signée** (`no signatures found`) : l'ancienne
    API ne lit pas les signatures de Cosign 3 (bundle Sigstore rangé en *referrer* OCI 1.1).
  - Supprimer les configurations de webhook `kyverno-*` ne débloque rien : Kyverno les recrée en 0,9 s et un pod non
    signé est encore refusé. Repasser la politique en Audit admet le pod 0,5 s après.
  - Avec la seule CA du projet, l'image `docker.io` était refusée par une erreur x509 au lieu du message de la règle
    d'origine : corrigé par la PR #3 (règle 8).
  - Coût indicatif : 265 à 320 ms par `kubectl apply` d'un pod en Deny ; 168 Mi de RAM pour les 4 contrôleurs.

## Critères

| Critère | Poids (1 à 3) | Pourquoi |
| --- | --- | --- |
| Vérification de signature Cosign par clé publique et d'attestations | 3 | cœur de J3 et J4 |
| Pérennité de l'API pendant et après le projet | 2 | rapport et soutenance en février 2027 |
| Règles générales (origine des images, root, `latest`) dans le même outil | 2 | une politique d'origine est indispensable (voir Décision) |
| Documentation et exemples | 2 | peu de créneaux, pas d'enseignant en salle |
| Ressources consommées | 1 | une seule machine ; mesure M3 |

## Options considérées

### Option 1 : Kyverno 1.19, API `ImageValidatingPolicy` (CEL)

- Avantages : API actuelle et seule pérenne ; vérification Cosign par clé, attestations in-toto et OCI 1.1, réécriture
  par digest ; le même moteur porte d'autres règles (`ValidatingPolicy`).
- Limites : API récente, moins d'exemples ; expressions CEL à apprendre ; prise en charge par la CLI `kyverno test`
  non confirmée par la documentation.

### Option 2 : Kyverno 1.19, API `ClusterPolicy` + `verifyImages`

- Avantages : la plus documentée et la plus présente dans les tutoriels ; option `cosignOCI11` pour les signatures
  stockées en OCI 1.1 ; vérification des bundles Sigstore depuis Kyverno 1.13.
- Limites : dépréciée en 1.19, retrait annoncé en 1.20 ; le rapport final (février 2027) décrirait une API retirée.

### Option 3 : Sigstore policy-controller

- Avantages : conçu par le projet Sigstore pour vérifier les signatures et attestations Cosign.
- Limites : ne fait que de la vérification d'images ; les règles générales demanderaient un second outil.

### Option 4 : OPA Gatekeeper + Ratify

- Avantages : écosystème CNCF mature ; Ratify vérifie signatures et artefacts liés.
- Limites : deux composants à installer et à faire cohabiter ; langage Rego ; plus de RAM.

### Option 5 : ValidatingAdmissionPolicy (natif Kubernetes)

- Avantages : rien à installer, CEL natif.
- Limites : une politique native ne peut pas interroger un registre, donc elle ne peut pas vérifier une signature ;
  insuffisante seule.

## Comparaison

| Critère (poids) | Opt. 1 : IVPOL | Opt. 2 : ClusterPolicy | Opt. 3 : policy-controller | Opt. 4 : Gatekeeper + Ratify | Opt. 5 : VAP native |
| --- | --- | --- | --- | --- | --- |
| Signature + attestations (3) | ++ | ++ | ++ | + | −− impossible |
| Pérennité (2) | ++ | −− retrait annoncé | + | + | ++ |
| Règles générales (2) | ++ | ++ | −− | + | ++ |
| Documentation (2) | + | ++ | + | + | + |
| Ressources (1) | + | + | ++ | − | ++ |

## Décision

Nous retenons l'**option 1 : Kyverno v1.19.2 (chart 3.9.2), avec l'API `ImageValidatingPolicy`**. C'est la seule
option qui couvre à la fois la vérification de signature et d'attestation et les règles générales, avec une API qui
existera encore lors de la soutenance. S4 l'a confirmée sur le cluster. L'option 2 n'est un Plan B que si les images
sont aussi signées au format de Cosign 2.6.x : S4 montre qu'elle ne lit pas les signatures de Cosign 3 (voir Plan B).

Règles de conception :

1. **Deux validations obligatoires dans la politique d'images** :
   - *origine* : toute image doit venir de `registry.s7.internal/s7/`. Sans cette règle, une politique limitée aux
     images de notre registre laisserait passer sans vérification une image tirée d'un autre registre ;
   - *signature* : `verifyImageSignatures` doit réussir avec `security/cosign/cosign.pub`.
   En J4 s'ajoute l'attestation de provenance SLSA (`verifyAttestationSignatures`).
   Conclusion de S4 : la règle d'origine passera dans une `ValidatingPolicy` séparée, sans accès au registre, pour
   que le refus d'une image d'un autre registre porte le bon message (à vérifier avant J3).
2. **Digest** : `mutateDigest: true` (le tag est remplacé par le digest vérifié), `verifyDigest: true`,
   `required: true`. On vérifie ce qui sera exécuté, pas un tag modifiable.
3. **Périmètre** : la politique s'applique au namespace `demo` (`namespaceSelector`). Par défaut, le chart exclut déjà
   `kube-system` (`config.webhooks.namespaceSelector`) et le namespace de Kyverno (`excludeKyvernoNamespace: true`).
4. **Déploiement progressif** : `validationActions: [Audit]` le temps d'observer les résultats, puis `[Deny]`.
5. **Échec fermé** : `failurePolicy: Fail`. Si Kyverno ou le registre est injoignable, la création de pods dans
   `demo` est refusée. Nous préférons l'indisponibilité à l'admission d'une image non vérifiée ; le périmètre limité
   à `demo` évite de bloquer les composants système.
6. **Disponibilité** : 1 réplique du contrôleur d'admission en J2-J3 (valeur par défaut du chart, RAM limitée). La
   documentation demande au moins 2 répliques pour la haute disponibilité : l'effet de 2 répliques sera mesuré en J4
   (mesure M3). Une procédure de secours est écrite (voir Plan B).
7. **Délai** : `webhookConfiguration.timeoutSeconds: 15` (la vérification interroge le registre) ; la latence
   d'admission sera mesurée (M2).
8. **Confiance TLS** : les contrôleurs qui lisent les registres (admission, background, reports) reçoivent un paquet
   de CA : CA publiques de l'hôte + CA privée du projet. Il est rangé dans la ConfigMap `kyverno-ca-bundle` (créée par
   `security/kyverno/install.sh`) et monté avec `subPath` sur `/etc/ssl/certs/ca-certificates.crt` via
   `extraVolumes`/`extraVolumeMounts` (`security/kyverno/values.yaml`). La valeur `caCertificates.data` *remplace* le
   magasin du conteneur : avec la seule CA du projet, les registres publics échouaient en x509 (S4).
   `credentials.allowInsecureRegistry` n'est utilisé qu'en diagnostic, jamais dans la version rendue.
9. **Politiques comme du code** : versionnées dans `security/kyverno/`, relues en PR par l'étudiant B, testées par un
   script qui applique des pods de test et vérifie qu'ils sont admis ou refusés (voir S4), indépendamment de la
   prise en charge par la CLI Kyverno.
10. **Version figée** dans `versions.yaml` ; pas de passage en 1.20 pendant le projet sans nouvel ADR (vérification
    de la compatibilité avec Kubernetes 1.35 et de l'API).

## Mise en œuvre (état au 2026-12-13)

- **Installation** (`make policies`, `security/kyverno/install.sh`, PR #3) : Helm v4.3.2 et chart 3.9.2 téléchargés
  et vérifiés par SHA-256, installés depuis le `.tgz` (pas de `helm repo add`) ; le script vérifie que le chart
  correspond à `kyverno_app` et affiche `INSTALLE`, `MIS A JOUR` ou `INCHANGE`. Le paquet de 149 CA (environ
  220 Ko) passe par une ConfigMap : en `--set-file`, le Secret de version de Helm dépassait 1 Mo ; avec
  `global.caCertificates.volume`, le chart 3.9.2 montait un répertoire à la place du fichier et les contrôleurs ne
  démarraient pas.
- **Spike S4** joué dans le namespace `s4-test` (PR #4) : résultats dans le Contexte.
- **Politiques finales sur `demo`** (13/12, dans `security/kyverno/politiques/`) :
  - `origine.yaml` (`ValidatingPolicy`) : toute image de pod, conteneurs d'initialisation compris, doit venir de
    `registry.s7.internal/s7/` ; aucun accès au registre ;
  - `signature.yaml` (`ImageValidatingPolicy`) : limitée aux images de `registry.s7.internal/s7/*`, signature
    vérifiée avec `security/cosign/cosign.pub`, `mutateDigest`, `verifyDigest`, `required`, `failurePolicy: Fail` ;
  - appliquées par `security/kyverno/politiques.sh` (appelé par `make policies`), qui injecte la clé depuis
    `cosign.pub` (une rotation ne touche que ce fichier) ; Deny par défaut, `--audit` pour la mise en place ou la
    procédure de secours (R7) ;
  - Kyverno génère aussi les règles des contrôleurs (Deployment, ReplicaSet, Job, CronJob) : une image refusée l'est
    dès le `kubectl apply` du Deployment.
- **Essais du 13/12, en Audit** (`security/kyverno/tests-demo.sh`, en `--dry-run=server`) : l'image signée par la CI,
  référencée par tag, est admise et réécrite `…:114394f…@sha256:f362e564…` ; l'image `docker.io` n'entraîne plus
  aucune connexion à Docker Hub (250 ms, pas d'erreur x509), grâce à la séparation de la règle d'origine. Rapports de
  politique : les 2 pods de `demo-app` (image signée, redéployée le 13/12) passent les deux politiques ; l'ancien
  ReplicaSet de J2 (image non signée) échoue à la signature.
- **En Deny depuis le 13/12** : `tests-demo.sh` donne le résultat attendu pour les 6 cas
  ([rapport](../jalons/preuves/j3/tests-demo-20261213.txt)) : image signée admise et réécrite par digest ; image non
  signée, image signée par une autre clé et conteneur d'initialisation non signé refusés par `demo-signature-images` ;
  image `docker.io` refusée par `demo-origine-images`, avec son nom dans le message, pour un pod comme pour un
  Deployment. Durée d'un `kubectl apply` en `--dry-run=server` : 230 à 600 ms. `make verify` reste sans échec.
- **Pas encore fait** : `make policies` absent de `make socle` ; attestations (SBOM, scan) non exigées à
  l'admission (signature seule).

## Conséquences

- **Ce que l'on gagne** : un contrôle d'admission indépendant de la CI, qui vérifie l'origine, la signature et plus
  tard la provenance ; une API qui ne sera pas retirée avant la soutenance.
- **Ce que l'on perd** : moins d'exemples disponibles qu'avec `ClusterPolicy` ; une dépendance forte à la
  disponibilité de Kyverno et du registre pour déployer dans `demo`.
- **Risques résiduels assumés** :
  - la 1.20 est sortie le 12/11 : la 1.19.2 ne reçoit plus de correctifs communautaires, et nous la gardons figée et
    non corrigée jusqu'à la fin du projet (décision du 13/12), ce qui est acceptable pour un laboratoire mais pas en
    production ;
  - le contrôle a lieu à l'admission seulement : il ne protège ni les pods déjà admis, ni les namespaces exclus, ni
    contre un administrateur du cluster qui passerait la politique en Audit ou la supprimerait (supprimer les
    webhooks ne suffit pas tant que Kyverno tourne : S4) ;
  - les conteneurs d'initialisation sont couverts (vérifié dans S4 : refus avec le message de la politique) ; les
    conteneurs éphémères (`kubectl debug`) ne sont **pas couverts** : ils passent par la sous-ressource
    `pods/ephemeralcontainers`, que les contrôleurs de Kyverno n'ont pas le droit de lire, et une politique qui la
    cible ne devient jamais prête (essai du 13/12). Couverture possible en J4, avec des droits RBAC en plus.
- **Ce qu'il faudra surveiller** : la compatibilité entre les signatures produites par Cosign 3 (spike S3) et la
  vérification de Kyverno 1.19 ; la latence d'admission ; les journaux du contrôleur d'admission.

## Plan B

| Signal observable | Action | Coût |
| --- | --- | --- |
| L'API `ImageValidatingPolicy` ne vérifie pas nos signatures ou attestations (refus inexpliqué, fonction CEL en erreur) après une séance sur le chemin critique | faire signer aussi au format de Cosign 2.6.x (repli de l'ADR-003), puis basculer sur `ClusterPolicy` + `verifyImages` avec la même installation 1.19.2 (brouillon dans `security/kyverno/s4/`). Seule, `ClusterPolicy` ne suffit pas : elle ne lit pas les signatures de Cosign 3, même avec `cosignOCI11` (S4) | API dépréciée et second format de signature dans la CI, à justifier dans le rapport |
| Kyverno ne sait vérifier aucune signature produite par Cosign 3 | même repli Cosign 2.6.x (`cosignOCI11` déjà essayé dans S4, sans effet) ; en dernier recours, Sigstore policy-controller | un outil de plus, règles générales séparées |
| Kyverno bloque le namespace `demo` (politique erronée, registre injoignable) | procédure de secours : repasser la politique en Audit (`kubectl patch` de `validationActions` à `[Audit]` : pod admis 0,5 s après dans S4), ou la supprimer ; corriger, puis revenir en Deny. Supprimer les configurations de webhook `kyverno-*` ne sert à rien tant que Kyverno tourne (recréées en 0,9 s, S4) | quelques minutes sans contrôle d'admission dans `demo`, à consigner au journal |
| Kyverno arrêté (contrôleur d'admission sans pod prêt) | redémarrer le contrôleur (`kubectl -n kyverno rollout restart`) ; si impossible, supprimer les configurations de webhook `kyverno-*` (personne ne les recrée tant que Kyverno est arrêté). Non testé dans S4 | même coût ; Kyverno recrée les webhooks à son redémarrage |

## Questions que pourrait poser le jury

- *Pourquoi l'API CEL plutôt que `ClusterPolicy`, qui est mieux documentée ?* Parce que `ClusterPolicy` est dépréciée
  dans la version même que nous installons, et que son retrait est annoncé.
- *Que se passe-t-il si Kyverno est arrêté ?* Avec `failurePolicy: Fail`, aucun pod ne peut être créé dans `demo` ;
  les autres namespaces ne sont pas concernés (pas encore testé : S4 n'a pas arrêté Kyverno).
- *Pourquoi une règle d'origine en plus de la signature ?* Une vérification limitée aux images de notre registre ne
  dit rien des images venant d'ailleurs.
- *Que ne protège pas le contrôle d'admission ?* Les pods déjà en cours d'exécution, les namespaces exclus, un
  administrateur qui passe la politique en Audit ou la supprime (supprimer les webhooks ne suffit pas tant que Kyverno
  tourne : S4), une CVE découverte après le déploiement.
- *Pourquoi commencer en Audit ?* Pour voir ce que la politique refuserait avant qu'elle ne bloque réellement.
