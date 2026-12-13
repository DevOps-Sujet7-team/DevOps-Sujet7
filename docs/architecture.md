# Architecture de la chaîne CI/CD sécurisée (Sujet 7)

Version : v0.4 du 2026-12-13 (v0.3 du 2026-11-05, mise à jour selon le socle de J2 et la CI de J3). Sections 3 (lignes cluster), 4, 5 (étapes 8 à 12) et 9 (hypothèses cluster) :
étudiant A. Sections 2, 3 (lignes CI), 5 (étapes 1 à 7) et 9 (hypothèses CI et registre) : étudiant B.

## 1. Objectifs et périmètre

Une image déployée doit pouvoir justifier d'où elle vient, de quoi elle est faite et qui l'a construite.
La CI ne signe que ce qui a passé le scan ; le cluster refuse tout ce qui n'est pas signé par notre clé.
Les deux contrôles sont indépendants : la compromission de l'un ne suffit pas à faire exécuter une image non vérifiée.

Hors périmètre : la détection en cours d'exécution (une CVE publiée après le déploiement n'est pas détectée), la haute
disponibilité du plan de contrôle, la gestion de plusieurs clusters.

## 2. Vue d'ensemble

```mermaid
flowchart LR
  subgraph POSTE["Poste développeur"]
    DEV["commit, pull request"]
  end
  subgraph GH["GitHub (hors labo)"]
    REPO["Dépôt, tags de jalon, secrets CI"]
  end
  OP["Opérateur ou attaquant"]
  subgraph LABO["Labo : réseau s7-net, CA privée"]
    subgraph FORGE["VM s7-forge"]
      RUN["Runner CI auto-hébergé"]
      REG[("Registre registry.s7.internal")]
    end
    subgraph K8S["Cluster k3s"]
      API["API server"]
      KYV["Kyverno : webhook d'admission"]
      POD["Pod, namespace demo"]
    end
  end
  DEV -->|"git push"| REPO
  REPO -->|"1 déclenche le job (push sur main)"| RUN
  RUN -->|"2 outils vérifiés, 3 build, 4 SBOM, 5 scan Trivy bloquant"| RUN
  RUN -->|"6 push par digest, 7 signature et attestations"| REG
  OP -->|"8 kubectl apply"| API
  API --> KYV
  KYV -->|"9-10 vérifie origine, signature, attestations avec cosign.pub"| REG
  KYV -->|"11-12 admis, image réécrite par digest"| POD
  KYV -.->|"refusé"| API
```

## 3. Composants et choix

| Composant | Rôle | Où | Choix | ADR |
| --- | --- | --- | --- | --- |
| Dépôt Git | source de vérité, tags de jalon | GitHub | existant | ADR-002 |
| Runner CI | build, SBOM, scan, signature, attestation | VM `s7-forge` | runner GitHub Actions auto-hébergé `v2.338.2`, utilisateur dédié sans `sudo`, jobs de `push` sur `main` et tags seulement (mode `--ephemeral` visé en J4) ; les PR tournent sur des runners hébergés par GitHub, sans secret | ADR-002 |
| Registre | images, signatures, attestations | VM `s7-forge` | Zot `v2.1.22` (binaire *minimal*, systemd), TLS 443 avec la CA privée, lecture anonyme, push réservé au compte `ci`, API OCI 1.1 *referrers* ; images au format OCI uniquement | ADR-002 |
| Outils supply chain | BuildKit, Syft, Trivy, Cosign, crane | `s7-forge` | BuildKit `v0.34.2` (sans Docker), Syft `v1.55.0`, Trivy `v0.76.1`, Cosign `v3.1.4` (clé statique, sans Rekor), crane `v0.22.1` ; binaires vérifiés par SHA-256 (`versions.yaml`) puis installés par `make registry` ; la CI contrôle leurs versions (`infra/forge/check-tools.sh`) | ADR-002, ADR-003 |
| Virtualisation | VM du socle | hôte du labo | KVM/libvirt, image cloud Ubuntu 24.04, cloud-init | ADR-001 |
| Cluster | exécution de l'application | `s7-cp` + `s7-w1` + `s7-w2` (profil complet sur `debian222`) | k3s `v1.35.9+k3s1`, Traefik et ServiceLB désactivés | ADR-001 |
| Admission | vérifie origine, signature, puis attestations | namespace `kyverno` | Kyverno v1.19.2 (chart 3.9.2), `ImageValidatingPolicy` ; installé par `make policies` (Helm v4.3.2, chart vérifié par SHA-256) ; politique sur `demo` : J3 | ADR-004 |
| CA privée | certificat du registre | générée par B | approuvée par le runner, containerd sur chaque nœud et Kyverno | ADR-002 |
| Application témoin | API web + Dockerfile (saine et vulnérable) | namespace `demo` | API Python minimale (FastAPI, `/health`), image `registry.s7.internal/s7/demo-app`, base épinglée par digest, utilisateur non-root, image finale sans pip et avec les correctifs Debian ; variante vulnérable : une dépendance ancienne avec une CVE HIGH/CRITICAL corrigée (à choisir dans S5) | ADR-003 |

## 4. Infrastructure

### 4.1 Machines physiques

Relevé complet dans [docs/inventaire.md](inventaire.md).

| Machine | CPU | RAM | Disque | KVM |
| --- | --- | --- | --- | --- |
| `debian222` (machine du socle J2, Debian 13 trixie, noyau 6.12) | Intel(R) Core(TM) i7-14700, 28 cœurs logiques | 31 Gi (29 Gi disponibles au relevé) | `/` : 444 Go (238 Go libres) ; NVMe 954 Go | oui (`/dev/kvm`, 56 drapeaux vmx) |
| `laptopdlamort` (portable de l'étudiant B, Ubuntu 24.04.5, noyau 7.0) | i5-12450H, 12 cœurs logiques | 15 Gi (4,7 Gi disponibles au relevé) | `/` : 140 Go (26 Go libres) ; NVMe 3,6 To et 954 Go | oui (`/dev/kvm`, 24 drapeaux vmx) |

### 4.2 Machines virtuelles

| VM | Rôle | vCPU | RAM | Disque | IP |
| --- | --- | --- | --- | --- | --- |
| `s7-forge` | runner CI + registre | 2 | 4 Go | 60 Go | 192.168.100.10 |
| `s7-cp` | serveur k3s (plan de contrôle, SQLite intégré) | 2 | 4 Go | 30 Go | 192.168.100.20 |
| `s7-w1` | agent k3s (charge applicative) | 2 | 4 Go | 30 Go | 192.168.100.21 |
| `s7-w2` | agent k3s | 2 | 4 Go | 30 Go | 192.168.100.22 |

Total : 6 vCPU, 12 Go de RAM et 120 Go de disque pour 3 VM ; 8 vCPU, 16 Go et 150 Go avec `s7-w2`. Il faut garder
au moins 2 Go pour l'hôte. Si la machine a moins de 16 Go, on passe à 3 Go par VM sur `s7-cp` et `s7-w1` et on
renonce à `s7-w2` ; `s7-forge` garde 4 Go, car le build et le scan d'une image Python le demandent. Sur `debian222`
(31 Gi), le profil complet de 4 VM de 4 Go est activé par `infra/config.local.env` ; les valeurs par défaut de
`infra/config.env` restent celles du profil réduit.

Toutes les VM sont créées depuis la même image cloud Ubuntu 24.04 (répertoire daté, contrôlée par `SHA256SUMS`),
en disques qcow2 adossés à cette image. Cloud-init fixe le nom d'hôte, l'IP statique, l'utilisateur `s7` (clé SSH
seulement, pas de mot de passe), les entrées DNS du projet, chrony et le certificat de la CA privée.

### 4.3 Réseau et adressage

| Plage | Usage | Remarque |
| --- | --- | --- |
| 192.168.100.0/24 | réseau libvirt `s7-net` (NAT), passerelle .1 | à changer s'il chevauche le réseau du labo |
| 10.42.0.0/16 | pods (flannel VXLAN, valeur par défaut de k3s) | MTU des pods = MTU de l'interface − 50 |
| 10.43.0.0/16 | services Kubernetes (valeur par défaut de k3s) | CoreDNS en 10.43.0.10 |

| Nom | IP | Port(s) exposé(s) |
| --- | --- | --- |
| `registry.s7.internal` | 192.168.100.10 | 443 (registre en TLS) |
| `k3s-cp.s7.internal` | 192.168.100.20 | 6443 (API Kubernetes), 10250 (kubelet) |
| `k3s-w1.s7.internal` | 192.168.100.21 | 10250 (kubelet), NodePort 30000-32767 |

Les noms sont déclarés dans le DNS du réseau libvirt (élément `<dns><host>`) et, en secours, dans `/etc/hosts` par
cloud-init. Le suffixe `.internal` évite `.local`, réservé à mDNS.

### 4.4 Confiance TLS envers le registre

Le registre présente un certificat émis par la CA privée du projet (SAN `registry.s7.internal`). Seul le certificat
public de la CA (`security/ca/ca.crt`) est versionné. Il doit être approuvé à trois endroits côté cluster, sinon on
obtient `x509: certificate signed by unknown authority` :

1. **containerd sur chaque nœud**, pour tirer les images, par `/etc/rancher/k3s/registries.yaml` :

   ```yaml
   mirrors:
     registry.s7.internal:
       endpoint:
         - "https://registry.s7.internal"
   configs:
     "registry.s7.internal":
       tls:
         ca_file: /etc/rancher/k3s/ca-s7.crt
   ```

2. **le magasin de certificats du système** des nœuds (`/usr/local/share/ca-certificates/` puis
   `update-ca-certificates`), pour les outils lancés sur les nœuds ;
3. **les contrôleurs Kyverno** qui lisent les registres (admission, background, reports), pour lire signatures et
   attestations : un paquet « CA publiques + CA du projet » est rangé dans la ConfigMap `kyverno-ca-bundle` et monté
   avec `subPath` sur `/etc/ssl/certs/ca-certificates.crt` (`security/kyverno/values.yaml`, ADR-004 règle 8). La
   valeur Helm `caCertificates.data` n'est pas utilisée : elle remplace tout le magasin du conteneur, et les
   registres publics échouaient alors en x509 (S4).

### 4.5 Durcissement du cluster (état au 13/12)

- Binaire k3s et script d'installation vérifiés par SHA-256, version figée (ADR-001).
- Traefik et ServiceLB désactivés ; aucun service exposé hors NodePort de l'application témoin.
- Secrets chiffrés au repos (`--secrets-encryption`) ; kubeconfig en `0600`, jamais versionné.
- Pod Security Admission `restricted` (enforce, warn et audit) sur `demo` : un pod privilégié est refusé (rapport
  `make verify`, section 6).
- Kyverno installé (`make policies`), `kube-system` et `kyverno` exclus ; la politique en échec fermé sur `demo`
  (ADR-004) reste à appliquer (J3).
- Chrony sur toutes les VM ; accès SSH par clé uniquement.

## 5. Flux détaillé

1. **Déclenchement.** Un `git push` sur `main` (ou un tag de jalon) déclenche le workflow sur le runner
   auto-hébergé de `s7-forge`. Une pull request ne déclenche qu'un workflow sur un runner hébergé par GitHub :
   construction et scan, sans secret, sans push ni signature. `actions/checkout` est épinglé par SHA, avec
   `persist-credentials: false`. *Preuve* : journal du job, SHA du commit.
2. **Outils.** BuildKit, Syft, Trivy, Cosign et crane sont installés sur `s7-forge` par `make registry`, après
   contrôle de leur SHA-256 (`versions.yaml`) ; aucune action tierce ne les installe. Le job vérifie d'abord que
   leurs versions sont celles de `versions.yaml` (`infra/forge/check-tools.sh`). *Échec* : version différente,
   job arrêté (R9).
3. **Construction.** BuildKit (`buildctl`, sans démon Docker) exécute d'abord l'étape `test` du Dockerfile (tests
   unitaires), puis produit une archive OCI locale (`--output type=oci`) depuis une image de base épinglée par digest. L'étape finale applique les correctifs de sécurité Debian et retire pip : son contenu dépend donc du jour du
   build, et ce sont le SBOM et le digest qui disent ce qui a été publié (R26). Rien n'est encore dans le registre.
   *Échec* : job rouge.
4. **SBOM.** Syft génère un SBOM CycloneDX JSON de cette archive. *Preuve* : fichier conservé 30 jours comme artefact du job ; le digest
   décrit par le SBOM est comparé au digest poussé (étape 6).
5. **Scan bloquant.** Trivy analyse l'archive (`--severity HIGH,CRITICAL --ignore-unfixed --exit-code 1`), avec la
   base en cache sur la forge. Il produit d'abord un rapport JSON complet, converti au format `cosign-vuln`, puis
   relance le scan avec le seuil ; `--config ""` empêche de lire un fichier de configuration venu du dépôt. Rapport
   et résultat sont conservés comme artefacts, même si le scan bloque. *Échec* : job arrêté **avant**
   tout push ni signature : une image vulnérable n'atteint jamais le registre par la CI (attaque 4).
6. **Push par digest.** crane pousse l'archive scannée dans `registry.s7.internal/s7/demo-app` (TLS avec la CA
   privée, compte `ci`). Le job lit le digest renvoyé : c'est lui, et non le tag, qui est signé. Il doit être égal
   au digest décrit par le SBOM, sinon le job s'arrête.
7. **Signature et attestations.** Cosign signe le digest avec la clé de l'environment `signing`, sans Rekor
   (`--signing-config security/cosign/signing-config.json`), puis attache le SBOM (`--type cyclonedx`) et le
   résultat du scan (`--type vuln`) ; en J4, la provenance SLSA. Les trois sont stockés comme *referrers* OCI 1.1
   de l'image. La clé passe du secret à la mémoire (`env://COSIGN_PRIVATE_KEY`) sans être écrite sur le disque, et
   le job vérifie aussitôt signature et attestations avec `security/cosign/cosign.pub`, comme le fera Kyverno.
   *Preuve* : `cosign tree` dans le résumé du job et `cosign verify --key security/cosign/cosign.pub
   --insecure-ignore-tlog=true` ([exécution du 12/12](https://github.com/DevOps-Sujet7-team/DevOps-Sujet7/actions/runs/49008526327)).


8. **Demande de déploiement.** Un opérateur (ou un attaquant disposant d'un accès à l'API) envoie un manifeste
   (`kubectl apply`) créant un pod dans `demo`. L'API server authentifie, autorise (RBAC) puis appelle les webhooks
   d'admission.
9. **Vérification de l'origine.** Kyverno refuse toute image qui ne vient pas de `registry.s7.internal/s7/`.
   Prévu (conclusion de S4) : une `ValidatingPolicy` séparée, qui refuse sans tenter de joindre l'autre registre.
   *Preuve* : message de refus de la politique.
10. **Vérification de la signature.** Kyverno résout le tag en digest, lit la signature dans le registre (TLS avec la
    CA privée) et la vérifie avec `cosign.pub`. En J4, il vérifie aussi l'attestation SLSA. *Échec* : pod refusé avec
    le message de la politique ; *registre ou Kyverno injoignable* : refus (échec fermé).
11. **Réécriture par digest.** Le pod admis référence l'image par son digest vérifié (`mutateDigest`) : le tag ne peut
    plus être remplacé entre la vérification et l'exécution.
12. **Exécution.** Le kubelet du nœud demande l'image à containerd, qui la tire du registre en TLS (via
    `registries.yaml`) ; le pod démarre sous les restrictions de Pod Security Admission. *Preuve* :
    `kubectl get pod -n demo -o jsonpath='{.spec.containers[*].image}'` montre une référence `@sha256:`.

## 6. Modèle de menace

| Menace | Contrôle | Démo (J3-J4) |
| --- | --- | --- |
| Image poussée directement dans le registre, sans passer par la CI | signature exigée par l'admission | Attaque 1 |
| Image tirée d'un autre registre | règle d'origine de la politique d'admission | Attaque 1 (variante) |
| Image signée avec la clé de l'attaquant | vérification contre `cosign.pub` | Attaque 2 |
| Tag écrasé ou image modifiée après signature | signature et résolution par digest | Attaque 3 |
| Dépendance vulnérable introduite par une PR | Trivy bloquant avant signature | Attaque 4 |
| Image construite hors CI, provenance falsifiée | attestation SLSA exigée | Attaque 5 |
| Fuite de la clé privée de signature | non couvert : secrets CI, rotation | limite |
| Runner ou outil de CI compromis | non couvert : runner dédié (éphémère visé en J4), versions épinglées et vérifiées | limite |
| Administrateur du cluster qui supprime le webhook | non couvert : RBAC, journal d'audit | limite |
| CVE publiée après le déploiement | non couvert : le scan a lieu au build | limite |

## 7. Garanties et limites

| Mécanisme | Garantit | Ne garantit pas |
| --- | --- | --- |
| SBOM | l'inventaire des composants au moment du build | qu'il soit complet, ni authentique s'il n'est pas signé |
| Scan Trivy | l'absence de CVE connues de la base à l'instant du scan | les failles inconnues, le code malveillant, les CVE de demain |
| Signature Cosign | qu'un détenteur de la clé a signé ce digest | que l'image soit saine ; clé ou CI compromise = signature de l'attaquant |
| Provenance SLSA | une déclaration sur dépôt, commit et builder | plus que ce que vaut l'isolation du builder |
| Admission Kyverno | le refus à la création des pods non conformes dans `demo` | les pods déjà admis, les namespaces exclus, un administrateur qui supprime le webhook |
| Réécriture par digest | que le pod exécute exactement l'image vérifiée | que cette image soit sans faille |
| TLS du registre | intégrité et identité du transport | le contenu des images |

## 8. Contrats d'interface entre A et B

| Point | Valeur |
| --- | --- |
| Nom du registre | `registry.s7.internal` (192.168.100.10, port 443) |
| Référence d'image | `registry.s7.internal/s7/demo-app@sha256:<digest>` (toujours par digest) |
| Clé publique de signature | `security/cosign/cosign.pub` |
| Certificat de la CA privée | `security/ca/ca.crt` (certificat public uniquement) |
| Namespace cible | `demo` |

## 9. Hypothèses et contraintes

- La machine dispose de la virtualisation matérielle et d'au moins 16 Go de RAM : **confirmé** sur `debian222`
  (31 Gi, inventaire du 18/11), qui porte le profil complet de la section 4.2 (4 VM de 4 Go). `laptopdlamort`
  (15 Gi, plage d'adresses déjà prise) reste une machine de repli en profil réduit (ADR-001, Plan B).
- Kyverno 1.19 prend en charge Kubernetes 1.33 à 1.35 : k3s reste en 1.35 pendant tout le projet.
- Les signatures produites par Cosign 3 sont vérifiables par Kyverno 1.19 : **confirmé** en CLI (S3), puis sur le
  cluster avec l'API `ImageValidatingPolicy` (S4, 28/11). L'ancienne API `ClusterPolicy` ne les lit pas (S4).
- Le réseau du labo laisse passer GitHub (binaire k3s, chart Kyverno via `kyverno.github.io`) : **confirmé** sur
  `debian222` (inventaire du 18/11 : `github.com`, `get.k3s.io` et `kyverno.github.io` joignables) ; sinon, les artefacts sont copiés et vérifiés depuis un poste qui y a accès.
- GitHub reste joignable depuis le réseau utilisé (inventaire : `github.com` 200) : le runner auto-hébergé reçoit
  ses jobs par une connexion sortante, sans port entrant ouvert sur `s7-forge`.
- Les images de base sont tirées de Docker Hub (ou de `mirror.gcr.io`) sans dépasser la limite de débit ; sinon,
  elles sont copiées une fois dans `registry.s7.internal/s7/base/` (R2).
- La base de Trivy (`mirror.gcr.io`, repli `ghcr.io`) est téléchargée au plus une fois par jour et mise en cache sur
  `s7-forge` : en place dans la CI (`TRIVY_CACHE_DIR`) ; taille et durées à mesurer dans S5.
- Zot reste compatible avec les artefacts de Cosign 3 et de Syft (vérifié dans S2 et S3 avec Zot v2.1.22, puis sur `s7-forge` par la CI du 12/12 : signature et deux attestations
  en *referrers*) ; toutes
  les images poussées sont au format OCI, Zot refusant le format Docker.
- La clé privée Cosign n'existe qu'en trois endroits : l'environment GitHub `signing` et une copie chiffrée hors
  ligne chez chaque étudiant. Seule `security/cosign/cosign.pub` est versionnée.
- Le runner est mis à jour moins de 30 jours après chaque nouvelle version (exigence de GitHub), par PR sur
  `versions.yaml`. La v2.339.0 est sortie le 10/12/2026 : la v2.338.2 doit être remplacée avant le 09/01/2027 (R6).
