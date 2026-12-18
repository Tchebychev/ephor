# État de l'art — Intégrations SCM (GitHub & GitLab), OIDC CI et Webhooks sortants pour `ephor Server`

> **Ticket de recherche** : #45 — Alimente la session de décision/grilling #48.
> **Périmètre** : GitHub (`github.com`, GHE.com, GHES), GitLab (`gitlab.com`, Self-Managed CE/EE/Ultimate), upload CI *keyless* via OIDC, webhooks sortants et contraintes *self-hosted* / *air-gapped*.
> **Discipline documentaire** : chaque limite, endpoint, permission, frontière de licence et *claim* OIDC ci-dessous est vérifié contre sa source primaire (GitHub Docs, GitLab Docs, endpoints `/.well-known/openid-configuration`, Standard Webhooks v1.0.0, OWASP SSRF Cheat Sheet).

---

## 1. Synthèse comparative — Frontières de licences & proposition de valeur d'`ephor Server`

Le principal levier d'adoption d'`ephor Server` (Apache 2.0, *self-hosted* & *air-gapped*) réside dans l'écart entre les **APIs de feedback PR/MR gratuites sur toutes les éditions** et les **fonctionnalités AppSec natives verrouillées derrière des licences payantes** :

| Capacité AppSec | GitHub (`github.com` / GHES) | GitLab (`gitlab.com` / Self-Managed) | Alternative `ephor Server` (0 € de licence SCM) |
| :--- | :--- | :--- | :--- |
| **Alertes Code Scanning / SARIF natif** | Gratuit **uniquement sur dépôts publics `github.com`** ; **payant (GitHub Code Security / GHAS)** sur tous les dépôts privés `github.com` et sur **tous les dépôts GHES & GHE.com** ([GitHub Billing Docs](https://docs.github.com/en/billing/concepts/product-billing/github-advanced-security), [SARIF Upload API `403`](https://docs.github.com/en/rest/code-scanning/code-scanning#upload-an-analysis-as-sarif-data)) | Exécution basique SAST & Secret Detection en CI + artefact JSON brut en **Free/CE**, mais **aucune UI de triage ni rapport MR** ([SAST](https://docs.gitlab.com/user/application_security/sast/), [Secret Detection](https://docs.gitlab.com/user/application_security/secret_detection/pipeline/)) | Stockage centralisé, déduplication, triage, politiques et dashboard dans `ephor Server` + pont SARIF optionnel si GHAS actif |
| **Vulnerability Report & Security Dashboard** | Onglet *Security* / Code Scanning Alerts : soumis à licence **GitHub Code Security** sur privé/GHES ([GitHub Billing Docs](https://docs.github.com/en/billing/concepts/product-billing/github-advanced-security)) | **Ultimate uniquement** ([Vulnerability Report](https://docs.gitlab.com/user/application_security/vulnerability_report/), [Security Dashboards](https://docs.gitlab.com/user/application_security/security_dashboard/), [Pipeline Security Report](https://docs.gitlab.com/user/application_security/detect/security_scanning_results/#pipeline-security-report)) | Dashboard multi-dépôts & cycle de vie des vulnérabilités natifs dans `ephor Server` |
| **Widget / Rapport Sécurité sur PR/MR** | Natif via Code Scanning (GHAS) ; **gratuit** via Check Runs + annotations inline + commentaires PR ([Check Runs API](https://docs.github.com/en/rest/checks/runs), [Issue Comments API](https://docs.github.com/en/rest/issues/comments)) | **MR Reports → Security scan & License compliance = Ultimate uniquement** ; Code Quality MR report = Free ([MR Reports](https://docs.gitlab.com/user/project/merge_requests/reports/)) | **Check Runs + commentaires PR** (GitHub) et **Commit Statuses + MR Notes + MR Diff Discussions** (GitLab **Free/CE**) |
| **Dependency Scanning (SCA)** | Dependency Review payant en privé/GHES ([GitHub Billing Docs](https://docs.github.com/en/billing/concepts/product-billing/github-advanced-security)) | **Ultimate uniquement** ([Dependency Scanning](https://docs.gitlab.com/user/application_security/dependency_scanning/)) | Intégré nativement via `ephor` (OSV-Scanner offline) |
| **Upload CI *keyless* (OIDC)** | Gratuit sur toutes les offres (`id-token: write`) ([GitHub OIDC](https://docs.github.com/en/actions/reference/security/oidc)) | Gratuit sur **Free/CE, Premium, Ultimate** (`id_tokens:`) ([GitLab ID Tokens](https://docs.gitlab.com/ci/secrets/id_token_authentication/)) | Authentification directe CI → `ephor Server` sans secret statique |

---

## 2. GitHub (`github.com`, GHE.com et GitHub Enterprise Server)

### 2.1 Authentification GitHub App, permissions minimales, GHES et webhooks

#### Flux d'authentification (JWT → Installation Access Token)
1. **JWT d'application (`RS256`)** : signé avec la clé privée PEM de la GitHub App et passé via `Authorization: Bearer <JWT>` ([Generating a JWT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app)) :
   - `iss` : **Client ID** (recommandé) ou App ID.
   - `iat` : timestamp d'émission — GitHub recommande `-60 s` dans le passé pour absorber la dérive d'horloge (NTP requis côté serveur).
   - `exp` : **maximum 10 minutes** dans le futur.
2. **Installation Access Token (IAT)** : obtenu via `POST /app/installations/{installation_id}/access_tokens` avec le JWT App ([Generating an IAT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)) :
   - **Durée de vie : 1 heure** (mise en cache en mémoire/Redis avec marge de renouvellement).
   - **Réduction dynamique du périmètre (*downscoping*)** : paramètres optionnels `repositories` / `repository_ids` (jusqu'à **500 dépôts**) et `permissions` pour restreindre chaque jeton à la tâche exacte ([Generating an IAT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)).
   - **Format sans état (rollout avril 2026)** : GitHub déploie le format `ghs_APPID_JWT` — ne **jamais** supposer une longueur fixe de 40 caractères lors de la validation ou du stockage ([Generating an IAT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)).

#### Rate limits REST (primaires et secondaires)
Source : [Rate limits for the REST API](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api).
- **Primaire — IAT GitHub App** : **5 000 req/h** minimum (ou **15 000 req/h** sur une organisation GitHub Enterprise Cloud). Hors GHEC, le quota augmente de **+50 req/h par dépôt** au-delà de 20 dépôts et **+50 req/h par utilisateur** au-delà de 20 membres d'organisation, plafonné à **12 500 req/h**.
- **Primaire — `GITHUB_TOKEN` (Actions)** : **1 000 req/h par dépôt** (15 000 req/h sur GHEC).
- **Secondaires (anti-abus)** :
  - Max **100 requêtes concurrentes** (REST + GraphQL cumulés).
  - Max **900 points/min** sur REST (`GET`/`HEAD`/`OPTIONS` = **1 pt**, `POST`/`PATCH`/`PUT`/`DELETE` = **5 pts**).
  - Max **90 s de temps CPU par fenêtre de 60 s**.
  - **Création de contenu** (ex. commentaires PR) : max **80 req/min** et **500 req/h**.
- **Gestion obligatoire** : s'appuyer sur les en-têtes `x-ratelimit-remaining` / `x-ratelimit-reset` (prioritaires sur `GET /rate_limit` qui peut diverger entre régions) et respecter `retry-after` sur HTTP `403`/`429` ([Rate limits for the REST API](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)).

#### Permissions minimales de la GitHub App
Source : [Choosing permissions for a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app), [Check Runs API](https://docs.github.com/en/rest/checks/runs), [Issue Comments API](https://docs.github.com/en/rest/issues/comments).

| Permission dépôt | Niveau | Usage dans `ephor Server` | Nécessaire ? |
| :--- | :--- | :--- | :--- |
| `checks` | `write` | Créer/mettre à jour des Check Runs et annotations inline (**exclusif aux GitHub Apps**) | **Oui** (cœur PR feedback) |
| `pull_requests` | `write` | Lire/créer/mettre à jour des commentaires de résumé sur PR via les endpoints `/issues/{n}/comments` (suffisant **sans** demander `issues:write`, [Issue Comments API](https://docs.github.com/en/rest/issues/comments)) | **Oui** (upsert commentaire PR) |
| `metadata` | `read` | Métadonnées dépôt de base (obligatoire/implicite dès qu'une permission dépôt est choisie) | **Oui** (automatique) |
| `contents` | `read` | **Uniquement** si le serveur télécharge le code/diffs ou le config file directement ; **inutile** si la CI pousse les résultats SARIF vers `ephor Server` | **Optionnel** (principe de moindre privilège) |
| `security_events` | `write` | **Uniquement** si un pont optionnel vers GitHub Code Scanning SARIF est activé | **Optionnel** |

> Astuce d'implémentation : l'en-tête de réponse `X-Accepted-GitHub-Permissions` indique dynamiquement les permissions attendues par chaque endpoint REST ([Permissions required for GitHub Apps](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps)).

#### Base URLs GHES / GHE.com & vérification des webhooks entrants
- **URLs de base API REST** :
  - `github.com` : `https://api.github.com`
  - **GHES (self-hosted)** : `https://<HOSTNAME>/api/v3` ([GHES REST API Docs](https://docs.github.com/en/enterprise-server@3.23/rest/enterprise-admin))
  - **GHE.com (data residency)** : sous-domaine dédié `*.SUBDOMAIN.ghe.com` (`https://api.SUBDOMAIN.ghe.com`) ([Network details for GHE.com](https://docs.github.com/fr/enterprise-cloud@latest/admin/data-residency/network-details-for-ghecom))
  - En-têtes standards : `Accept: application/vnd.github+json` et `X-GitHub-Api-Version` (ex. `2026-03-10`).
- **Signature des webhooks entrants** ([Validating webhook deliveries](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)) :
  - Vérifier l'en-tête `X-Hub-Signature-256` = `sha256=<HMAC-SHA256-hex(secret, raw_utf8_body)>` avec une comparaison en **temps constant** (`hmac.compare_digest` / `subtle::ConstantTimeEq`).
  - Ignorer `X-Hub-Signature` (HMAC-SHA1, conservé uniquement pour rétrocompatibilité).
  - Rejeter toute requête si l'en-tête est absent ou si le corps brut a été ré-encodé avant vérification.

---

### 2.2 APIs de feedback PR : Check Runs, upsert commentaire PR et contraste SARIF natif

#### A. Check Runs API (`POST/PATCH /repos/{owner}/{repo}/check-runs`)
Source : [REST API endpoints for check runs](https://docs.github.com/en/rest/checks/runs).
- **Exclusivité GitHub App** : les OAuth Apps et PATs ne peuvent **pas** créer ni modifier de Check Runs (ils sont limités aux *Commit Statuses* sans annotations inline). En CI GitHub Actions, `GITHUB_TOKEN` est un IAT de l'App GitHub Actions, mais les Check Runs créés par `ephor Server` nécessitent sa propre GitHub App.
- **Limites exactes à intégrer dans le client** :
  - **Annotations inline** : maximum **50 annotations par requête API**. Au-delà, paginer par lots de 50 via des appels successifs à `PATCH /repos/{owner}/{repo}/check-runs/{check_run_id}` : **chaque `PATCH` ajoute (append) les annotations** à celles déjà présentes. *(À titre de comparaison, les workflow commands GitHub Actions sont limités à 10 warnings et 10 erreurs par step.)*
  - **Tailles de champs** : `output.summary` ≤ **65 535 caractères**, `output.text` ≤ **65 535 caractères**, `annotation.message` ≤ **64 KB**, `annotation.raw_details` ≤ **64 KB**, `annotation.title` ≤ **255 caractères**.
  - **Colonnes** : `start_column` et `end_column` ne sont acceptés **que si `start_line == end_line`** (sinon les omettre).
  - **Niveaux & conclusions** : `annotation_level` ∈ `{notice, warning, failure}` ; `conclusion` ∈ `{success, failure, neutral, action_required, cancelled, skipped, timed_out}` (`stale` réservé à GitHub).
  - **Boutons d'action (`actions`)** : max **3 boutons** par Check Run (`label` ≤ 20, `description` ≤ 40, `identifier` ≤ 20 car.) qui déclenchent le webhook `check_run.requested_action` (utile plus tard pour « Re-scan » ou « Demander une exception »).
  - **Quota par Check Suite** : max **1 000 check runs de même nom** par check suite (au-delà, GitHub supprime les plus anciens).
- **Piège PR depuis un fork** : la Checks API ne détecte que les pushs dans le dépôt de base (les pushs sur la branche d'un fork retournent un tableau `pull_requests` vide) ([Check Runs API](https://docs.github.com/en/rest/checks/runs)). De plus, sur `pull_request` venant d'un fork, `GITHUB_TOKEN` est en lecture seule et les secrets sont masqués ([Securely using `pull_request_target`](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)).

#### B. Pattern d'upsert idempotent de commentaire PR
Source : [REST API endpoints for issue comments](https://docs.github.com/en/rest/issues/comments).
1. Insérer un marqueur HTML invisible stable dans le corps Markdown (ex. `<!-- ephor:pr-summary:v1 -->`).
2. Lister les commentaires existants : `GET /repos/{owner}/{repo}/issues/{issue_number}/comments?per_page=100` (triés par ID croissant, max 100/page).
3. Filtrer par auteur (le bot de l'App, identifiable via `performed_via_github_app.id`) **et** présence du marqueur.
4. Si trouvé → `PATCH /repos/{owner}/{repo}/issues/comments/{comment_id}` (évite les notifications en double et la pollution de la timeline) ; sinon → `POST /repos/{owner}/{repo}/issues/{issue_number}/comments` (rappel : `POST` déclenche les notifications et consomme le quota secondaire de **80 créations/min et 500/h**).

#### C. Contraste avec l'upload SARIF natif (`POST /repos/{owner}/{repo}/code-scanning/sarifs`)
Sources : [SARIF support for code scanning](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support), [Code Scanning REST API](https://docs.github.com/en/rest/code-scanning/code-scanning), [GitHub Advanced Security billing](https://docs.github.com/en/billing/concepts/product-billing/github-advanced-security).
- **Mécanisme** : `POST /repos/{owner}/{repo}/code-scanning/sarifs` attend le SARIF 2.1.0 **compressé gzip + encodé Base64** (permission `security_events: write`), répond `202 Accepted` avec un `sarif_id` consultable via `GET .../sarifs/{sarif_id}`.
- **Limites techniques** : **10 MB max** (gzippé), **20 runs/fichier**, **25 000 résultats/run** (seuls les **5 000** premiers par sévérité sont ingérés), **25 000 règles/run**, `partialFingerprints` obligatoire via l'API pour éviter les doublons d'alertes ; sur PR, les alertes ne s'affichent dans le diff que si **toutes** les lignes de l'alerte appartiennent aux lignes ajoutées/modifiées du diff ([SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)).
- **Barrière tarifaire** : renvoie `403 Forbidden` si **GitHub Code Security (GHAS)** n'est pas actif sur tout dépôt privé `github.com` ou **tout dépôt (même interne/public) sur GHES / GHE.com** ([Code Scanning API](https://docs.github.com/en/rest/code-scanning/code-scanning), [GHAS Billing](https://docs.github.com/en/billing/concepts/product-billing/github-advanced-security)). À l'inverse, Check Runs + commentaire PR offrent un feedback inline riche **sans aucune licence GHAS**.

---

### 2.3 Upload CI *keyless* via GitHub Actions OIDC

Sources : [OpenID Connect reference (`github.com`)](https://docs.github.com/en/actions/reference/security/oidc), [OpenID Connect reference (GHES 3.23)](https://docs.github.com/en/enterprise-server@3.23/actions/reference/security/oidc), [Live OIDC Discovery `token.actions.githubusercontent.com`](https://token.actions.githubusercontent.com/.well-known/openid-configuration).

- **Configuration workflow** : déclarer `permissions: id-token: write` (au niveau workflow ou job). Cette permission autorise **uniquement** l'émission du JWT OIDC et n'octroie aucun droit d'écriture sur le dépôt ([OIDC reference](https://docs.github.com/en/actions/reference/security/oidc#workflow-permissions-for-the-requesting-the-oidc-token)).
- **Obtention du jeton** :
  - Via les variables injectées dans le runner : `curl -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://ephor.example.internal"` (ou `@actions/core` `core.getIDToken(audience)`).
- **Issuer, découverte & JWKS** :
  - **`github.com`** : `iss = https://token.actions.githubusercontent.com`, découverte `/.well-known/openid-configuration`, `jwks_uri = https://token.actions.githubusercontent.com/.well-known/jwks`, algorithme `RS256` ([openid-configuration](https://token.actions.githubusercontent.com/.well-known/openid-configuration)).
  - **GHES** : `iss = https://<HOSTNAME>/_services/token`, découverte `https://<HOSTNAME>/_services/token/.well-known/openid-configuration` ([GHES OIDC reference](https://docs.github.com/en/enterprise-server@3.23/actions/reference/security/oidc)).
- **Claims vérifiés (standards & GitHub)** :
  - Standards JOSE/JWT : `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti` (identifiant unique du jeton), en-têtes `alg: RS256`, `kid`.
  - Identité dépôt & exécution : `repository`, `repository_id`, `repository_owner`, `repository_owner_id`, `enterprise`, `enterprise_id`, `repository_visibility` (`public`/`private`/`internal`), `ref`, `ref_type`, `ref_protected`, `sha`, `job_workflow_ref`, `job_workflow_sha`, `workflow_ref`, `workflow_sha`, `run_id`, `run_attempt`, `event_name`, `base_ref`, `head_ref`, `environment`, `runner_environment` (`github-hosted`/`self-hosted`), `repo_property_*` (propriétés custom org/enterprise pour ABAC).
- **Durcissement sécurité & anti-rejeu** :
  1. **Audience dédiée obligatoire (`aud`)** : par défaut GitHub met l'URL de l'organisation (`https://github.com/<org>`). `ephor Server` doit **refuser** l'audience par défaut et exiger une audience propre (ex. l'URL canonique de l'instance `ephor Server`) pour empêcher le *confused deputy* entre services tiers.
  2. **Identifiants immuables contre le recyclage de noms (*namespace squatting*)** : lier les politiques de confiance sur `repository_id` et `repository_owner_id` (et non uniquement sur les chaînes mutables `repository`/`repository_owner`). Attention également au nouveau **format `sub` immuable** déployé par GitHub pour les dépôts créés après le 15 juillet 2026 (`repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH`, **non disponible sur GHES**) ([Immutable subject claims](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims)).
  3. **Validation `job_workflow_ref` & `event_name`** : permettre de restreindre l'upload à un workflow réutilisable centralisé (`job_workflow_ref`) et filtrer `event_name` (les jobs Dependabot émettent `event_name: "dynamic"`, [OIDC reference](https://docs.github.com/en/actions/reference/security/oidc#oidc-claims-used-to-define-trust-conditions-on-cloud-roles)).
  4. **Anti-rejeu (`exp`/`nbf`/`jti`)** : valider strictement `nbf`/`exp` (avec faible tolérance d'horloge) et, si un mode anti-rejeu strict est retenu, mémoriser les `jti` consommés jusqu'à leur `exp`.
  5. **PR depuis un fork** : sur `pull_request` venant d'un fork, GitHub restreint le job en lecture seule ; ne **pas** encourager `pull_request_target` avec checkout de code non fiable ([Securely using `pull_request_target`](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)).

---

## 3. GitLab (`gitlab.com` et GitLab Self-Managed — CE vs EE/Ultimate)

### 3.1 Frontières d'éditions : CE / Free vs Premium vs Ultimate

| Fonctionnalité / API | Free (dont Self-Managed **CE**) | Premium | Ultimate | Source primaire |
| :--- | :---: | :---: | :---: | :--- |
| Vulnerability Report & Security Dashboards | Non | Non | **Oui** | [Vulnerability Report](https://docs.gitlab.com/user/application_security/vulnerability_report/), [Security Dashboards](https://docs.gitlab.com/user/application_security/security_dashboard/) |
| Pipeline **Security** tab & MR **Reports → Security scan** | Non | Non | **Oui** | [Security scanning results](https://docs.gitlab.com/user/application_security/detect/security_scanning_results/), [MR Reports](https://docs.gitlab.com/user/project/merge_requests/reports/) |
| Dependency Scanning (SBOM) & License Compliance MR | Non | Non | **Oui** | [Dependency Scanning](https://docs.gitlab.com/user/application_security/dependency_scanning/), [MR Reports](https://docs.gitlab.com/user/project/merge_requests/reports/) |
| Jobs SAST / Secret Detection basiques (artefact JSON brut seul) | **Oui** | **Oui** | **Oui** | [SAST](https://docs.gitlab.com/user/application_security/sast/), [Secret Detection](https://docs.gitlab.com/user/application_security/secret_detection/pipeline/) |
| Commit Statuses API (`POST /projects/:id/statuses/:sha`) | **Oui** | **Oui** | **Oui** | [External commit statuses](https://docs.gitlab.com/ci/ci_cd_for_external_repos/external_commit_statuses/) |
| MR Notes API & MR Discussions API (diff inline) | **Oui** | **Oui** | **Oui** | [Notes API](https://docs.gitlab.com/api/notes/), [Discussions API](https://docs.gitlab.com/api/discussions/) |
| Project Webhooks (avec Standard Webhooks HMAC ou `X-Gitlab-Token`) | **Oui** | **Oui** | **Oui** | [Webhooks](https://docs.gitlab.com/user/project/integrations/webhooks/) |
| Group Webhooks | Non | **Oui** | **Oui** | [Webhooks — Group webhooks](https://docs.gitlab.com/user/project/integrations/webhooks/#group-webhooks) |
| CI `id_tokens` OIDC | **Oui** | **Oui** | **Oui** | [ID Token Authentication](https://docs.gitlab.com/ci/secrets/id_token_authentication/) |
| Project / Group Access Tokens (PrAT / GrAT) | **Self-Managed uniquement** (non sur `gitlab.com` Free) | **Oui** | **Oui** | [PrAT](https://docs.gitlab.com/user/project/settings/project_access_tokens/), [GrAT](https://docs.gitlab.com/user/group/settings/group_access_tokens/) |
| Service Accounts (bot non facturé) | **Oui** (≤ 100 / top-level group ou instance) | **Illimité** | **Illimité** | [Service Accounts](https://docs.gitlab.com/user/profile/service_accounts/) |
| OAuth 2.0 Applications | **Oui** | **Oui** | **Oui** | [OAuth 2.0 API](https://docs.gitlab.com/api/oauth2/) |

---

### 3.2 Authentification, webhooks entrants, Self-Managed & TLS interne

#### Comparatif des méthodes d'authentification sortante (`ephor Server` → GitLab API `/api/v4`)
- **Project Access Tokens (PrAT) & Group Access Tokens (GrAT)** ([PrAT](https://docs.gitlab.com/user/project/settings/project_access_tokens/), [GrAT](https://docs.gitlab.com/user/group/settings/group_access_tokens/)) :
  - En-tête `PRIVATE-TOKEN: <token>` (préfixe `glpat-`).
  - Créent un **compte bot non facturé** (`project_{id}_bot_*` / `group_{id}_bot_*`) — les commentaires MR sont attribués au bot et non à un humain.
  - **Expiration obligatoire** : 365 jours par défaut/maximum (extensible côté admin sur GitLab ≥ 17.6), rotation programmatique via API, emails d'alerte J-60 / J-30 / J-7.
  - **Attention au piège SaaS** : disponibles sur **toute licence en Self-Managed (dont CE)**, mais requièrent **Premium ou Ultimate sur `gitlab.com`** !
  - **Surface de risque GrAT** : un GrAT donne accès à **tous** les projets/sous-groupes du groupe ([Access tokens guidance](https://docs.gitlab.com/development/access_tokens_for_gitlab_project/)).
- **Service Accounts** ([Service accounts](https://docs.gitlab.com/user/profile/service_accounts/)) :
  - Comptes machine non facturés, marqués `external`, sans connexion UI, authentifiés par PAT (expiration max 365 j, extensible à 400 j).
  - **Disponibles dès Free** (jusqu'à **100** par groupe racine sur `gitlab.com` ou par instance Self-Managed ; illimité en Premium/Ultimate) : ils comblent l'absence de PrAT/GrAT sur `gitlab.com` Free tout en offrant un contrôle granulaire par invitation sur des projets précis.
- **OAuth 2.0 / GitLab Applications** ([OAuth 2.0 API](https://docs.gitlab.com/api/oauth2/)) :
  - Flows supportés : **Authorization Code + PKCE** (recommandé), Authorization Code, Device Authorization Grant (≥ 17.1).
  - **Expiration courte : `expires_in: 7200` (2 heures)** avec `refresh_token` rotatif (chaque refresh **invalide immédiatement** l'ancien `access_token` et l'ancien `refresh_token` — nécessite un verrou distribué pour éviter les *race conditions* de refresh concurrent !).
  - Limite majeure pour le feedback automatisé : agit sous l'identité de l'utilisateur humain ayant autorisé l'application (et non d'un bot dédié).

#### Webhooks entrants GitLab : transition Standard Webhooks + rétrocompatibilité `X-Gitlab-Token`
Source : [GitLab Webhooks](https://docs.gitlab.com/user/project/integrations/webhooks/).
- **Nouveau mécanisme recommandé — Signing Token (Standard Webhooks)** : GitLab envoie `webhook-id`, `webhook-timestamp` et `webhook-signature` (`v1,<base64(HMAC-SHA256(key, "{id}.{timestamp}.{raw_body}"))>`, secret préfixé `whsec_`), avec support multi-signatures séparées par espaces pour la rotation sans coupure ([Signing tokens](https://docs.gitlab.com/user/project/integrations/webhooks/#signing-tokens)).
- **Mécanisme historique — Secret Token (`X-Gitlab-Token`)** : secret en texte clair dans l'en-tête `X-Gitlab-Token` (vérification d'origine uniquement, **aucune intégrité du payload**). GitLab recommande de migrer vers le *Signing Token* mais continue d'envoyer `X-Gitlab-Token` si configuré — `ephor Server` doit supporter les deux (en privilégiant `webhook-signature` si présent, et en laissant la compatibilité `X-Gitlab-Token` pour les anciennes instances Self-Managed).
- **Contraintes Self-Managed & TLS** : URL de base personnalisée (`https://<gitlab-host>/api/v4`), support de CA internes personnalisées (`ephor Server` doit accepter un bundle PEM CA pour contacter GitLab Self-Managed et vérifier ses endpoints OIDC/JWKS ; côté GitLab Omnibus, OpenSSL 3 est actif depuis 17.7 et le mTLS sortant pour webhooks est configurable via `gitlab_rails['http_client']['tls_client_cert_file']`, [SSL](https://docs.gitlab.com/omnibus/settings/ssl/), [Webhooks mTLS](https://docs.gitlab.com/user/project/integrations/webhooks/#configure-webhooks-to-support-mutual-tls)). Attention également à la limite par défaut de **3 branches/tags par push** au-delà de laquelle GitLab n'émet aucun webhook `push` ([Push event limits](https://docs.gitlab.com/user/project/integrations/webhooks/#push-event-limits)).

---

### 3.3 APIs de feedback MR : Commit Statuses, MR Notes et MR Discussions inline

#### A. Commit Statuses API (`POST /projects/:id/statuses/:sha`)
Sources : [Commits API](https://docs.gitlab.com/api/commits/#set-commit-pipeline-status), [External commit statuses](https://docs.gitlab.com/ci/ci_cd_for_external_repos/external_commit_statuses/).
- **Paramètres** : `state` ∈ `{pending, running, success, failed, canceled, skipped}`, `name` (ou `context`), `description` (≤ **255 car.**), `target_url` (≤ **255 car.**), `ref` (≤ **255 car.**), `pipeline_id` (optionnel).
- **Piège critique — Pipelines dupliqués** : GitLab rattache le statut externe au pipeline non-archivé le plus récent correspondant au SHA/ref (ou crée un pipeline `CI_PIPELINE_SOURCE=external`). Si le projet exécute à la fois un pipeline de branche et un pipeline de MR pour le même SHA, le statut peut s'attacher au mauvais pipeline et rester invisible dans la MR : il est fortement recommandé de passer `pipeline_id` (disponible dans le *claim* OIDC `pipeline_id` !) ([External commit statuses](https://docs.gitlab.com/ci/ci_cd_for_external_repos/external_commit_statuses/)).
- **Concurrence** : renvoie `409 Conflict` si une mise à jour est déjà en cours pour le même couple SHA/ref → implémenter un retry avec backoff.

#### B. MR Notes API (`GET/POST/PUT /projects/:id/merge_requests/:iid/notes`)
Source : [Notes API](https://docs.gitlab.com/api/notes/).
- **Upsert idempotent** : lister via `GET /projects/:id/merge_requests/:iid/notes?activity_filter=only_comments` (pagination par défaut 20/page), rechercher le marqueur HTML `<!-- ephor:mr-summary:v1 -->` posté par l'identité bot, puis mettre à jour via `PUT .../notes/:note_id` ou créer via `POST .../notes`.
- **Limite de taille** : **1 000 000 caractères** par note (nettement supérieur aux 65 535 caractères de GitHub Check Runs).
- **Point de sécurité critique — Note body normalization & Quick Actions** : GitLab exécute puis supprime automatiquement toute [quick action](https://docs.gitlab.com/api/notes/#note-body-normalization) (`/approve`, `/merge`, `/close`, `/label`, `/assign`…) présente en début de ligne dans le corps d'une note (Notes, Discussions et Commits APIs). **`ephor Server` doit impérativement neutraliser/échapper tout contenu issu du code source ou de règles tierces** (lignes commençant par `/`) avant insertion dans un commentaire MR afin d'empêcher une escalade par injection de *quick action* !

#### C. MR Discussions API avec positions inline (`POST /projects/:id/merge_requests/:iid/discussions`)
Source : [Discussions API](https://docs.gitlab.com/api/discussions/#create-a-merge-request-thread).
- **Obtention des SHAs de diff** : appeler `GET /projects/:id/merge_requests/:iid/versions` et prendre le premier élément (version la plus récente) pour récupérer `base_commit_sha`, `head_commit_sha` et `start_commit_sha` (ou `diff_refs` sur l'objet MR).
- **Paramètres `position` pour un thread inline (`position[position_type]=text`)** :
  - Obligatoires : `position[base_sha]`, `position[head_sha]`, `position[start_sha]`, `position[old_path]`, `position[new_path]`.
  - Ligne ajoutée (vert) : fournir **uniquement** `position[new_line]` (omettre `old_line`).
  - Ligne supprimée (rouge) : fournir **uniquement** `position[old_line]` (omettre `new_line`).
  - Ligne inchangée de contexte : fournir **à la fois** `position[new_line]` et `position[old_line]`.
  - Commentaire multi-lignes : `position[line_range][start|end]` avec `line_code` au format `<SHA1(filename)>_<old>_<new>` ([Line code](https://docs.gitlab.com/api/discussions/#line-code)).
- **Résolution de threads** : `PUT /projects/:id/merge_requests/:iid/discussions/:discussion_id?resolved=true` permet à `ephor Server` de résoudre automatiquement ses threads lorsqu'un finding disparaît sur un nouveau commit — **attention**, si le projet active *"All threads must be resolved"*, les threads non résolus **bloquent le merge** ([Merge requests API](https://docs.gitlab.com/api/merge_requests/)).
- **Contraintes opérationnelles & rate limits** :
  - Contrairement aux Check Run annotations GitHub (qui s'affichent même hors diff dans l'onglet Checks), un `DiffNote` GitLab échoue (`400 Bad Request`) si la ligne n'appartient pas au diff de la MR → prévoir un **fallback systématique** vers la note de résumé MR.
  - **Rate limits `gitlab.com`** ([GitLab.com rate limits](https://docs.gitlab.com/user/gitlab_com/rate_limits/)) :
    - **Création de notes/discussions sur issues & MR : 60 req/min** sur `gitlab.com` (vs **300 req/min** par défaut sur Self-Managed, [Content creation rate limits](https://docs.gitlab.com/rate_limits/content_creation/#note-creation)).
    - Édition de notes : **300 req/min** sur `gitlab.com` ; résolution de threads : **120 req/min** ([Content creation rate limits](https://docs.gitlab.com/rate_limits/content_creation/)).
    - Quota global API par plan sur `gitlab.com` : **Free = 100 req/min (burst) / 5 000 req/h** ; Premium = 1 250/min / 15 000/h ; Ultimate = 2 000/min / 25 000/h ([GitLab.com rate limits](https://docs.gitlab.com/user/gitlab_com/rate_limits/)).
    - Respecter `429 Too Many Requests`, `Retry-After` et `RateLimit-Remaining` ; **plafonner** le nombre de threads inline créés par MR (ex. top N sévérités critiques/hautes) pour ne pas saturer les 60 notes/min ni spammer la MR.

---

### 3.4 Upload CI *keyless* via GitLab CI `id_tokens` OIDC

Sources : [OIDC Authentication Using ID Tokens](https://docs.gitlab.com/ci/secrets/id_token_authentication/), [GitLab as OIDC IdP](https://docs.gitlab.com/integration/openid_connect_provider/), [Live OIDC Discovery `gitlab.com`](https://gitlab.com/.well-known/openid-configuration).

- **Syntaxe `.gitlab-ci.yml`** (remplace `CI_JOB_JWT_V2`, déprécié/supprimé) :
  ```yaml
  ephor_scan:
    id_tokens:
      EPHOR_OIDC_TOKEN:
        aud: https://ephor.example.internal
    script:
      - ephor upload --oidc-token "$EPHOR_OIDC_TOKEN" ephor.sarif.json
  ```
- **Issuer, découverte & JWKS** :
  - `iss` : `https://gitlab.com` ou `https://<your-gitlab-instance>` (`external_url`).
  - Découverte : `https://<gitlab-host>/.well-known/openid-configuration` → `jwks_uri = https://<gitlab-host>/oauth/discovery/keys`, algorithme `RS256` ([openid-configuration](https://gitlab.com/.well-known/openid-configuration)).
  - **Durée de vie (`exp`)** : égale au **timeout du job** si configuré, sinon **5 minutes** ([ID Token Authentication](https://docs.gitlab.com/ci/secrets/id_token_authentication/#token-payload)).
- **Claims standards & spécifiques GitLab** ([ID Token Authentication](https://docs.gitlab.com/ci/secrets/id_token_authentication/#token-payload)) :
  - Standards : `iss`, `sub` (défaut : `project_path:{group}/{project}:ref_type:{type}:ref:{branch}`, personnalisable via `ci_id_token_sub_claim_components` pour inclure `project_id`, `ref_protected`, `environment_protected`, `deployment_tier`), `aud`, `exp`, `nbf`, `iat`, `jti`.
  - Projet & namespace : `project_id`, `project_path`, `namespace_id`, `namespace_path`, `project_visibility`, ainsi que `job_project_id`/`job_project_path` (≥ 18.4) et `source_project_id`/`source_project_path` (≥ 19.5) — essentiels sur les MR issues de forks.
  - Exécution & Git : `pipeline_id`, `pipeline_source`, `job_id`, `ref`, `ref_type` (`branch`/`tag`), `ref_path`, `ref_protected`, `sha`, `ci_config_ref_uri`, `ci_config_sha`, `runner_id`, `runner_environment` (`gitlab-hosted`/`self-hosted`), `environment`, `environment_protected`, `deployment_tier`, `user_id`, `user_login`, `user_access_level`.
- **Durcissement sécurité** :
  - Lier les politiques d'autorisation sur les **IDs immuables** `project_id` et `namespace_id` (GitLab bloque d'ailleurs l'émission de jetons si un `project_path` recyclé apparaît dans `sub` et recommande d'utiliser `project_id`, [ID token issuance disabled](https://docs.gitlab.com/ci/secrets/id_token_authentication/#error-id-token-issuance-is-disabled)).
  - Vérifier strictement `aud`, `iss`, `ref_protected` (pour les uploads qui modifient la baseline de la branche par défaut) et `source_project_id == job_project_id` si l'on souhaite isoler les MR issues de forks.

---

## 4. Webhooks sortants génériques & contraintes *Self-Hosted* / *Air-Gapped*

### 4.1 Signature et fiabilité : Standard Webhooks v1.0.0

Source : [Standard Webhooks Specification v1.0.0 (Apache 2.0)](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md) — **déjà adoptée nativement par GitLab**, ce qui unifie la vérification entrante (GitLab → `ephor`) et l'émission sortante (`ephor` → SIEM/Jira/Slack/SOAR).

- **En-têtes HTTP obligatoires** :
  - `webhook-id` : identifiant unique de l'événement (constant entre retries → clé d'idempotence côté consommateur).
  - `webhook-timestamp` : timestamp Unix en secondes de la **tentative** d'envoi (mis à jour à chaque retry → protection anti-rejeu).
  - `webhook-signature` : liste séparée par des espaces permettant la **rotation de secret sans coupure** (signer avec l'ancienne et la nouvelle clé durant la fenêtre de transition).
- **Schémas cryptographiques** :
  - **Symétrique (`v1`, recommandé en base)** : `HMAC-SHA256` sur `{webhook_id}.{webhook_timestamp}.{raw_body}`, encodé Base64 (`v1,<base64>`), clé aléatoire **24 à 64 octets** unique par endpoint sérialisée `whsec_<base64>`. Vérification en temps constant.
  - **Asymétrique (`v2a`, option KMS/HSM)** : `Ed25519` sur `SHA-256("{endpoint_id}.{webhook_id}.{webhook_timestamp}.{raw_body}")` (une seule paire de clés par environnement, préfixes `whsk_`/`whpk_`).
- **Protection anti-rejeu** : rejeter tout `webhook-timestamp` hors fenêtre de tolérance (ex. **±5 min**) et dédupliquer `webhook-id` sur la même fenêtre.
- **Contrat opérationnel & résilience** :
  - Payloads JSON concis (**< 20 KB** recommandés, typés hiérarchiquement ex. `scan.completed`, `finding.opened`, `policy.violated` — choix *thin* vs *full* payload selon les contraintes d'audit/confidentialité).
  - Timeout HTTP de **15 à 30 s**, **backoff exponentiel avec jitter** sur plusieurs heures/jours, codes HTTP : `2xx` = succès, **`3xx` = échec (ne jamais suivre les redirections)**, `410 Gone` = désactivation automatique de l'endpoint, `429`/`503` = respecter `Retry-After`.

### 4.2 Protection SSRF et exigences *Self-Hosted* / *Air-Gapped*

Sources : [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html), [Standard Webhooks — SSRF](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md#server-side-request-forgery-ssrf), [GitLab Filtering outbound requests](https://docs.gitlab.com/security/webhooks/).

Les requêtes sortantes d'`ephor Server` concernent **trois surfaces à risque SSRF** : les webhooks sortants, les URLs d'instances SCM (GHES / GitLab Self-Managed) et les URLs de découverte OIDC / JWKS. Le paradoxe du *self-hosted* / *air-gapped* est que les cibles légitimes résident **souvent sur des réseaux privés RFC 1918** et utilisent une **PKI interne**.

#### Architecture de défense en profondeur recommandée
1. **Validation syntaxique stricte & schémas** : autoriser uniquement `https://` (et éventuellement `http://` explicitement opt-in pour dev), rejeter les URLs à *userinfo* ou backslashes ambiguës (divergences WHATWG vs RFC 3986, [OWASP SSRF](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html#url)).
2. **Désactivation des redirections HTTP (`3xx`)** : ne pas suivre les redirections sur les webhooks ni sur les fetchs JWKS (ou re-valider chaque cible avant connexion).
3. **Résolution DNS + validation + épinglage IP (*IP pinning*) anti-DNS Rebinding** :
   - Résoudre tous les enregistrements `A` et `AAAA` avant connexion.
   - Valider chaque IP contre la politique réseau.
   - **Connecter le socket directement à l'IP validée** tout en conservant le hostname d'origine pour l'en-tête HTTP `Host`, le **TLS SNI** et la validation du certificat (empêche tout TOCTOU / DNS rebinding entre validation et `connect()`, [OWASP SSRF](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html#domain-name)).
4. **Blocage inconditionnel des cibles critiques** (même avec allowlist réseau local activée, sur le modèle de [GitLab Outbound Request Filtering](https://docs.gitlab.com/security/webhooks/#cloud-metadata-endpoints-are-always-blocked)) :
   - **Cloud IMDS** : `169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`, `192.0.0.192`, `metadata.google.internal`.
   - **Loopback, link-local, multicast & non-routables** : `127.0.0.0/8`, `0.0.0.0/8`, `::1/128`, `169.254.0.0/16`, `fe80::/10`, plages multicast IPv4/IPv6.
5. **Mode *air-gapped* / réseau d'entreprise par *allowlist* administrateur** :
   - **Par défaut** : bloquer toutes les plages privées RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) et IPv6 ULA (`fc00::/7`).
   - **Configuration admin d'instance uniquement** (jamais modifiable par un simple mainteneur de projet) : *allowlist* explicite de **CIDRs** (ex. `10.20.0.0/16`) ou de **hostnames exacts avec port optionnel** (`gitlab.corp.local:443`, sans wildcards `*`, sur le modèle de [GitLab allowlist](https://docs.gitlab.com/security/webhooks/#allow-outbound-requests-to-certain-ip-addresses-and-domains)), plus option de proxy egress filtrant (ex. [Stripe Smokescreen](https://github.com/stripe/smokescreen)) et segmentation réseau.
6. **PKI interne, proxies et OIDC *air-gapped*** :
   - **Bundles CA PEM personnalisés** (global via variable d'env / fichier monté + surcharge par intégration SCM/webhook) — ne **jamais** inciter à désactiver la vérification TLS (`insecure_skip_verify`).
   - Support standard `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`.
   - **Cache & épinglage JWKS hors-ligne** : mettre en cache les clés JWKS avec rafraîchissement sur `kid` inconnu (avec rate-limit anti-DoS) **et** prévoir l'injection d'un fichier JWKS statique/local pour les environnements *air-gapped* où le runner CI peut joindre `ephor Server` sans que `ephor Server` n'ait d'accès sortant permanent vers l'IdP OIDC.

---

## 5. Synthèse des arbitrages à trancher lors du grilling (#48)

Ce tableau synthétise les **décisions produit et d'architecture ouvertes** à soumettre à validation (sans préempter le choix final) :

| Axe de décision (#48) | Option A | Option B | Trade-offs clés issus des sources primaires |
| :--- | :--- | :--- | :--- |
| **1. Modèle d'intégration GitHub** | **GitHub App dédiée** (hébergée sur `ephor Server`) | **Mode CI-only** (`GITHUB_TOKEN` + upload OIDC vers `ephor Server`) | Seule une **GitHub App** permet au serveur d'écrire des **Check Runs + annotations** en asynchrone (5 000–15 000 req/h) ; `GITHUB_TOKEN` (1 000 req/h/dépôt) reste utile en complément léger sans setup d'App, mais limité sur les forks. |
| **2. Granularité feedback GitHub PR** | **Check Run (summary + annotations paginées par 50)** + **1 commentaire PR upserté** | **Check Run seul** (sans commentaire PR) + pont **SARIF optionnel** | Le Check Run est moins intrusif et natif dans *Files changed* ; le commentaire PR upserté offre une meilleure visibilité immédiate mais consomme le quota secondaire de création de contenu (80/min). Le pont SARIF ne sert qu'aux dépôts publics ou licenciés GHAS. |
| **3. Authentification GitLab par défaut** | **PrAT / GrAT** (Self-Managed) + **Service Account** (`gitlab.com` Free & multi-projets) | **OAuth 2.0 App** (PKCE + refresh rotatif 2 h) | Les **Service Accounts** (gratuits jusqu'à 100 dès Free) et **PrAT** (gratuits sur Self-Managed CE) créent une identité bot propre sans siège facturé ; OAuth 2.0 agit comme un humain et impose une gestion critique de la rotation des `refresh_token` toutes les 2 h. |
| **4. Granularité feedback GitLab MR** | **Commit Status** (`pipeline_id`) + **1 MR Note upsertée** (V1) | Ajouter **MR Diff Discussions inline** (plafonnées + auto-résolution) | Sur `gitlab.com`, la limite de **60 notes/min** et le risque de bloquer le merge (*All threads must be resolved*) + erreurs `400` hors-diff rendent les Diff Discussions délicates en V1 ; Commit Status + MR Note sanitizée (anti-quick-actions) couvrent 100 % des MR sur Free/CE sans risque de blocage involontaire. |
| **5. Politique de confiance OIDC CI** | Binding obligatoire sur **IDs immuables** (`repository_id` / `project_id`) + `aud` dédié | Binding flexible sur patterns de chemins (`repository` / `project_path`) + `job_workflow_ref` / `ref_protected` | Les IDs immuables préviennent le *namespace squatting* (en phase avec le rollout GitHub juillet 2026 et le blocage GitLab), mais sont moins lisibles à configurer manuellement ; une UI résolvant l'ID au moment du lien projet concilie UX et sécurité. |
| **6. Anti-rejeu OIDC** | Validation stateless `exp`/`nbf`/`aud`/`iss` + fenêtre courte | Ajout d'un cache distribué de **`jti` à usage unique** | GitLab CI émet des ID tokens valables toute la durée du timeout job (potentiellement > 1 h) ; le stockage des `jti` empêche le rejeu d'un jeton exfiltré des logs CI, au prix d'un état court terme (PostgreSQL/Redis). |
| **7. Webhooks sortants : schéma & payload** | **Standard Webhooks `v1`** (HMAC-SHA256) + **thin payload** | **Standard Webhooks `v1` + `v2a`** (Ed25519) + **full payload** (< 20 KB) | `v1` HMAC est universel et déjà aligné avec GitLab ; un *thin payload* évite d'exfiltrer des détails de vulnérabilités sensibles sur le réseau et impose une récupération authentifiée/auditée via API, alors qu'un *full payload* simplifie les intégrations Slack/Teams/SIEM sans rappel API. |
| **8. Politique SSRF en *self-hosted* / *air-gapped*** | **Deny-by-default** RFC 1918 + **allowlist CIDR/host admin** + blocage IMDS absolu + IP pinning | Délégation à un **proxy egress dédié** (type Smokescreen) | L'IP pinning applicatif + allowlist admin rend `ephor Server` sûr « out of the box » en déploiement mono-binaire/Docker ; le support `HTTPS_PROXY` permet aux grandes organisations d'y ajouter leur proxy egress existant. |
