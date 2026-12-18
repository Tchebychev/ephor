# État de l'art — Stack Rust API, Frontend SPA, BDD/Queue HA & SSO (OIDC/SAML)

- **Ticket Wayfinder** : `#44` (préparation des arbitrages `#46` et `#47`)
- **Date de vérification des sources primaires** : 18 décembre 2026
- **Contraintes du dépôt `Tchebychev/ephor`** : licence `Apache-2.0`, MSRV workspace actuel `Rust 1.82`, `edition = "2021"`, `#![forbid(unsafe_code)]` au niveau du workspace ([`Cargo.toml`](https://github.com/Tchebychev/ephor/blob/main/Cargo.toml)), déploiement **offline-first / air-gapped** et **Kubernetes HA**.
- **Objectif** : présenter des faits vérifiés sur sources primaires (registres crates.io/npm, `Cargo.toml`, RFC, docs officielles, issues/changelogs) et cadrer les compromis sans trancher à la place des sessions de grilling `#46` et `#47`.

---

## 0. Constat transverse critique : impact du MSRV `1.82`

La quasi-totalité des versions stables courantes (fin 2026) de l'écosystème serveur Rust exigent un compilateur **supérieur au MSRV actuel `1.82` du workspace** (souvent `1.88`–`1.94`, voire Rust `edition = "2024"` qui requiert Rust `>= 1.85`) :

| Crate | Dernière version stable | MSRV / Edition | Dernière branche compatible `<= 1.82` |
| --- | --- | --- | --- |
| [`axum`](https://crates.io/crates/axum) | `0.8.9` (2026-04) | `1.80` / 2021 | `0.8.9` (compatible) |
| [`tower-http`](https://crates.io/crates/tower-http) | `0.7.1` (2026-08) | `1.65` / 2018 | `0.7.1` (compatible) |
| [`rust-embed`](https://crates.io/crates/rust-embed) | `8.14.0` (2026-11) | `1.80.0` / 2018 | `8.14.0` (compatible) |
| [`actix-web`](https://crates.io/crates/actix-web) | `4.24.2` (2026-12) | `1.89` / 2021 ([CHANGES.md](https://github.com/actix/actix-web/blob/main/actix-web/CHANGES.md)) | `4.12.1` (2025-11, MSRV `1.75`) |
| [`utoipa`](https://crates.io/crates/utoipa) | `6.0.0` (2026-09) | `1.88` / 2021 | `5.5.0` (2026-05, MSRV `1.75`) |
| [`sqlx`](https://crates.io/crates/sqlx) | `0.9.1` (2026-11) | `1.94.0` / 2021 | `0.8.6` (2025-05, 2021, MSRV ~`1.80` ; [`v0.8.6/Cargo.toml`](https://github.com/launchbadge/sqlx/blob/v0.8.6/Cargo.toml)) |
| [`diesel`](https://crates.io/crates/diesel) + [`diesel-async`](https://crates.io/crates/diesel-async) | `2.4.1` / `0.10.1` (2026-12) | `1.88.0` / **2024** | `diesel 2.2.12` (2025-07, MSRV `1.78`) |
| [`apalis`](https://crates.io/crates/apalis) + [`apalis-postgres`](https://crates.io/crates/apalis-postgres) | `1.4.0` / `1.2.0` (2026-11/12) | **edition 2024** + `sqlx ^0.9` (`1.94`) | `apalis-sql 0.7.4` (branche legacy) |
| [`openidconnect`](https://crates.io/crates/openidconnect) | `4.1.0` (2026-10) | `1.88` / 2021 ([README](https://github.com/ramosbugs/openidconnect-rs/blob/main/README.md)) | `4.0.1` (2025-07, MSRV `1.65`) |
| [`samael`](https://crates.io/crates/samael) | `0.0.22` (crates.io) / `0.2.0` (`master`) | non déclaré (`0.0.22`) / `1.89` & **2024** (`master`) | `0.0.22` (mais C/xmlsec — voir §3.2) |
| [`saml-rs`](https://crates.io/crates/saml-rs) | `0.9.0` (2026-12) | `1.89` / 2021 | aucune |

**Trois options de cadrage MSRV pour `#46`** :
1. **Relever le MSRV du workspace** (ex. `1.89` ou `1.94`) pour consommer les branches maintenues et bénéficier des correctifs de sécurité récents (`actix-web` GHSA, `sqlx 0.9`, `openidconnect 4.1`).
2. **Isoler le serveur dans un second workspace Cargo** (ou lui attribuer son propre `rust-version` par crate) afin de conserver `1.82` sur la CLI `ephor` tout en laissant le serveur suivre Rust stable récent.
3. **Rester en Rust `1.82`** en figeant le serveur sur les branches compatibles (`axum 0.8.9`, `sqlx 0.8.6`, `utoipa 5.5.0`, `openidconnect 4.0.1`, `tower-sessions-sqlx-store 0.15.1`), au prix d'un suivi de sécurité plus contraint sur des branches antérieures.

---

## 1. Backend Web Rust, PostgreSQL & File de tâches HA

### 1.1 Framework HTTP : `axum` vs `actix-web`

| Critère | [`axum`](https://crates.io/crates/axum) | [`actix-web`](https://crates.io/crates/actix-web) |
| --- | --- | --- |
| Dernière stable | `0.8.9` (2026-04-14) | `4.24.2` (2026-12-18) |
| Licence | `MIT` (compatible Apache-2.0) | `MIT OR Apache-2.0` (compatible Apache-2.0) |
| MSRV | `1.80` (compatible `1.82`) | `1.89` depuis `4.18.0` ; `1.88` en `4.13.0` ([CHANGES.md](https://github.com/actix/actix-web/blob/main/actix-web/CHANGES.md)) ; `1.75` jusqu'en [`4.12.1`](https://crates.io/crates/actix-web/4.12.1) |
| Modèle d'exécution | Tokio multi-thread (work-stealing), futures `Send` | Un runtime Tokio mono-thread par worker (`!Send` autorisé) |
| Écosystème middleware | Natif `tower::Service` : [`tower-http 0.7.1`](https://crates.io/crates/tower-http) (CORS, CSRF, timeouts, compression gzip/br/zstd, tracing, `ServeDir`), [`tower-sessions 0.15.0`](https://crates.io/crates/tower-sessions), interopérable avec `tonic` (gRPC) | Traits dédiés `Transform` / `Service` ; écosystème propre ([`actix-files 0.7.10`](https://crates.io/crates/actix-files), [`actix-session 0.12.2`](https://crates.io/crates/actix-session) limité à cookie/mémoire/Redis sans store Postgres intégré) |
| OpenAPI | [`utoipa 6.0.0`](https://crates.io/crates/utoipa) (`MIT OR Apache-2.0`, MSRV `1.88`) + [`utoipa-axum 0.3.0`](https://crates.io/crates/utoipa-axum) (ou `5.5.0` + `0.2.0` pour MSRV `1.75`) | [`utoipa 6.0.0`](https://crates.io/crates/utoipa) + [`utoipa-actix-web 0.2.0`](https://crates.io/crates/utoipa-actix-web) (ou `5.5.0` + `0.1.2` pour MSRV `1.75`) |
| Static file serving | [`tower_http::services::ServeDir`](https://github.com/tower-rs/tower-http/blob/master/tower-http/src/services/fs/serve_dir/mod.rs) (`fallback(ServeFile)` pour SPA, `precompressed_br`/`gzip`/`zstd`) ou [`rust-embed 8.14.0`](https://crates.io/crates/rust-embed) (`MIT`, MSRV `1.80.0`) | [`actix-files 0.7.10`](https://crates.io/crates/actix-files) (`MIT OR Apache-2.0`, MSRV `1.89`) ou [`rust-embed 8.14.0`](https://crates.io/crates/rust-embed) |

**Point d'attention air-gapped sur OpenAPI (`utoipa-swagger-ui`)** : par défaut, [`utoipa-swagger-ui 10.0.2`](https://github.com/juhaku/utoipa/blob/master/utoipa-swagger-ui/README.md) télécharge l'archive ZIP de Swagger UI depuis GitHub via `curl` (ou `reqwest`) **au moment de la compilation**, ce qui échoue en environnement déconnecté. La documentation officielle prévoit la feature **`vendored`** (`utoipa-swagger-ui-vendored`) ou la variable `SWAGGER_UI_DOWNLOAD_URL` pointant vers un fichier local (ou la simple exposition de `/openapi.json` sans UI embarquée).

**Compromis pour `#46`** :
- `axum` s'aligne directement sur le MSRV `1.82` et sur l'écosystème `tower` (notamment `tower-http` et `tower-sessions` + store Postgres), avec un modèle d'état typé à la compilation et zéro dépendance C.
- `actix-web` dispose d'un débit brut légèrement supérieur sur les micro-benchmarks (modèle thread-per-core) et d'un historique de maintenance très actif (correctifs récents [GHSA-qph8-7859-gq2f](https://github.com/actix/actix-web/security/advisories/GHSA-qph8-7859-gq2f) / [GHSA-p4g3-hf5w-cx9f](https://github.com/actix/actix-web/security/advisories/GHSA-p4g3-hf5w-cx9f)), mais impose MSRV `1.89` sur les versions maintenues et ne partage pas les middlewares `tower` (dont `tower-sessions-sqlx-store`).

---

### 1.2 Accès PostgreSQL : `sqlx` vs `diesel` (+ `diesel-async`)

| Critère | [`sqlx`](https://crates.io/crates/sqlx) | [`diesel`](https://crates.io/crates/diesel) + [`diesel-async`](https://crates.io/crates/diesel-async) |
| --- | --- | --- |
| Versions & licences | `0.9.1` (2026-11) ou `0.8.6` (2025-05) ; `MIT OR Apache-2.0` | `diesel 2.4.1` + `diesel-async 0.10.1` (2026-12, désormais dans le monorepo [`diesel-rs/diesel`](https://github.com/diesel-rs/diesel)) ; `MIT OR Apache-2.0` |
| MSRV / Edition | `0.9.1` : `1.94.0` (2021) ; [`0.8.6`](https://github.com/launchbadge/sqlx/blob/v0.8.6/Cargo.toml) : ~`1.80` (2021) | `2.4.1` / `0.10.1` : `1.88.0` (**edition 2024**) ; [`diesel 2.2.12`](https://crates.io/crates/diesel/2.2.12) : `1.78.0` (2021) |
| Support async & driver | Async natif pur Rust (`sqlx-postgres`, Tokio, TLS `rustls-ring` ou `rustls-aws-lc-rs`, zéro C) | Cœur `diesel` synchrone (feature `postgres` lie `pq-sys` / C `libpq`) ; async fourni par [`diesel-async`](https://github.com/diesel-rs/diesel/blob/master/diesel_async/README.md) via `tokio-postgres` (pur Rust, sans `pq-sys` si `diesel` est inclus sans sa feature `postgres`, mais TLS `rustls` à câbler manuellement) |
| Vérification des requêtes & builds offline | Deux modes combinables : (1) macros `sqlx::query!` vérifiées contre Postgres puis figées en JSON dans `.sqlx/` via `cargo sqlx prepare --workspace`, utilisables offline avec `SQLX_OFFLINE=true` ([`sqlx-cli/README.md`](https://github.com/launchbadge/sqlx/blob/main/sqlx-cli/README.md)) ; (2) requêtes dynamiques `sqlx::query` / `QueryBuilder` (vérifiées en tests d'intégration) | DSL typé vérifié à la compilation contre un fichier Rust `schema.rs` généré (`diesel print-schema`) : **aucune BDD ni cache `.sqlx/` requis pour compiler** ; requêtes dynamiques plus verbeuses (`into_boxed()`) |
| Migrations embarquées | `sqlx::migrate!()` intégré (feature `migrate`, async natif) | [`diesel_migrations 2.4.0`](https://crates.io/crates/diesel_migrations) (`embed_migrations!()`) ; en async, la feature `diesel-async/migrations` encapsule le moteur synchrone via `AsyncConnectionWrapper` |
| Pooling | `PgPool` intégré | Externe au choix via features `diesel-async` : `deadpool`, `bb8`, `mobc` ([README](https://github.com/diesel-rs/diesel/blob/master/diesel_async/README.md)) |

**Compromis pour `#46`** :
- **`sqlx`** : SQL natif idiomatique (requêtes analytiques AppSec complexes : agrégations SARIF, CTE, `JSONB`, `FOR UPDATE SKIP LOCKED`, `LISTEN`/`NOTIFY`), zéro dépendance C, `PgPool` et `migrate!()` intégrés, compatibilité directe avec `tower-sessions-sqlx-store`. En contrepartie, `query!` impose la discipline CI `cargo sqlx prepare --check --workspace` (`.sqlx/` commité dans git) pour préserver les builds air-gapped, et la transition `0.8` -> `0.9` induit un saut MSRV à `1.94`.
- **`diesel` + `diesel-async`** : typage fort à la compilation sans base active ni artefacts `.sqlx/` (seul `schema.rs` est versionné), excellent pour les CRUD structurés et les migrations de schéma sûres. En contrepartie, le DSL est plus rigide pour le SQL PostgreSQL avancé (`CTE`, `SKIP LOCKED`, fenêtres analytiques), la configuration TLS `rustls` et le pooling sont externalisés, et la branche courante impose Rust `1.88` / edition `2024`.

---

### 1.3 File de tâches asynchrone HA (scans, ingestion, webhooks, exports)

#### Options PostgreSQL-only (zéro composant stateful additionnel)

| Option | Version / Licence | Dépendance DB / MSRV | Mécanisme & maturité |
| --- | --- | --- | --- |
| **Worker PG custom léger** ([`SELECT ... FOR UPDATE SKIP LOCKED`](https://www.postgresql.org/docs/15/sql-select.html) + `LISTEN`/`NOTIFY`) | Interne (Apache-2.0) | Suit exactement la stack DB choisie (`sqlx` ou `diesel`) | Primitives natives PostgreSQL documentées spécifiquement pour les files multi-consommateurs sans contention de verrous ([doc PG](https://www.postgresql.org/docs/15/sql-select.html)) ; contrôle total sur retry/backoff, lease timeout (visibilité), dead-letter, idempotence et schéma applicatif (~200–400 LOC) |
| [`apalis`](https://crates.io/crates/apalis) + [`apalis-postgres`](https://crates.io/crates/apalis-postgres) | `1.4.0` (`MIT OR Apache-2.0`) + `1.2.0` (`MIT` via [`LICENSE`](https://github.com/apalis-dev/apalis-postgres/blob/main/LICENSE), affiché `non-standard` sur crates.io car `license-file`) | `sqlx ^0.9`, **edition 2024** ([`Cargo.toml`](https://github.com/apalis-dev/apalis-postgres/blob/main/Cargo.toml)) -> MSRV `1.94` | Très actif (2026-11/12), middlewares `tower` (retry, timeout, rate-limit, OpenTelemetry/Prometheus), migrations SQL intégrées. Couplage fort à `sqlx 0.9` et schéma propre `apalis` |
| [`pgmq`](https://crates.io/crates/pgmq) | `0.33.7` stable / `0.34.0-alpha.7` ; licence `PostgreSQL` | `0.33.7` : `sqlx ^0.8` (2021) ; `0.34-alpha` : MSRV `1.94.0` | File de messages inspirée d'AWS SQS (visibility timeout, FIFO, archivage). **Point clé** : supporte désormais une **installation pure SQL versionnée sans extension C** via la feature `install-sql-embedded` (zéro appel réseau, air-gapped compatible ; [`pgmq-rs/README.md`](https://github.com/pgmq/pgmq/blob/main/pgmq-rs/README.md)). Ne fournit pas le framework de workers (retry/concurrence à écrire au-dessus) |
| [`sqlxmq`](https://crates.io/crates/sqlxmq) | `0.6.0` (2025-05) ; `MIT OR Apache-2.0` | `sqlx ^0.8`, edition 2018 | Léger (`SKIP LOCKED` + `LISTEN`/`NOTIFY`), mais faible cadence de maintenance (1 release entre fin 2023 et fin 2026, ~218k téléchargements totaux) |
| [`fang`](https://crates.io/crates/fang) | `0.11.0` (2026-07) ; `MIT` | `sqlx ^0.8` ou `diesel ^2.1`, MSRV `1.77` | Supporte tâches planifiées (`cron`) et workers async/sync, mais adoption modeste (~118k téléchargements totaux) et couplage à `typetag` |

#### Options avec broker externe (Redis / Valkey / NATS)

| Broker | Version & Licence | Empreinte K8s HA & Air-gapped |
| --- | --- | --- |
| **Redis 8+** ([`redis/redis`](https://github.com/redis/redis/blob/unstable/LICENSE.txt)) | Tri-licence **`RSALv2` / `SSPLv1` / `AGPLv3`** depuis Redis 8.0 (7.2 et antérieurs : `BSD-3-Clause`) | Licence non permissive (attention aux politiques entreprises/compliance). Requiert Sentinel ou Cluster + StatefulSet + PVC + politiques réseau dédiées |
| **Valkey** ([`valkey-io/valkey`](https://github.com/valkey-io/valkey)) | `9.2.2` (2026-12) ; **`BSD-3-Clause`** (Linux Foundation, drop-in Redis) | Permissif mais ajoute un second système stateful à opérer, monitorer, sauvegarder et patcher en air-gapped (ex. 8 CVE corrigées dans [`9.2.2`](https://github.com/valkey-io/valkey/releases/tag/9.2.2)) |
| **NATS JetStream** ([`nats-io/nats-server`](https://github.com/nats-io/nats-server)) | `v2.15.4` (2026-12) ; **`Apache-2.0`** (CNCF). Client Rust : [`async-nats 0.53.0`](https://crates.io/crates/async-nats) (`Apache-2.0`, MSRV `1.89.0`) | Binaire Go unique léger, clustering HA Raft intégré (3 nœuds), WorkQueue streams durables. Plus sobre que Kafka/RabbitMQ mais ajoute tout de même un StatefulSet 3 nœuds au chart Helm |

**Compromis pour `#46`** :
- Pour des volumes AppSec typiques (dizaines à milliers de jobs/minute : ingestion SARIF, recalculs de métriques, webhooks, exports, rétention), **PostgreSQL-only** (`SKIP LOCKED` custom ou `pgmq` SQL-embedded / `apalis-postgres`) élimine un second cluster stateful dans le chart Helm, garantit des **transactions atomiques** entre écriture métier et enqueue du job (pattern transactional outbox natif), et simplifie radicalement la maintenance air-gapped (une seule base à sauvegarder/restaurer).
- Un broker dédié (**NATS JetStream** ou **Valkey**) ne se justifie que si des besoins de streaming haute fréquence (> milliers d'événements/seconde), de fan-out pub/sub distribué massif ou d'isolation stricte du plan de charge DB apparaissent.

---

## 2. Frontend SPA & Packaging

### 2.1 Comparaison des frameworks SPA

| Critère | React + Vite + TS + Tailwind + TanStack | Svelte 5 + SvelteKit (mode SPA statique) | SolidJS 2 (+ Vite / SolidStart) |
| --- | --- | --- | --- |
| Versions & licences (npm, déc. 2026) | [`react 19.3.1`](https://www.npmjs.com/package/react) (`MIT`), [`vite 8.4.4`](https://www.npmjs.com/package/vite) (`MIT`, Rolldown+LightningCSS), [`tailwindcss 4.3.5`](https://www.npmjs.com/package/tailwindcss) (`MIT`), [`@tanstack/react-query 5.108.8`](https://www.npmjs.com/package/@tanstack/react-query) (`MIT`), [`@tanstack/react-router 1.171.0`](https://www.npmjs.com/package/@tanstack/react-router) (`MIT`), [`@tanstack/react-table 9.3.1`](https://www.npmjs.com/package/@tanstack/react-table) (`MIT`) | [`svelte 5.61.1`](https://www.npmjs.com/package/svelte) ([`MIT`](https://github.com/sveltejs/svelte/blob/main/LICENSE.md)), [`@sveltejs/kit 3.5.3`](https://www.npmjs.com/package/@sveltejs/kit) (`MIT`), [`@sveltejs/adapter-static 4.0.1`](https://www.npmjs.com/package/@sveltejs/adapter-static) (`MIT`), [`@tanstack/svelte-table 9.3.2`](https://www.npmjs.com/package/@tanstack/svelte-table) (`MIT`) | [`solid-js 2.0.5`](https://www.npmjs.com/package/solid-js) (`MIT`), [`@tanstack/solid-table 9.3.1`](https://www.npmjs.com/package/@tanstack/solid-table) (`MIT`). **Attention** : [`@solidjs/start 2.2.5`](https://www.npmjs.com/package/@solidjs/start) déclare encore `peerDependencies: solid-js ^1.9.15` (transition 1.x -> 2.x en cours) |
| Empreinte runtime & bundle initial ([`js-framework-benchmark`](https://github.com/krausest/js-framework-benchmark)) | Runtime Virtual DOM ([`react`](https://www.npmjs.com/package/react) + [`react-dom 19.3.1`](https://www.npmjs.com/package/react-dom)) nettement plus lourd au démarrage qu'une approche compilée, mais marginal face aux dépendances d'une console AppSec (tables, code viewer, graphiques) sur réseau d'entreprise / LAN | Compilé vers du DOM natif sans Virtual DOM ([`svelte`](https://svelte.dev/docs/svelte/overview)) : runtime minimal sur petites/moyennes applications | Compilé JSX vers DOM réel avec signaux fins sans Virtual DOM ([`solid-js`](https://www.npmjs.com/package/solid-js)) : empreinte runtime minimale |
| Tables denses & virtualisation | Première classe : `@tanstack/react-table 9.3.1` + [`@tanstack/react-virtual 3.15.3`](https://www.npmjs.com/package/@tanstack/react-virtual) (`MIT`), documentation et exemples les plus fournis | Très bon (`@tanstack/svelte-table 9.3.2`, `@tanstack/svelte-virtual`), moins d'exemples complexes clé en main | Bon (`@tanstack/solid-table 9.3.1`), communauté plus réduite ; vigilance sur la compatibilité `solid-js 2.0` |
| Primitives UI accessibles | [`radix-ui/primitives`](https://github.com/radix-ui/primitives) (`MIT`, ~19,8k ★) / écosystème shadcn/ui | [`huntabyte/bits-ui`](https://github.com/huntabyte/bits-ui) (`MIT`, ~3,7k ★) / shadcn-svelte | [`kobaltedev/kobalte`](https://github.com/kobaltedev/kobalte) (`MIT`, ~1,9k ★) |
| Code viewers / SARIF / Diffs | Cœurs agnostiques utilisables partout : [`codemirror 6.0.2`](https://www.npmjs.com/package/codemirror) (`MIT`), [`shiki 4.6.1`](https://www.npmjs.com/package/shiki) (`MIT`, moteur JS ou WASM bundlable offline), [`monaco-editor 0.58.0`](https://www.npmjs.com/package/monaco-editor) (`MIT`, lourd : ~80 Mo décompressé, workers locaux à configurer). Wrappers React les plus matures | Intégration directe par actions/attachements DOM Svelte (propre et légère avec CodeMirror 6 / Shiki) | Intégration DOM directe propre avec CodeMirror 6 / Shiki, moins de wrappers prêts à l'emploi |
| Courbe d'adoption / contributions OSS | Standard de facto pour contributeurs externes et consoles de sécurité/observabilité | Très apprécié des petites équipes, syntaxe concise, moins universel en contribution externe | Excellentes perfs runtime, vivier de contributeurs le plus restreint des trois |

**Exigence zéro CDN / offline-first (valable pour les 3 stacks)** :
- **Polices** : auto-hébergement via [`@fontsource/inter 5.3.2`](https://www.npmjs.com/package/@fontsource/inter) (`OFL-1.1`, fichiers `.woff2` importés en CSS et bundlés dans `dist/assets/` par Vite) — aucun appel à Google Fonts.
- **Icônes** : SVG inline tree-shakés au build (ex. [`lucide-react 1.94.0`](https://www.npmjs.com/package/lucide-react), licence `ISC`, ou variantes `lucide-svelte` / `lucide-solid`) — aucune police d'icônes distante.
- **CSS & CSP** : Tailwind CSS v4 génère une feuille CSS statique complète au build ; l'application fonctionne sous une Content-Security-Policy stricte (`default-src 'self'`, sans requête réseau externe).

### 2.2 Packaging & déploiement : image/binaire unique vs conteneur `nginx` séparé

| Dimension | Option A1 — Binaire unique (`rust-embed`) | Option A2 — Image OCI unique (`ServeDir`) | Option B — 2 conteneurs (API Rust + `nginx-unprivileged`) |
| --- | --- | --- | --- |
| Mécanisme | [`rust-embed 8.14.0`](https://crates.io/crates/rust-embed) (`MIT`, MSRV `1.80.0`) inclut `dist/` dans le binaire release (et lit le disque en dev) | Build multi-stage copiant `dist/` dans l'image OCI ; servi par [`tower-http::ServeDir`](https://github.com/tower-rs/tower-http/blob/master/tower-http/src/services/fs/serve_dir/mod.rs) (`fallback(ServeFile::new("index.html"))`, `precompressed_br`/`gzip`/`zstd`) | Image front dédiée basée sur [`nginx/docker-nginx-unprivileged`](https://github.com/nginx/docker-nginx-unprivileged) + image backend Rust |
| Déploiement air-gapped | **1 seul artefact** (binaire ou image OCI), 1 SBOM, 1 signature Cosign, fonctionne aussi hors conteneur (`ephor-server` autonome) | **1 seule image OCI** à mirorer/signer/scanner ; pas de recompilation Rust quand seul le JS/CSS change (couche Docker séparée) | **2 images OCI** à mirorer, signer, maintenir et scanner (CVE `nginx`/OS de base en plus) |
| Chart Helm & K8s HA | 1 `Deployment`, 1 `Service`, 1 règle `Ingress`, zéro souci de CORS ou de routage cross-origin | Identique à A1 (compatible `readOnlyRootFilesystem: true`, `runAsNonRoot: true`, image `distroless`/`scratch`) | 2 `Deployments`, 2 `Services`, routage par chemin (`/api` vs `/`) dans l'`Ingress` ou proxy `nginx` ; impose gestion fine des en-têtes `X-Forwarded-*` et `SameSite` |
| Scaling & cycle de vie | API et SPA couplés (rebuild binaire pour un hotfix UI ; taille binaire +quelques Mo) | API et SPA dans la même release OCI (hotfix UI = rebuild couche front uniquement, rapide) | Scaling indépendant, hotfix UI sans redéployer l'API, cache HTTP / Brotli / headers statiques standards côté `nginx` |

---

## 3. Authentification SSO en Rust (OIDC + SAML 2.0) & Sessions HA

### 3.1 OpenID Connect (OIDC) : crate `openidconnect`

- **Crate de référence** : [`openidconnect`](https://crates.io/crates/openidconnect) (`MIT`, dépôt [`ramosbugs/openidconnect-rs`](https://github.com/ramosbugs/openidconnect-rs)).
  - Dernière stable : `4.1.0` (2026-10-31, MSRV **`1.88`**, `oauth2 ^5.0.0`, [`Cargo.toml`](https://github.com/ramosbugs/openidconnect-rs/blob/main/Cargo.toml)).
  - Branche compatible Rust `1.82` : `4.0.1` (2025-07-06, MSRV **`1.65`** ; la politique MSRV documentée dans le [README](https://github.com/ramosbugs/openidconnect-rs/blob/main/README.md) garantit 6 mois de rétrocompatibilité Rust et ne monte le MSRV que sur version mineure).
- **Fonctionnalités vérifiées** ([README](https://github.com/ramosbugs/openidconnect-rs/blob/main/README.md)) :
  - Flux Authorization Code + **PKCE (`S256`)** via `oauth2 5.0`.
  - **OIDC Discovery** (`CoreProviderMetadata::discover_async`), UserInfo, RP-Initiated Logout, Token Introspection (RFC 7662), Revocation (RFC 7009), Device Grant (RFC 8628).
  - Vérification de signature ID Token : **RSA, HMAC, ECDSA (P-256 / P-384), EdDSA (Ed25519)**, validation `nonce`, `iss`, `aud`, `exp`.
  - **Limitations documentées** : pas de vérification automatique du claim `azp`, pas d'ECDSA `P-521`, pas de JWE (ID tokens chiffrés).
- **Point critique — Rotation des clés JWKS & caching** : `openidconnect` **ne gère pas de cache ni de rafraîchissement automatique du document Discovery / JWKS** ([issue `#25`](https://github.com/ramosbugs/openidconnect-rs/issues/25)). Le serveur Ephor doit donc implémenter son propre cache en mémoire (respectant `Cache-Control` / TTL borné) et déclencher un re-fetch **rate-limité** des métadonnées/JWKS lorsqu'un ID token présente un `kid` inconnu (rotation de clés côté Entra ID, Okta, Keycloak, Ping, etc.).
- **Air-gapped / PKI interne** : `openidconnect` accepte un client HTTP `reqwest` (`rustls-tls` par défaut) injecté par l'application, ce qui permet d'ajouter facilement des **autorités de certification privées (CA entreprise)** et de bloquer les redirections/SSRF vers des réseaux internes non autorisés.

### 3.2 SAML 2.0 en Rust — Audit factuel sans concession

Le parsing XML + XMLDSig + Canonicalization (C14N) est historiquement l'une des surfaces d'attaque les plus critiques en authentification (attaques **XML Signature Wrapping / XSW**, **XXE**, déni de service XML, confusion de certificat/audience). Voici l'état réel et vérifié des options en décembre 2026 :

#### A. [`samael`](https://crates.io/crates/samael) (`njaremko/samael`, licence `MIT`) — Deux réalités très distinctes
1. **Version publiée sur crates.io (`0.0.22`, publiée le 2026-07-07)** :
   - Dépend par défaut de la feature `xmlsec`, qui lie des **bibliothèques C natives** (`libxml2`, `libxmlsec1`, `OpenSSL`, `bindgen`/`libclang`, `pkg-config`) avec un pin strict `libxml = "=0.3.3"` ([dépendances crates.io `0.0.22`](https://crates.io/api/v1/crates/samael/0.0.22/dependencies)).
   - **Problèmes de build air-gapped / statique** : incompatibilités connues sur Alpine/musl statique à cause de `bindgen`/`libclang` ([issue `#37`](https://github.com/njaremko/samael/issues/37)) et sensibilité aux versions système de `libxml2`/`xmlsec1` ([issue `#39`](https://github.com/njaremko/samael/issues/39)).
   - **Failles de validation vérifiées** : l'[issue `#106`](https://github.com/njaremko/samael/issues/106) (ouverte le 2026-11-29) a démontré que `0.0.22` acceptait une assertion bearer signée sans aucune `AudienceRestriction` ou contenant une `AudienceRestriction` excluant le SP dès lors qu'une autre l'incluait — permettant un détournement d'assertion cross-SP.
2. **Branche `master` en cours de refonte (`0.2.0`, commits actifs jusqu'au 2026-12-18, non publiée sur crates.io)** :
   - Réécriture complète en **100 % Rust pur**, zéro dépendance C, `#![forbid(unsafe_code)]`, Rust `edition = "2024"`, MSRV **`1.89`** ([`Cargo.toml`](https://github.com/njaremko/samael/blob/master/Cargo.toml), [`CHANGELOG.md`](https://github.com/njaremko/samael/blob/master/CHANGELOG.md), [`PR #107`](https://github.com/njaremko/samael/pull/107)).
   - Remplace `xmlsec1`/`libxml2` par un parseur unique `quick-xml` + DOM plat en arène, moteur C14N 1.0 / XMLDSig / XML-Enc en RustCrypto, limites strictes anti-DoS (nœuds, profondeur, taille XML, budget canonique 8 Mo), type `VerifiedAssertion`, correction de `#106`, tests différentiels contre `xmlsec1` et `xmllint` ([`README.md`](https://github.com/njaremko/samael/blob/master/README.md)).
   - **Réserves majeures** : **non publiée sur crates.io** à date, implémentation cryptographique XMLDSig/C14N toute neuve écrite « in-house », **aucun audit de sécurité externe indépendant**, et MSRV `1.89` / edition `2024`.

#### B. [`saml-rs`](https://crates.io/crates/saml-rs) (`salasebas/saml-rs`, `MIT`) + [`bergshamra`](https://crates.io/crates/bergshamra) (`BSD-2-Clause`)
- Dernière version : **`0.9.0`** (2026-12-16, MSRV **`1.89`**, edition `2021` ; également ré-exportée sous [`opensaml 0.9.0`](https://crates.io/crates/opensaml), tandis que [`samlify`](https://crates.io/crates/samlify) est déprécié).
- 100 % Rust pur, `#![forbid(unsafe_code)]`, délègue XMLDSig/XML-Enc/C14N à `bergshamra 0.12.3` (MSRV `1.89`, choix de backend RustCrypto ou AWS-LC/FIPS), fournit un exemple Axum, couverture XSW/XXE/replay documentée ([`SECURITY.md`](https://github.com/salasebas/saml-rs/blob/main/SECURITY.md)).
- **Réserves majeures** : crate très jeune (créé en juin 2026, ~108k téléchargements), changements cassants fréquents pré-`1.0`, et le projet avertit explicitement dans son propre [`README.md`](https://github.com/salasebas/saml-rs/blob/main/README.md) : ***« saml-rs forbids unsafe Rust and has had no external security audit. »***

#### C. Alternatives par pont SAML -> OIDC / Broker externe (Ephor ne parle qu'OIDC)

| Solution | Version & Licence | Posture SAML 2.0 & remarques vérifiées |
| --- | --- | --- |
| **Dex** ([`dexidp/dex`](https://github.com/dexidp/dex)) | [`v2.46.1`](https://github.com/dexidp/dex/releases/tag/v2.46.1) ; `Apache-2.0` (Go, CNCF) | **À ÉCARTER pour SAML** : la [documentation officielle du connecteur SAML Dex](https://dexidp.io/docs/connectors/saml/) affiche un avertissement explicite : *« The SAML connector is **unmaintained, likely vulnerable to authentication bypass vulnerabilities**, and is under consideration for deprecation ([#1884](https://github.com/dexidp/dex/discussions/1884)) »* (ne supporte ni `AuthnRequest` signées ni attributs chiffrés). |
| **Keycloak** ([`keycloak/keycloak`](https://github.com/keycloak/keycloak)) | [`26.8.3`](https://github.com/keycloak/keycloak/releases/tag/26.8.3) ; `Apache-2.0` (Java/Quarkus, CNCF Incubating) | Broker SAML 2.0 -> OIDC mature, audité et largement éprouvé en entreprise/air-gapped. Empreinte opérationnelle lourde (JVM, base dédiée) si embarqué par Ephor, mais très fréquemment **déjà présent chez les clients** (Ephor s'y connecte simplement en OIDC). |
| **Ory Polis** (ex-BoxyHQ SAML Jackson, [`ory/polis`](https://github.com/ory/polis)) | [`v26.2.0`](https://github.com/ory/polis/releases/tag/v26.2.0) (2026-03) ; `Apache-2.0` (TypeScript/Node.js) | Pont SAML 2.0 -> OIDC multi-tenant dédié avec stockage PostgreSQL. Ajoute un runtime Node.js à opérer/patcher ; activité de release ralentie en 2026 (dernier push 2026-07). |
| **IdP client en OIDC direct** | N/A | La majorité des IdP d'entreprise modernes (Entra ID, Okta, Keycloak, ADFS 2019+, PingFederate) exposent OIDC nativement ; SAML reste requis surtout sur des déploiements legacy ou des politiques IAM imposant SAML. |

**Compromis pour `#47`** :
- **Natif Rust SAML dès v1** : permet une expérience autonome sans broker externe, mais expose Ephor soit aux dépendances C et failles de `samael 0.0.22` (fortement déconseillé), soit à un jeune moteur pure-Rust non audité (`samael 0.2.0` dès publication ou `saml-rs 0.9.0`, tous deux en MSRV `1.89`).
- **OIDC natif (`openidconnect`) en priorité + SAML délégué à un broker externe (Keycloak / IdP existant) ou en Phase 2** : réduit drastiquement la surface critique XMLDSig/XSW d'Ephor en v1, le temps qu'une crate SAML pure-Rust (`samael 0.2.x` ou `saml-rs`) se stabilise et fasse l'objet d'audits communautaires/externes.

---

### 3.3 Gestion des sessions en Kubernetes HA : cookies opaques PostgreSQL vs JWT stateless

| Critère | Cookie opaque + store PostgreSQL ([`tower-sessions 0.15.0`](https://crates.io/crates/tower-sessions) + [`tower-sessions-sqlx-store`](https://crates.io/crates/tower-sessions-sqlx-store)) | JWT signé stateless (dans cookie `HttpOnly` ou header `Authorization`) |
| --- | --- | --- |
| Révocation immédiate (logout, changement de rôle RBAC, compromission, back-channel logout IdP) | **Instantanée** (`DELETE` d'une ligne en BDD, effet immédiat sur tous les pods K8s) | **Impossible** en stateless pur sans table/cache de révocation ou Access Token très court (~5 min) + Refresh Token stateful (ce qui réintroduit un état serveur) |
| Taille du cookie ([RFC 6265 §6.1](https://datatracker.ietf.org/doc/html/rfc6265) : minimum **4096 octets** par cookie) | **~32–43 octets** (identifiant aléatoire opaque ; les groupes/rôles restent côté PostgreSQL, encodés en MessagePack ; [`sqlx-store/README.md`](https://github.com/maxcountryman/tower-sessions-stores/blob/main/sqlx-store/README.md)) | Risque réel de dépassement des 4 Ko dès que les claims incluent des groupes AD/SAML/RBAC multi-projets ; surcoût bande passante sur chaque requête |
| Attributs de sécurité cookie ([OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)) | `tower-sessions` applique par défaut `HttpOnly=true`, `Secure=true`, `SameSite=Strict` ([`src/service.rs`](https://github.com/maxcountryman/tower-sessions/blob/main/src/service.rs)) et `#![forbid(unsafe_code)]`. **Piège SSO** : `SameSite=Strict` bloque le cookie au retour de redirection cross-site OIDC ; il faut `SameSite=Lax` (et, si SAML HTTP-POST cross-site est utilisé, ne pas dépendre d'un cookie `SameSite=Lax` sur le POST ACS — utiliser soit un cookie transitoire `SameSite=None; Secure`, soit une corrélation par `RelayState` côté BDD) | Jamais en `localStorage`/`sessionStorage` (exposé à XSS selon [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)) ; même contrainte `HttpOnly`/`Secure`/`SameSite` s'il est placé en cookie |
| Charge BDD & HA multi-réplicas | 1 lecture indexée par requête authentifiée (lazy loading : `tower-sessions` ne charge la session que sur les routes qui l'extraient). Optimisation possible via [`CachingSessionStore`](https://docs.rs/tower-sessions/latest/tower_sessions/struct.CachingSessionStore.html) + `MokaStore`, mais **attention en HA multi-pods** : un cache local introduit une fenêtre de délai sur la révocation entre réplicas. Purge des sessions expirées via `continuously_delete_expired` (à exécuter via leader/tâche périodique ou cron SQL pour éviter la concurrence inutile entre pods) | Zéro requête BDD pour la validation cryptographique (si pas de révocation/refresh stateful), mais vérifications RBAC fraîches souvent tout de même en BDD |
| Compatibilité versions `sqlx` | `tower-sessions-sqlx-store 0.16.0` requiert `sqlx ^0.9.0` ; `0.15.1` requiert `sqlx ^0.8.0` ([crates.io](https://crates.io/crates/tower-sessions-sqlx-store)) | Indépendant du driver BDD |

**Note d'architecture pour `#47`** : les **sessions navigateur SPA** (cookie opaque `HttpOnly` + protection CSRF sur mutations) sont distinctes de l'**authentification machine-à-machine CLI/CI** (`ephor` téléversant des résultats SARIF), qui s'appuie classiquement sur des **API tokens / PAT** hachés en PostgreSQL (révocables, scopés par projet) ou des JWT OIDC workload (ex. GitHub Actions / GitLab CI OIDC).

---

## 4. Synthèse des arbitrages à trancher en `#46` et `#47`

### Questions d'arbitrage pour `#46` (Backend Rust, PostgreSQL, Queue HA, MSRV, Packaging)
1. **Stratégie MSRV** : relever le MSRV du workspace (ex. `1.89` ou `1.94`), isoler `ephor-server` dans un workspace Cargo séparé, ou figer sur les branches Rust `1.82` (`axum 0.8.9`, `sqlx 0.8.6`, `utoipa 5.5.0`, `openidconnect 4.0.1`) ?
2. **Framework HTTP** : `axum` (aligné Tower/Tokio/`tower-sessions`/MSRV `1.80`) vs `actix-web` (perf thread-per-core, MSRV `1.89`, écosystème middleware séparé) ?
3. **Couche PostgreSQL** : `sqlx` (SQL natif, pur Rust, `.sqlx/` commité pour offline ou requêtes runtime) vs `diesel` + `diesel-async` (DSL compilé via `schema.rs` sans `.sqlx/`, edition 2024 / MSRV `1.88`) ?
4. **File de tâches HA** : PostgreSQL-only (`SELECT ... FOR UPDATE SKIP LOCKED` custom vs `pgmq` SQL-embedded vs `apalis-postgres`) vs ajout d'un broker externe (**NATS JetStream** `Apache-2.0` ou **Valkey** `BSD-3-Clause`) dans le chart Helm ?
5. **Packaging SPA** : image OCI unique (`ServeDir` ou `rust-embed`, 1 artefact air-gapped) vs 2 images (`nginx-unprivileged` + API Rust) ? Et pour Swagger UI : `utoipa-swagger-ui` avec feature `vendored` ou exposition seule d'`openapi.json` ?

### Questions d'arbitrage pour `#47` (Frontend SPA, SSO OIDC/SAML, Sessions HA)
1. **Framework SPA** : **React 19 + Vite 8 + Tailwind 4 + TanStack** (écosystème AppSec/tables/Radix maximal) vs **Svelte 5 + SvelteKit static** (bundle léger, simplicité) vs **SolidJS** (vigilance sur la transition `solid-js 2.0` / `@solidjs/start`) ?
2. **Stratégie SAML 2.0** :
   - OIDC natif (`openidconnect`) en v1 + SAML délégué à un broker externe mature (**Keycloak** ou IdP client exposant OIDC ; **ne pas utiliser le connecteur SAML de Dex**) ?
   - Ou SAML natif pure-Rust (`samael 0.2.0` après publication crates.io ou `saml-rs 0.9.0`), en assumant le MSRV `1.89` et l'absence d'audit de sécurité externe à ce stade (voire en le reléguant en Phase 2 / derrière un feature flag) ?
3. **Sessions HA** : cookies opaques PostgreSQL (`tower-sessions` + `PostgresStore`, révocation immédiate, `HttpOnly`/`Secure`/`SameSite=Lax`, sans cache local ou avec TTL très court assumé) vs JWT court + refresh token stateful ?
4. **Rotation JWKS & PKI air-gapped** : politique de cache/re-fetch rate-limité des JWKS sur `kid` inconnu + injection de CA TLS privées dans le client HTTP `openidconnect`.
