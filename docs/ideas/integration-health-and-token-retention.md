# Santé des intégrations et rétention des jetons API

## Problème

Les connexions GitHub, GitLab, OIDC et LDAP ne sont testées qu’à la demande. Les administrateurs n’ont donc pas d’alerte proactive lorsqu’une intégration cesse de fonctionner. En parallèle, les jetons révoqués restent mêlés aux jetons courants et encombrent leur liste.

## Direction recommandée

Ajouter un suivi périodique de la santé des intégrations et une politique distincte de rétention des jetons révoqués.

Pour GitHub, GitLab, OIDC et LDAP, contrôler les connexions activées toutes les 5 minutes. Un échec rend l’état dégradé; deux échecs consécutifs le rendent défaillant. Après ce seuil, espacer les contrôles à 15 minutes, puis à 60 minutes maximum. Revenir à la cadence de 5 minutes après un succès ou une modification de configuration. Persister les résultats dans PostgreSQL afin que les réplicas partagent le même état.

Pour les webhooks sortants, s’appuyer sur les livraisons réelles et ne pas envoyer de `webhook.test` automatiquement. Avant toute tentative, l’état est inconnu; après 7 jours sans tentative, il est périmé. Une livraison en dead-letter rend l’état dégradé; deux dead-letters consécutives le rendent défaillant.

Afficher l’état et les dates du dernier contrôle et du dernier succès par connexion dans l’interface. Exporter dans Prometheus un gauge numérique 0/1, le nombre de connexions par état et le timestamp de dernière réussite, agrégés par fournisseur, sans URL ni identifiant de connexion comme labels. Le gauge vaut `1` si toutes les connexions activées sont saines ou dégradées après un seul échec; il vaut `0` si l’une est inconnue, en échec ou périmée. Le timestamp agrégé correspond au succès le plus ancien; il vaut `0` si une connexion n’a jamais réussi.

Dans la gestion des jetons, exclure par défaut les jetons révoqués (`revoked_at IS NOT NULL`) et proposer un filtre « Révoqués ». Purger la ligne du jeton 90 jours après sa révocation, en ajoutant ce délai à la politique de rétention existante. Conserver les événements d’audit sous leur politique actuelle; la purge du jeton ne supprime donc pas immédiatement les métadonnées présentes dans l’audit.

## Hypothèses à valider

- [ ] Les contrôles actifs toutes les 5 minutes sont compatibles avec les limites d’API des fournisseurs; les répartir avec jitter et concurrence bornée.
- [ ] Les contrôles réutilisent la logique de vérification existante sans générer un événement d’audit manuel à chaque passage.
- [ ] L’état de santé est visible aux rôles qui peuvent déjà consulter les intégrations.
- [ ] Un gauge agrégé par fournisseur suffit pour Prometheus; le détail d’une connexion en cause reste disponible dans l’interface.
- [ ] La rétention de 90 jours s’applique à partir de `revoked_at`; les événements d’audit suivent toujours leur propre durée de rétention (365 jours par défaut).
- [ ] Un état actif non défaillant dont le dernier contrôle date de plus de 3 heures devient périmé (trois fois le backoff maximal); un échec confirmé reste affiché comme tel.

## Périmètre MVP

- Vérification périodique de GitHub, GitLab, OIDC et LDAP, avec compteur d’échecs consécutifs et backoff.
- Suivi passif des résultats de livraison des webhooks et états « inconnu », « périmé », « dégradé » ou « défaillant ».
- État par connexion dans l’interface et métriques Prometheus agrégées par fournisseur.
- Masquage par défaut des jetons révoqués, filtre d’historique et purge après 90 jours.
- Conservation des événements d’audit selon la politique existante.

## Hors périmètre

- Envoi périodique de messages synthétiques aux webhooks.
- Labels Prometheus par connexion, URL ou secret.
- Suppression des événements d’audit associés lors de la purge d’un jeton.

## Décisions d’implémentation

- L’état Prometheus est `0` si une connexion activée est inconnue, en échec ou périmée; une première défaillance reste `1` et apparaît dans le compteur par statut.
- Un état actif non défaillant dont le dernier contrôle date de plus de 3 heures est périmé; un échec déjà confirmé reste « en échec ».
