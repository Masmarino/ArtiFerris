# Changelog

Toutes les évolutions notables d'ArtiFerris. Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et les
versions suivent [SemVer](https://semver.org/lang/fr/). Chaque section sert de texte à la release GitHub du même numéro : voir
« Publier une version » plus bas.

## [Non publié]

### Ajouté

- **Jetons API à portées, acceptés par l'API REST** (#231). Chaque jeton porte des portées `domaine:niveau` (`packages`,
  `repositories`, `scans`, `organizations`, `admin` ; `read` ou `write`) et peut être limité à certains dépôts. Elles valent
  aussi pour npm et Docker : un jeton `packages:read` ne peut ni publier, ni supprimer, ni pousser une image. Un refus porte
  un code stable (`insufficient_scope`, `session_required`, `token_limited_to_repositories`). Gérer les jetons, les mots de
  passe et les seconds facteurs, ou nommer un administrateur, reste réservé à une session.
  - Les jetons existants gardent leur accès à npm et à Docker et n'ouvrent pas l'API REST. `POST /api/tokens` sans `scopes`
    crée un jeton `packages:write`.
  - Un jeton API inconnu, expiré, révoqué ou sans portée est désormais refusé par les routes publiques de l'API, au lieu
    d'être ignoré.
  - **Retour à une version antérieure** : elle ignore les portées, et un jeton restreint y retrouve tous les droits de son
    propriétaire sur npm et Docker. Révoquez d'abord les jetons restreints.
- **`npm publish --provenance` et `--provenance-file`** (#232), jusqu'ici refusés avec une erreur 400. L'attestation Sigstore
  est conservée avec la version et servie aux clients npm (`dist.attestations`). ArtiFerris contrôle qu'elle porte sur ce
  paquet, cette version et ce tarball, mais ne vérifie pas encore sa signature : la page du paquet affiche « Provenance non
  vérifiée ». Une attestation inutilisable ou toute autre pièce jointe fait refuser la publication.
  - **En cas de retour à une version antérieure**, les attestations restent en base mais ne sont plus servies.
- **États d'analyse et réanalyse périodique** (#233). Chaque version npm et chaque image Docker porte un état : non analysé,
  en attente, en cours, analysé ou en échec, avec la date et la raison. L'application et l'API le montrent, et un échec ne se
  lit plus comme « 0 vulnérabilité ». Le dernier résultat reste lisible pendant une nouvelle analyse.
  - Les analyses passent par une file en base, partagée entre les instances : pas de doublon, deux analyses npm et deux scans
    d'images à la fois par instance. Une analyse interrompue par un arrêt est reprise une fois, puis passe en échec.
  - Les versions et images étiquetées, ou téléchargées depuis moins de 30 jours, sont réanalysées toutes les 24 heures, les
    plus anciennes d'abord. Un super-administrateur règle l'intervalle, ou le met à 0 pour désactiver, dans les paramètres
    système. Les artefacts des dépôts proxy ne sont pas concernés.
  - Une vulnérabilité absente des analyses précédentes porte la mention « Nouvelle » pendant 14 jours.

### Modifié

- **API des analyses** (#233). `POST …/dependency-audit` et `POST …/scan` répondent tout de suite `202` avec l'état de
  l'analyse, au lieu d'attendre le résultat. Les `GET` correspondants répondent toujours par un objet, avec `status` ; les
  champs du résultat n'y sont que s'il existe (auparavant : `null` sans analyse). `vulnerability_summary` vaut `null` tant
  qu'aucune analyse n'a réussi, au lieu de quatre zéros. Seuls les cinq derniers résultats de chaque artefact sont conservés.
- **Nouvelle apparence de l'application** avec Gabarit 5.1 (au lieu de 2.2) : un fond en dégradé sous toute la fenêtre, des
  surfaces plates à trait fin, et plus de cadre graphite autour de l'en-tête et du menu. Le logo a désormais une version pour
  le fond clair et une pour le fond sombre. L'apparence du site public ne change pas.
- **Dépendances à jour** (#229) : Rust 1.100.1 et toutes les crates, dont `webauthn-rs` 0.6 et `jsonwebtoken` 12 ; les
  passkeys déjà enregistrées restent valables. Angular 22.3, Storybook 11, Vitest 5.1, Vite 8.4 et jsdom 31. TypeScript reste
  en 6.0, la seule version qu'Angular 22 accepte.
- **Images** : Alpine 3.25, Node 26.15.1, Go 1.27.5, PostgreSQL 18.7 et **Trivy 0.77.0**. L'image du site garde Alpine 3.24
  pour nginx, qui n'a pas encore de version 3.25. PostgreSQL 19 demande une migration des données : il n'est pas concerné.
- **`chrono`, qui n'est plus maintenu (RUSTSEC-2026-0543), laisse la place à `time`** (#249) dans tout le code. Les dates de
  l'API, des exports et de la base ne changent pas. `chrono` reste une dépendance indirecte, par `openidconnect` et `oauth2`.

### Corrigé

- L'application installée montre son crabe à la même taille quelle que soit l'icône que prend le système, 72 % de la largeur,
  comme FerrisGit : dans le Dock d'un Mac, il était plus grand que celui de FerrisGit. L'icône découpable du site suit.
- **Scans d'images simultanés** (#233) : plusieurs Trivy se disputaient le même cache, et la plupart échouaient sans que
  rien ne le montre. Les images privées sont désormais lues avec un accès interne, en lecture seule et limité au dépôt
  analysé.

### Sécurité

- **DOMPurify 3.5.2**, qui nettoie le HTML affiché par l'application : les versions jusqu'à 3.4.18 laissaient passer des
  expressions de gabarit (GHSA-qm7q-q8h9-jg8q, GHSA-hrxw-jjj6-2g2j). `domutils`, `cross-spawn`, `css-what` et `minimatch`,
  utilisés par les outils de développement, sont corrigés aussi.

## [0.7.0] - 2026-10-23

### Ajouté

- **Base PostgreSQL externe dans le chart Helm** (version 0.2.0 du chart) : `postgres.enabled=false` retire la base embarquée
  (volume, déploiement, service, NetworkPolicy et mot de passe). `DATABASE_URL` vient alors d'un Secret existant
  (`externalDatabase.existingSecret` / `existingSecretKey`, par exemple le Secret `<cluster>-app` de CloudNativePG, clé `uri`)
  ou de `externalDatabase.url`. L'utilisateur et le nom de la base embarquée deviennent `postgres.user` et `postgres.database`.
  Sans changement de valeurs, le rendu du chart est identique. Côté pipeline, la variable `ARTIFERRIS_DATABASE_SECRET`
  (et `ARTIFERRIS_DATABASE_SECRET_KEY`, `uri` par défaut) garde la base externe d'un déploiement à l'autre.

### Modifié

- **Dépendances à jour** : Rust 1.99.1, toutes les crates dans leurs dernières versions compatibles ; Angular 22.2, Storybook
  10.6 et Vitest 5 pour l'application et le site ; Gabarit 2.2.1 pour le site, comme l'application. Images de base re-épinglées
  (node 26.12.1, golang 1.27.3, alpine 3.24.3, postgres 18.6).
- **Trivy 0.76.1**, toujours compilé depuis ses sources. Cette version embarque elle-même les correctifs de
  `golang.org/x/net` qu'il fallait forcer jusqu'ici.

### Sécurité

- **ammonia 4.2.3** (puis 4.2.4), la bibliothèque qui nettoie le HTML des README affichés : la 4.2.0 échappait mal les
  fonctions `url("")` dans les attributs `style` (RUSTSEC-2021-0157).

## [0.6.2] - 2026-10-10

### Ajouté

- **Site public** sur `www.artiferris.pro` (`website/`), sur le modèle de celui de FerrisGit : accueil, produit, registres,
  installation, sécurité et feuille de route, dans les cinq langues, avec des captures tirées du Storybook de l'application,
  un schéma de l'architecture et une démonstration d'un groupe npm. Il se construit, s'analyse et se déploie avec les tags de
  version (release `artiferris-website`), à côté de l'application.
- **Application installable** : un manifeste web (nom, icônes, affichage `standalone`) et une icône Apple. Ajoutée à
  l'écran d'accueil d'un téléphone ou au Dock, elle porte son nom et son icône et s'ouvre dans sa propre fenêtre.
- **Site installable** de la même façon (`site.webmanifest`, servi en `application/manifest+json`).

### Modifié

- **Licence Apache 2.0** : ArtiFerris n'avait jusqu'ici aucune licence (tous droits réservés). Fichier `LICENSE` à la racine,
  champ `license` dans les six crates et dans le `package.json` du frontend.
- **Slugs `www` et `app` réservés** : une organisation ne peut plus les prendre (erreur `reserved_organization_slug`). Ces
  sous-domaines servent le site et l'application, et menaient déjà à l'organisation publique, jamais à une organisation de ce
  nom. Une organisation existante qui porterait l'un de ces slugs reste en base mais n'est joignable par aucun sous-domaine.

### Corrigé

- **Images Docker privées tirées par Kubernetes** : une lecture sans identifiants d'un dépôt privé répondait `404`, sans
  challenge. containerd, le runtime des nœuds, demande l'image directement et n'envoie son pull secret qu'après un `401` :
  il abandonnait, alors que `docker pull` passait (il s'authentifie d'avance). Une lecture anonyme d'un dépôt privé, d'un
  dépôt inexistant, d'un projet personnel inconnu ou d'une organisation inconnue répond désormais `401` avec un challenge
  `WWW-Authenticate` limité au dépôt demandé : la même réponse dans tous ces cas, qui ne révèle donc pas quels dépôts
  existent. Un appelant authentifié sans droits garde sa réponse (`404`).

### Sécurité

- **Trivy compilé depuis ses sources** dans l'image (v0.75.0, Go 1.27.2, `golang.org/x/net` 0.60.0) au lieu de la release
  publiée, toujours en retard sur les correctifs de Go et de `x/net`. Les vulnérabilités hautes et critiques du binaire
  (serveur HTTP/2, TLS, `net/http`, gRPC, `x/crypto`) sont corrigées, et les exclusions de `.trivyignore` et `.grype.yaml`
  supprimées. Les paquets Alpine sont à jour (zlib 1.3.2-r1).

## [0.6.1] - 2026-10-06

### Ajouté

- **Recherche rapide**, comme dans FerrisGit : ⌘K (Ctrl K sous Windows et Linux), `/` ou le bouton de la barre, centré
  sous la palette qu'il ouvre (Gabarit 2.2.1). Avant toute saisie, elle propose les dépôts ouverts récemment dans ce
  navigateur, les pages du menu et les actions (« Nouveau dépôt », « Nouveau projet », « Déconnexion ») ; la saisie les
  filtre aussitôt, sans tenir compte des accents, puis ajoute les dépôts, les utilisateurs et les paquets ou images
  trouvés. Ses pages sont celles du menu : l'administration n'apparaît qu'à qui le menu la montre (rien pour un membre,
  Utilisateurs et Réglages pour un administrateur d'organisation), « Inviter un utilisateur » qu'au super-administrateur.
- **Réinitialisation du mot de passe par un administrateur** (`POST /api/users/{id}/reset-password`) : le mot de passe
  est annulé, toutes les sessions du compte sont fermées et un lien valable une heure est envoyé par e-mail (page
  `/reset-password`) ; si l'e-mail ne peut pas partir, le lien revient à l'administrateur pour qu'il le transmette.
  Refusée pour son propre compte, pour un compte encore invité et dans une organisation dont le fournisseur d'identité
  (LDAP, OIDC) gère les mots de passe. Migration `0015_password_resets`.
- **Réinitialisation de la double authentification par un administrateur** (`DELETE /api/users/{id}/mfa`), pour qui a
  perdu tous ses facteurs : application, codes de secours et clés d'accès sont retirés, toutes les sessions fermées ; la
  personne en configure un nouveau à sa prochaine connexion.
- **Documentation** sous `/docs`, en français : démarrer, utilisation (dépôts, npm, Docker, compte et jetons,
  catalogue public), administration (installation, configuration, organisations et utilisateurs, mises à jour,
  référencement) et API publique. Le lecteur vient de Gabarit (`@masmarino/gabarit/docs`) : recherche, sommaire, plan de
  la page. Sans session, elle s'affiche sous la barre des pages publiques ; avec une session, dans l'application (menu
  du compte). Elle se charge à la demande : `marked` et DOMPurify restent hors du bundle initial. Le serveur répond
  `404` à une page `.md` absente plutôt que l'application.
- **Limite des lectures anonymes npm et Docker** (#38) : par client (IPv4, /64 IPv6) et par minute, 1 200 par défaut
  (`ANONYMOUS_REGISTRY_READS_PER_MINUTE`, `0` pour supprimer la limite ; réponse `429` avec `Retry-After`, au format du
  registre pour Docker). Une requête avec un jeton n'est jamais comptée.
- **Compteurs partagés entre réplicas** pour tout le trafic anonyme (pages et API publiques, registres) : synchronisés
  par Postgres toutes les deux secondes, sans adresse en base (hachage à clé). Si la base ne répond pas, chaque réplica
  limite seul. Migration `0013_rate_limit_counters` (table non journalisée).

### Modifié

- **Pages alignées sur celles de FerrisGit** : compte, liste et fiche des utilisateurs, invitation (le lien d'activation
  s'affiche quand l'e-mail n'a pas pu partir), tableau de bord, santé et page introuvable reprennent sa structure et ses
  libellés. Le menu « Administration » regroupe, pour un super-administrateur, Tableau de bord, Utilisateurs,
  Organisations, Santé et Export ; pour un administrateur d'organisation, Utilisateurs puis Réglages de son organisation.
- **Le design de la famille Ferris vient désormais de Gabarit 2.0** : palette, IBM Plex (servie depuis le paquet), cadre
  graphite du shell, page de connexion. Le thème local (`styles/_theme.scss`), sa correspondance avec les jetons de
  Gabarit et les retouches du shell disparaissent ; seules restent les règles propres à ArtiFerris (barre publique,
  fond animé de connexion, panneau clair). Quelques teintes changent à peine : chaque texte atteint 7:1 sur la page et
  sur un panneau, d'où un texte secondaire plus clair en thème sombre et un bouton de danger un peu plus foncé.
- Les deux champs de recherche des pages publiques (barre du haut et catalogue) sont ceux de FerrisGit : le champ de
  Gabarit avec sa loupe, sans bouton « Rechercher » (Entrée lance la recherche, la saisie aussi après un court délai).
  Les suggestions restent annoncées comme une liste (combobox ARIA).
- La limite des pages et de l'API publiques passe d'une fenêtre glissante par horodatage à une fenêtre glissante par
  compteurs : même débit moyen, sans conserver chaque requête en mémoire. Les connexions échouées gardent leur limite par
  processus.
- **Nouvelle apparence**, commune à la famille Ferris (celle de FerrisGit et de son site) : IBM Plex, actions à l'encre,
  filets, coins de 2 à 6 px ; un cadre graphite autour des pages, avec la version claire du logo ; le chemin de la page
  avant son titre dans la barre (« Administration / Export ») ; les pages de connexion, d'inscription et d'activation sur
  un graphe de commits animé, qui s'arrête si le système demande moins de mouvement ; les pages publiques (catalogue,
  dépôt, paquet) sous la même barre graphite. Gabarit 1.3.0.
- **Pages de connexion, d'inscription et d'activation reprises du kit d'authentification de Gabarit** (1.4.0), comme
  FerrisGit : chaque erreur sous son champ ou dans une alerte, le focus là où il faut agir, la double authentification
  en étapes (clé d'accès recommandée, ou application et ses codes de secours), dans les cinq langues. L'invité choisit
  toujours son nom d'utilisateur à l'activation ; la connexion LDAP et OIDC, les avis (sessions fermées, lien SSO
  invalide) et le lien vers les paquets publics sont conservés.
- **Paramètres de sécurité du compte repris de Gabarit** : application d'authentification, codes de secours et clés
  d'accès, avec la date de dernière utilisation de chaque clé (migration `0014_passkey_last_used`). Une modification qui
  ferme les sessions renvoie à la connexion.
- **Codes de secours comme dans FerrisGit** : ils accompagnent aussi une clé d'accès configurée seule à la première
  connexion, se régénèrent avec n'importe quel facteur et ne disparaissent qu'avec le dernier (supprimer l'application
  les garde tant qu'une clé d'accès reste).
- Le lien d'activation envoyé par e-mail porte le jeton dans son fragment (`/activate#token=…`) : aucun serveur ni
  journal d'accès ne le voit, et la page le retire de la barre d'adresse. Les liens `?token=` déjà envoyés restent
  valables.

### Corrigé

- Accessibilité (WCAG 2.2 AA, vérifiée avec axe-core en clair, en sombre et sur téléphone) : le texte des statuts et le
  bord des champs atteignent les contrastes requis ; les commandes, les blocs de code et les tableaux qui défilent de
  côté (README, instructions d'utilisation, jeton créé) sont atteignables au clavier.
- Le logo de la barre de navigation repliée s'affiche : `Logo.png` était une icône dont le navigateur retenait une image
  vide.

## [0.6.0] - 2026-10-01

### Changements incompatibles de l'API

- `POST /api/users` et `POST /api/organizations/{id}/users` n'acceptent plus `username` : l'administrateur ne saisit que l'adresse
  e-mail.
- `POST /api/auth/activate` exige désormais `username` : l'invité choisit son nom d'utilisateur en activant son compte.
- L'événement d'audit `UserInvited` enregistre `email` à la place de `username`. Les anciens événements gardent leur contenu et
  restent lisibles.

### Ajouté

- **Interface en cinq langues** (français, anglais, espagnol, italien, allemand) : langue du navigateur au premier passage,
  changement à chaud, choix enregistré sur le compte (`PUT /api/me/language`, `language` dans `GET /api/me`).
- **E-mails dans la langue du destinataire** (création de compte, changement de mot de passe, second facteur ajouté). Une
  invitation est écrite dans la langue de l'administrateur qui l'envoie.
- **Pages publiques et SEO dans la langue du lecteur** : titre, description, Open Graph et données structurées suivent
  `Accept-Language` (anglais par défaut, pour les robots) ; l'URL canonique reste la même dans toutes les langues.
- **Codes d'erreur stables** (`code`) dans les réponses de l'API ; l'interface les traduit au lieu de lire le texte du serveur.
- **Page publique par organisation** : un administrateur peut fermer les pages publiques de son organisation ou demander aux
  moteurs de recherche de les ignorer. Sur l'organisation publique, la fermeture vaut pour toute l'instance (super-administrateur
  uniquement).
- **Choix du nom d'utilisateur à l'activation** (#62) : le nom est validé et son unicité vérifiée, sans tenir compte de la casse,
  avant que l'invitation soit consommée, puis une seconde fois par la base. Si le nom est refusé, le lien d'invitation reste
  utilisable.

### Corrigé

- Les scans Trivy des images Docker échouaient pour tout dépôt hors de l'organisation publique (#132).
- Un format inconnu dans l'URL d'un paquet et `/@/dépôt` affichent la page « introuvable » au lieu d'une page blanche ou d'une
  erreur (#88).
- La liste des jetons d'API signale un échec de chargement (#88).
- Plusieurs tests instables (limite de corps, liste de 500 jetons, routes de l'application) ne dépendent plus de la charge de la
  machine (#126), et un workflow `Flaky tests` répète les suites sous charge.

### Modifié

- `@angular-devkit/build-angular`, inutilisé, est retiré : `npm audit` ne signale plus rien (#88).
- Commentaires et documentation resserrés (README FR et EN, Helm, `.env.example`, `docker-compose.yml`) ; aucun comportement ne
  change.

### Migrations

Deux migrations s'appliquent au démarrage, sans action manuelle : `0011_user_preferences` (table des préférences d'interface) et
`0012_public_page_controls` (deux colonnes dans `system_settings`, pages ouvertes et indexables comme avant). Voir « Mise à jour »
dans le README avant de mettre à niveau.

### Comptes invités et import de configuration

Un compte invité garde un nom provisoire `invite-<hex>` jusqu'à son activation ; les listes d'administration affichent alors son
adresse. Les comptes restaurés par l'import de configuration gardent leur nom, mais la page d'activation le leur redemande.

## [0.5.0] et versions antérieures

Pas de journal des changements avant la 0.6.0 : voir les [tags](https://github.com/Masmarino/ArtiFerris/tags) et l'historique des
commits.

## Publier une version

1. Passer la version des six `Cargo.toml` (et `Cargo.lock`) au nouveau numéro.
2. Ajouter en haut de ce fichier une section `## [X.Y.Z] - AAAA-MM-JJ`, au même format que ci-dessus.
3. Fusionner sur `main`, puis pousser le tag `vX.Y.Z` sur ce commit.

Le workflow CI/CD construit l'image, la publie, puis crée la release GitHub `vX.Y.Z` avec le texte de la section correspondante.
Si la section manque, le job de release échoue (l'image et le déploiement ne sont pas touchés) : ajoutez-la, puis relancez le job.

[0.7.0]: https://github.com/Masmarino/ArtiFerris/releases/tag/v0.7.0
[0.6.2]: https://github.com/Masmarino/ArtiFerris/releases/tag/v0.6.2
[0.6.1]: https://github.com/Masmarino/ArtiFerris/releases/tag/v0.6.1
[0.6.0]: https://github.com/Masmarino/ArtiFerris/releases/tag/v0.6.0
