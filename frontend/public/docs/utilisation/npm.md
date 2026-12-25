# Registre npm

ArtiFerris parle le protocole du registre npm : `npm`, `pnpm` et `yarn` s'en servent comme de `registry.npmjs.org`.

## Configurer le client

Créez d'abord un jeton API (voir [Compte et jetons](/docs/utilisation/compte-et-jetons)), puis ajoutez à votre
`.npmrc` les lignes données par la page **Utilisation** du dépôt. Pour un dépôt d'organisation :

```ini
registry=https://acme.artiferris.example/npm/paquets/
//acme.artiferris.example/npm/paquets/:_authToken=<votre-jeton>
```

Pour lire seulement un dépôt public, la ligne `registry` suffit.

## Publier

```sh
npm publish
```

À chaque publication, ArtiFerris audite les dépendances du paquet. Un paquet a au plus 5 000 versions et 32 Mio de
manifestes.

### Avec une provenance

```sh
npm publish --provenance
```

Depuis GitHub Actions ou GitLab CI, npm joint à la version une provenance : une attestation Sigstore qui relie le paquet à
son dépôt source et à la pipeline qui l'a construit. `--provenance-file` envoie une attestation déjà produite. ArtiFerris la
conserve avec la version et la sert aux clients npm, qui peuvent la vérifier.

> **Attention** : ArtiFerris contrôle que l'attestation porte bien sur ce paquet, cette version et ce tarball, mais **ne
> vérifie pas sa signature**. La page du paquet affiche donc « Provenance non vérifiée ».

npm inscrit la provenance dans un journal **public** (Rekor), avec le nom du paquet, du dépôt source et de la pipeline. Il la
refuse donc pour un dépôt ArtiFerris privé. `--access public` lève ce refus : ne l'utilisez pas si ces noms doivent rester
privés.

## Installer

```sh
npm install mon-paquet
```

À travers un dépôt **groupe**, une seule adresse sert vos paquets hébergés et ceux d'un proxy devant
`registry.npmjs.org`.

## Étiquettes et dépublication

```sh
npm dist-tag add mon-paquet@2.1.0 beta
npm unpublish mon-paquet@2.0.0
```

> **Attention** : une version dépubliée ne peut pas être republiée. Publiez une nouvelle version.

## Auditer

`npm audit` fonctionne contre ArtiFerris. Les noms et versions des paquets audités partent vers `registry.npmjs.org` :
ne pointez pas `npm audit` sur ArtiFerris si ces noms ne doivent pas quitter votre réseau.

### Analyse des dépendances

Chaque publication met en file d'attente une analyse de l'arbre de dépendances de la version. Son état s'affiche sur la page
du paquet, à côté de la version : en attente, en cours, nombre de vulnérabilités par criticité, ou échec avec sa raison. Une
version jamais analysée porte la mention « Non analysé ».

Les versions étiquetées, ou téléchargées depuis moins de 30 jours, sont réanalysées régulièrement, toutes les 24 heures par
défaut. Une vulnérabilité absente des analyses précédentes porte la mention **Nouvelle** pendant 14 jours. Pendant une
nouvelle analyse, ou après un échec, le dernier résultat reste affiché avec sa date.

> **Note** : l'analyse envoie les noms et versions des dépendances à `registry.npmjs.org`.
