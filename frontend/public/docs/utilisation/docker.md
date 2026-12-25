# Registre Docker

ArtiFerris est un registre Docker/OCI : `docker`, `podman` et les outils qui parlent ce protocole s'en servent
directement.

## Se connecter

Le mot de passe est un jeton API (voir [Compte et jetons](/docs/utilisation/compte-et-jetons)) :

```sh
echo <votre-jeton> | docker login acme.artiferris.example -u <votre-nom-utilisateur> --password-stdin
```

## Pousser et tirer

```sh
docker tag mon-image:1.0 acme.artiferris.example/images/mon-image:1.0
docker push acme.artiferris.example/images/mon-image:1.0
docker pull acme.artiferris.example/images/mon-image:1.0
```

Pour un dépôt personnel, l'image vit sous `u/<utilisateur>/<dépôt>/`. La page **Utilisation** du dépôt donne les
commandes exactes.

## Scan des images

Chaque push d'une étiquette met un scan [Trivy](https://github.com/aquasecurity/trivy) de l'image en file d'attente. Son
état s'affiche sur la page de l'image, à côté de l'étiquette :

| État | Ce que cela veut dire |
|---|---|
| Non analysé | Aucun scan n'a été demandé pour cette image. |
| En attente | Le scan est dans la file. |
| Analyse en cours | Trivy lit l'image. |
| Nombre de vulnérabilités par criticité | Le dernier scan a réussi. |
| Échec de l'analyse | Le scan n'a pas abouti ; la raison est indiquée. |
| Non analysable | L'artefact n'est pas une image Linux : chart Helm, signature, image Windows. |

Pendant un nouveau scan, ou après un échec, le dernier résultat reste affiché avec sa date. Vous pouvez relancer un scan
à la main si vous avez le droit d'écrire dans le dépôt.

Les images étiquetées, ou téléchargées depuis moins de 30 jours, sont réanalysées régulièrement (toutes les 24 heures par
défaut). Une vulnérabilité absente des scans précédents porte la mention **Nouvelle** pendant 14 jours. Les images des
dépôts proxy ne sont pas réanalysées automatiquement.

## Taille et nettoyage

La page d'une image donne la taille de chaque étiquette (sauf pour un index multi-architecture). Les envois abandonnés
sont nettoyés toutes les heures, et les couches que plus rien ne référence après 48 heures.

> **Note** : les jetons d'accès que Docker obtient après `docker login` durent 2 minutes ; le client les renouvelle
> seul.
