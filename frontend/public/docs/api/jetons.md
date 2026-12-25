# API avec un jeton

Un jeton API ouvre l'API de la console à un script, une CI ou un agent. Il se crée dans **Mon compte**, onglet
**Jetons d'accès**, avec les portées dont le programme a besoin (voir
[Compte et jetons](/docs/utilisation/compte-et-jetons)).

```bash
curl -H "Authorization: Bearer <votre-jeton>" https://artiferris.example/api/repositories
```

## Ce que demande chaque route

| Portée | Routes |
| --- | --- |
| `packages` | `/api/search`, `/api/repositories/{id}/packages…` |
| `repositories` | `/api/repositories…`, `/api/me/repository…` |
| `scans` | `…/audit`, `…/dependency-audit`, `…/scan` |
| `organizations` | `/api/organizations…`, `/api/users…` |
| `admin` | `/api/admin/…`, `/api/audit/events` |

Lire (`GET`) demande `read`, tout le reste demande `write`. `GET /api/me` accepte tout jeton qui a des portées, et dit à qui
il appartient.

## Suivre une analyse de vulnérabilités

`POST …/versions/{version}/dependency-audit` (npm) et `POST …/tags/{tag}/scan` (Docker) mettent l'analyse en file et répondent
`202`. Le `GET` de la même adresse donne ensuite son état :

```json
{
  "status": "scanning",
  "requested_at": "2026-12-25T10:00:00.000000Z",
  "started_at": "2026-12-25T10:00:02.000000Z",
  "finished_at": null,
  "failure_reason": null
}
```

| `status` | Sens |
| --- | --- |
| `not_scanned` | Aucune analyse n'a été demandée. |
| `pending` | L'analyse attend son tour. |
| `scanning` | L'analyse est en cours depuis `started_at`. |
| `scanned` | La dernière analyse a réussi. |
| `failed` | Elle a échoué ; `failure_reason` dit pourquoi. |

Le dernier résultat réussi accompagne l'état : `scanned_at`, puis `findings` (npm) ou `vulnerabilities` et
`database_updated_at` (Docker). **Sans résultat, ces champs sont absents** : ne lisez jamais leur absence comme « aucune
vulnérabilité ». Avec un autre état que `scanned`, le résultat est celui d'une analyse précédente. `discovered_at` date une
vulnérabilité apparue après la première analyse.

`failure_reason` vaut `unsupported`, `timed_out`, `database_unavailable`, `registry_unavailable`, `interrupted`,
`artifact_unavailable` ou `scanner_error`. Redemander une analyse moins de 30 secondes après la précédente répond `429`.

## Ce qu'un jeton ne peut jamais faire

Ces actions demandent une session, quelles que soient les portées :

- créer, lister ou révoquer des jetons ;
- changer un mot de passe ou un second facteur, le sien ou celui d'un autre, ou renvoyer une invitation ;
- nommer ou inviter un administrateur ;
- modifier le SMTP ou le fournisseur d'identité, ou importer une configuration.

## Refus

Le champ `code` ne change pas d'une version à l'autre ; le texte de `error` peut changer.

| Statut | `code` | Sens |
| --- | --- | --- |
| `401` | | Le jeton est inconnu, expiré ou révoqué. |
| `403` | `insufficient_scope` | Il manque une portée, nommée dans `error`. Aussi pour un jeton d'avant les portées. |
| `403` | `session_required` | L'action est réservée à une session. |
| `403` | `token_limited_to_repositories` | La route dépasse les dépôts auxquels le jeton est limité. |
| `404` | | Le dépôt n'existe pas, ou le jeton ne le voit pas. |

Un `403` sans l'un de ces codes vient de vos propres droits.
