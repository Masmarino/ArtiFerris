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
