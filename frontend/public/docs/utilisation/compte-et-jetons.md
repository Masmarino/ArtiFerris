# Compte et jetons

Tout se règle dans **Mon compte** : le profil et le mot de passe, la sécurité, les jetons API.

## Double authentification

Elle est obligatoire. Dans l'onglet **Sécurité** :

- **Application d'authentification** : ajoutez-en une, ou retirez-la si vous gardez une clé d'accès.
- **Clés d'accès** : ajoutez-en plusieurs (un ordinateur, un téléphone, une clé de sécurité), supprimez celles que vous
  n'utilisez plus. La date de dernière utilisation de chacune s'affiche.

Chaque modification qui demande votre mot de passe vous déconnecte de tous vos appareils.

## Codes de secours

Dix codes vous sont remis avec votre premier facteur. Chacun remplace une fois votre application ou votre clé d'accès.
Quand il en reste peu, régénérez-en dix : les anciens cessent aussitôt de fonctionner. Ils disparaissent avec votre
dernier facteur.

## Jetons API

Les clients npm et Docker, et vos scripts, s'identifient avec un jeton API. Dans l'onglet **Jetons d'accès** :

1. Donnez au jeton un nom qui dit où il sert (« ordinateur portable », « CI »).
2. Choisissez les dépôts qu'il voit et ce qu'il peut faire (voir ci-dessous).
3. Copiez-le : il ne s'affiche qu'une fois.
4. Révoquez-le dès qu'il ne sert plus.

Un jeton dure 7 jours, ou 365 si vous donnez votre mot de passe en le créant. Un administrateur peut voir et révoquer
les jetons de tous.

### Portées

Un jeton ne fait que ce que ses portées permettent, **dans la limite de vos droits** : une portée n'en ajoute jamais.
Chacune s'écrit `domaine:niveau`, et `write` comprend `read`.

| Domaine | Ce qu'il ouvre |
| --- | --- |
| `packages` | Les paquets npm et les images Docker, par npm, par Docker et par l'API. |
| `repositories` | Les dépôts : réglages, visibilité, groupes et droits. |
| `scans` | Les vulnérabilités, et le lancement des analyses. |
| `organizations` | Les organisations, leurs membres et les utilisateurs. |
| `admin` | L'administration et le journal d'audit. Réservé aux administrateurs. |

Sans autre choix, un jeton reçoit `packages:write` : de quoi se servir de npm et de Docker. Pour une CI qui ne fait
qu'installer, `packages:read` suffit.

### Limiter un jeton à certains dépôts

Un jeton peut être limité à 50 dépôts au plus. L'API ne lui montre alors aucun autre dépôt, même public, et il ne peut
porter ni `organizations` ni `admin`. Pour lire à travers un groupe, ajoutez aussi les membres du groupe. Par npm et Docker,
il lit encore les dépôts publics, comme n'importe quel visiteur.

### Jetons d'avant les portées

Ils gardent leur accès à npm et à Docker, avec tous vos droits, et n'ouvrent pas l'API. Remplacez-les pour les restreindre.

## Sessions

**Se déconnecter partout** ferme toutes vos sessions et révoque vos jetons Docker et API, y compris celle en cours.
C'est aussi la seule façon de couper l'accès d'un compte qui se connecte par SSO, sans mot de passe à changer.
