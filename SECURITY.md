# Politique de sécurité

## Versions supportées

| Version | Supportée | Notes |
|---------|-----------|-------|
| main    | ✅ Oui    | Version de développement active |
| master  | ⚠️ Partiel | Dernière version stable archivée |

## Signaler une vulnérabilité

**Ne créez pas d'issue publique** pour signaler une vulnérabilité de sécurité.

Merci d'envoyer un e-mail détaillé à l'adresse suivante :

```
security@idps.local
```

Dans votre rapport, merci d'inclure :

- Une description claire de la vulnérabilité.
- Les étapes pour la reproduire (environnement, commandes, captures si pertinent).
- L'impact potentiel (élévation de privilèges, fuite de données, contournement d'authentification, etc.).
- Une proposition de correction si vous en avez une.

Nous accusons réception de tout rapport sous **48 heures** et vous tenons informé de l'avancement de la correction.

## Bonnes pratiques déjà appliquées dans ce projet

- Aucun secret n'est versionné : `.env`, `.env.local`, `.insforge/` sont dans `.gitignore`.
- Les clés API sont comparées en temps constant (`hmac.compare_digest`).
- Le rôle utilisateur est dérivé **côté serveur** (jamais par un en-tête client `X-User-Role`).
- Les mutations par cookie exigent un jeton CSRF double-submit.
- `is_blockable_ip()` refuse les IP loopback, link-local, multicast, broadcast et invalides avant tout blocage.
- Les artefacts ML exigent une signature HMAC valide.
- Les webhooks sont validés (liste blanche d'hôtes, HTTPS obligatoire en production).
- L'API de blocage des agents est protégée par `X-API-Key` et TLS.
- Les conteneurs tournent avec un utilisateur non-root (sauf l'agent IDPS qui nécessite `CAP_NET_RAW` / `CAP_NET_ADMIN` pour Scapy).
- Aucun port PostgreSQL/Redis n'est publié sur l'hôte.

## Récompenses

Ce projet est pédagogique et ne propose pas de programme de bug bounty rémunéré à ce stade. Votre nom sera ajouté aux remerciements du `README.md` avec votre accord.
