# Contribuer à IDPS Pédagogique

Merci de votre intérêt pour ce projet ! Ce dépôt est une plateforme SOC / IDPS
pédagogique destinée à l'apprentissage et à la démonstration de compétences en
cybersécurité (détection d'intrusion, corrélation d'alertes, SOAR, ML appliqué).

## 1. Avant de contribuer

- Lisez le [`README.md`](README.md) pour comprendre l'architecture et le stack.
- Consultez `docs/ANALYSE_SECURITE_IDPS.md` pour les bonnes pratiques de sécurité appliquées.
- Ouvrez une **issue** avant toute grosse modification pour en discuter (nouvelle vue, nouvelle règle de corrélation, nouveau playbook SOAR, etc.).

## 2. Convention de commits

Ce projet utilise les [Conventional Commits](https://www.conventionalcommits.org/) :

```
<type>(<scope>): <description>
```

Exemples :
- `feat(frontend): ajouter la vue topologie réseau`
- `fix(api): gestion du double '?' dans les URLs avec paramètres de requête`
- `docs(readme): section anglais pour les recruteurs`
- `security(docker): restreindre l'API de blocage au loopback`

Types acceptés : `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `security`.

## 3. Workflow de contribution

1. Forkez le dépôt.
2. Créez une branche depuis `main` : `git checkout -b feat/ma-fonctionnalite`.
3. Apportez vos modifications et committez avec les conventions ci-dessus.
4. Poussez votre branche : `git push origin feat/ma-fonctionnalite`.
5. Ouvrez une Pull Request vers `main` avec une description claire.

Toute PR doit :
- Passer les tests (`pytest -q` côté backend, `npm test` côté frontend).
- Respecter le linter (`ruff check .` côté Python, `npm run lint` côté frontend).
- Ne committer aucun secret (`.env`, `.insforge/`, clés API, mots de passe).

## 4. Sécurité

Si vous découvrez une vulnérabilité, ne l'ouvrez pas en issue publique.
Suivez la procédure décrite dans [`SECURITY.md`](SECURITY.md).

## 5. Langue

Le code, les commentaires, les messages d'UI et la documentation sont en **français**.
Les messages de commit et les noms de branches peuvent être en français ou en anglais.

Merci pour votre contribution !
