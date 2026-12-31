# chasseur.py

Repère les mots de passe, clés et jetons oubliés dans un dossier **avant** de l'ouvrir à un agent IA.
Python 3 seul, sans dépendance ni réseau.

```
python3 chasseur.py <dossier> [--ci]
```

À lancer depuis un autre dossier que celui analysé : `secrets.json` et `rapport.html` sont écrits dans le dossier courant.

## Utiliser comme skill (Claude Code)

Le dépôt est lui-même le skill (`SKILL.md` + `chasseur.py`). Relisez le code avant de l'installer, puis :

```bash
git clone https://github.com/ManicaLabs/chasseur2secrets ~/.claude/skills/chasseur-de-secrets
```

Ensuite, dans Claude Code : « vérifie les secrets du dossier /chemin/du/dossier avant de l'ouvrir »,
ou `/chasseur-de-secrets /chemin/du/dossier`. Lancez-le depuis un autre dossier que celui à contrôler.

## Utiliser dans une CI

Avec `--ci`, le code de sortie vaut `1` dès qu'un secret est trouvé (quelle que soit sa gravité) et `0` sinon.
L'adresse ci-dessous vise un commit précis : la CI n'exécute pas une version que vous n'avez pas relue.

GitHub Actions (`.github/workflows/secrets.yml`) :

```yaml
name: secrets
on: [push, pull_request]
permissions:
  contents: read
jobs:
  chasseur:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Chercher des secrets
        run: |
          cd "$RUNNER_TEMP"
          curl -fsSLO https://raw.githubusercontent.com/ManicaLabs/chasseur2secrets/dbb35c0b623a35140f783f89b74bec302bae4d48/chasseur.py
          python3 chasseur.py "$GITHUB_WORKSPACE" --ci
```

GitLab CI (`.gitlab-ci.yml`) :

```yaml
secrets:
  image: python:3.12-slim
  script:
    - cd /tmp
    - python3 -c "import urllib.request as u; u.urlretrieve('https://raw.githubusercontent.com/ManicaLabs/chasseur2secrets/dbb35c0b623a35140f783f89b74bec302bae4d48/chasseur.py', 'chasseur.py')"
    - python3 chasseur.py "$CI_PROJECT_DIR" --ci
```

À savoir avant de brancher la CI :

- Le journal liste fichiers, lignes et les 4 premiers caractères de chaque secret. Sur un dépôt **public**, ce journal
  est public. Ne publiez pas `rapport.html` en artefact.
- Un secret déjà poussé est exposé : le renouveler, pas seulement le retirer.
- Il n'existe pas de liste d'exceptions : un faux positif fait échouer le job tant que la ligne n'est pas corrigée.
- Le téléchargement utilise le réseau ; l'analyse elle-même n'en fait aucun. Pour une CI hors ligne, copiez
  `chasseur.py` dans votre dépôt.

## Critères d'acceptation

- [x] il tourne avec Python seul
- [x] `secrets.json` est un JSON valide
- [x] aucun secret complet, ni à l'écran, ni dans les fichiers écrits
- [x] essayé sur un mini-dossier de test aux valeurs inventées
- [x] les échanges réseau sont contrôlés pendant le test : aucun appel réseau (`strace`, avec un témoin)

Vérification : `python3 test_chasseur.py` (le contrôle réseau demande Linux et `strace`).

## Limites

Seules des formes courantes sont reconnues : « aucun secret » ne garantit rien.
Non analysés : fichiers binaires (PDF, Office, archives), liens symboliques, `.git` (l'historique peut garder
d'anciens secrets), `node_modules`, `vendor`.
