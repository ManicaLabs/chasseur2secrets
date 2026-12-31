# chasseur.py

Repère les mots de passe, clés et jetons oubliés dans un dossier **avant** de l'ouvrir à un agent IA.
Python 3 seul, sans dépendance ni réseau.

```
python3 chasseur.py <dossier>
```

À lancer depuis un autre dossier que celui analysé : `secrets.json` et `rapport.html` sont écrits dans le dossier courant.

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
