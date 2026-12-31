---
name: chasseur-de-secrets
description: Repère les mots de passe, clés d'API, jetons et clés privées oubliés dans un dossier, sans réseau et sans afficher les secrets en entier. À utiliser avant d'ouvrir, partager ou publier un dossier (dossier client, sauvegarde, dépôt), ou quand on demande s'il contient des secrets.
---

# Chasseur de secrets

1. Lancer le script depuis un dossier temporaire, hors du dossier analysé, avec des chemins absolus
   (`<skill>` = le dossier de ce fichier) :

   ```bash
   sortie=$(mktemp -d) && cd "$sortie" && python3 <skill>/chasseur.py /chemin/absolu/du/dossier
   ```

2. Rapporter le résultat à partir de la sortie affichée : nombre par gravité, puis fichier, ligne et type.
   Donner le chemin de `rapport.html` (dans `$sortie`), lisible par un dirigeant.

Règles :

- **Ne pas ouvrir les fichiers signalés** pour « vérifier » : le secret entrerait dans la conversation.
- Ne rien modifier ni supprimer dans le dossier analysé sans demande explicite.
- « 0 secret » ne garantit rien : citer les fichiers non lus et les limites du `README.md`.
- Ce contrôle n'a d'intérêt que **avant** de donner le dossier à un agent. Si vous y avez déjà lu des secrets,
  le dire : ils sont à renouveler.
