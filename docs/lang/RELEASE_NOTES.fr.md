## APFS Access 2.0.1

[English](../../RELEASE_NOTES.md) · [العربية](RELEASE_NOTES.ar.md) · [中文](RELEASE_NOTES.zh.md) · Français · [Русский](RELEASE_NOTES.ru.md) · [Español](RELEASE_NOTES.es.md)

APFS Access 2.0.1 parle six langues et est plus facile à utiliser, avec des corrections de bugs et des améliorations dans toute l’application.

### Téléchargement

La plupart des utilisateurs devraient télécharger :

- `APFS.Access.exe` (application portable en un seul fichier, prête à l’emploi)

Les utilisateurs avancés peuvent aussi télécharger :

- `APFSAccess-2.0.1-win-x64-click-run.zip` (version non empaquetée avec un script de démarrage et `README_RUN.txt`)
- `APFSAccess-2.0.1-sha256.txt` (sommes de contrôle SHA-256 pour la vérification)

**Vous venez de la version 2.0 ?** Cliquez sur **`Relancer pour mettre à jour`** (`Relaunch to update`) en bas à gauche quand ce bouton apparaît, ou lancez la recherche tout de suite avec **`Rechercher des mises à jour`** (`Check for updates`) dans le menu des paramètres. **Vous venez de la version 1.0.7 ou d’une version antérieure ?** Téléchargez `APFS.Access.exe` et démarrez-le ; il prend la place de l’ancienne version.

---

### Nouveautés de la version 2.0.1

- **Six langues :** la fenêtre, le menu de la zone de notification et les messages sont maintenant disponibles en anglais, arabe, chinois, français, russe et espagnol. APFS Access suit la langue de Windows. Pour en choisir une autre, cliquez sur le bouton en forme de roue dentée, puis sur **`Langue (Language)`**. En arabe, toute la fenêtre se lit de droite à gauche.

  ![La même fenêtre en arabe, chinois, français et russe, en clair et en sombre](https://raw.githubusercontent.com/wcwishson/APFS-Access-For-Windows/v2.0.1/docs/images/languages.png)

- **Plus facile à utiliser :** de courts conseils expliquent les boutons, les menus s’ouvrent comme vous vous y attendez, et `Fix` s’appelle maintenant **`Rétablir l’accès complet`** et n’apparaît que lorsqu’un volume en a besoin.
- **Corrections de bugs et petites améliorations** dans toute l’application, surtout pour les disques à plusieurs volumes.
- **Pour les scripts :** les commandes qui démontent un volume s’arrêtent maintenant tant que des fichiers y sont ouverts. Ajoutez `--force` pour continuer quand même.
