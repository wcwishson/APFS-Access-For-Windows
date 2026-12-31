# APFS Access pour Windows

Branchez un disque APFS formaté sur Mac à un PC Windows et ouvrez-le sous **Ce PC** dans l’Explorateur de fichiers. Sur les volumes de données pris en charge, vous pouvez copier des fichiers dans les deux sens, renommer des dossiers et enregistrer vos modifications directement sur le disque. Vous pouvez aussi effacer, redimensionner et vérifier des disques, ajouter des volumes et créer des instantanés, un peu comme avec Utilitaire de disque sur un Mac.

**[Télécharger APFS Access pour Windows](https://github.com/wcwishson/APFS-Access-For-Windows/releases/latest)** · Windows 10 ou 11 (64 bits) · Gratuit

[English](../../README.md) · [العربية](README.ar.md) · [中文](README.zh.md) · Français · [Русский](README.ru.md) · [Español](README.es.md)

![La fenêtre d’APFS Access : les disques connectés à gauche, le disque sélectionné et ses volumes à droite](../images/window.fr.png)

Choisissez **`APFS.Access.exe`** pour le lanceur en un seul fichier. Sauvegardez vos fichiers importants avant d’écrire sur un disque. Regardez d’abord la couleur d’état. Vert signifie que vous pouvez lire et écrire ; jaune signifie que vous pouvez seulement lire les fichiers du disque ou les copier ailleurs.

Vous utilisez plutôt un disque Windows sur un Mac ? Découvrez [NTFS Access for macOS](https://github.com/wcwishson/NTFS-Access-for-macOS).

## Démarrage rapide

1. Téléchargez **`APFS.Access.exe`** depuis la page de téléchargement ci-dessus.
2. Double-cliquez sur le fichier téléchargé.
3. Acceptez la demande d’autorisation administrateur de Windows pour qu’APFS Access puisse accéder aux disques connectés.
4. Si l’application vous le propose, laissez APFS Access installer WinFsp, le pilote gratuit qui affiche les disques dans Windows. Redémarrez ensuite Windows une fois.
5. Branchez votre disque APFS.
6. Ouvrez **Ce PC** et utilisez la lettre de votre disque APFS comme n’importe quel disque Windows.

À chaque démarrage, le lanceur vérifie les fichiers qu’il contient, répare automatiquement ce qui est incomplet, puis ouvre proprement la fenêtre principale et l’icône de la zone de notification.

## Ce que vous devriez voir

APFS Access vous offre une fenêtre principale claire et une icône d’accès rapide dans la zone de notification de Windows (près de l’horloge).

- **Les disques à gauche :** Tous les disques connectés avec leurs volumes, ainsi que les images disque que vous avez ouvertes. Cliquez sur le symbole d’éjection à côté d’un nom pour l’éjecter.
- **Les actions en haut :** **`Vérifier`**, **`Ajouter`**, **`Redimensionner`**, **`Effacer`**, **`Renommer`**, **`Taille du quota`**, **`Instantanés`**, **`Supprimer`**, **`Monter`** et **`Informations`** pour le disque ou le volume sélectionné. Les actions qui ne conviennent pas à votre sélection sont grisées ; placez le pointeur sur l’une d’elles pour savoir quoi sélectionner à la place. Les actions qui suppriment quelque chose sont en rouge et demandent toujours une confirmation.
- **Les détails à droite :** Une barre d’utilisation de l’espace et une carte pour chaque volume avec son état, sa lettre de lecteur, son espace libre et le bouton dont vous avez besoin ensuite : **`Ouvrir`**, **`Monter`** ou **`Rétablir l’accès complet`**.
- **Les couleurs d’état en un coup d’œil :**
  - **Vert :** Prêt pour la lecture et l’écriture normales.
  - **Jaune :** Lecture seule. Vous pouvez parcourir les fichiers du disque et les copier ailleurs.
  - **Orange :** Monté, avec un message d’état qui mérite peut-être votre attention.
  - **Bleu :** Copie en cours ou enregistrement des dernières modifications de fichiers.
  - **Rouge :** Une intervention est nécessaire, ou le montage n’a pas encore été possible. Cliquez sur **`Rétablir l’accès complet`** ou **`Actualiser`**.
  - **Gris :** Démarrage en cours, inactif ou en attente d’un disque APFS.
- **Images disque :** Cliquez sur **`Ouvrir une image chiffrée…`** pour ouvrir une image disque APFS protégée par un mot de passe.
- **Options de démarrage et d’apparence** (le bouton en forme de roue dentée) :
  - **`Démarrer avec Windows`** ouvre APFS Access automatiquement quand vous ouvrez votre session.
  - **`Démarrer réduit dans la zone de notification`** n’affiche que l’icône de la zone de notification quand APFS Access démarre avec Windows. Quand vous le démarrez vous-même, la fenêtre s’ouvre toujours.
  - **`Afficher les conseils`** active ou désactive les courtes explications sur les boutons et sous les champs de saisie.
  - **`Thème`** permet de choisir entre les modes Comme Windows, Clair et Sombre.
  - **`Langue (Language)`** permet de choisir entre l’anglais, l’arabe, le chinois, le français, le russe et l’espagnol. Au départ, l’application suit la langue de Windows.
  - **`Rechercher des mises à jour`** cherche tout de suite une version plus récente. APFS Access le fait aussi de lui-même une fois par semaine.
- **Mises à jour :** Quand une nouvelle version est prête, **`Relancer pour mettre à jour`** apparaît en bas à gauche de la fenêtre et dans le menu de la zone de notification. Aucune fenêtre ne surgit. Un seul clic éjecte vos disques en toute sécurité, installe la nouvelle version, la démarre et fait revenir vos disques.
- **Raccourcis de la zone de notification :** Quand vous fermez la fenêtre principale, APFS Access continue de fonctionner dans la zone de notification. Cliquez sur l’icône avec le bouton gauche pour rouvrir la fenêtre, ou avec le bouton droit pour éjecter des volumes, changer de thème, installer une mise à jour ou **`Quitter`**.

### Dans votre langue

APFS Access parle les six langues officielles des Nations Unies. Il utilise la langue de Windows si elle en fait partie, et vous pouvez en choisir une autre à tout moment : cliquez sur le bouton en forme de roue dentée, puis sur **`Langue (Language)`**. La fenêtre, le menu de la zone de notification et les messages changent aussitôt. Les noms de vos disques, volumes et fichiers restent toujours tels quels.

![La même fenêtre en arabe, chinois, français et russe, en clair et en sombre](../images/languages.png)

## Au quotidien

### Actions courantes dans l’Explorateur de fichiers
- **Parcourir et ouvrir :** Ouvrez des dossiers, photos, vidéos et documents APFS directement dans l’Explorateur de fichiers ou dans n’importe quel programme Windows.
- **Copier, couper, coller et organiser :** Copiez des fichiers depuis ou vers les disques de données APFS pris en charge, déplacez des éléments d’un dossier à l’autre, renommez des fichiers, créez des dossiers et gérez vos téléchargements sans souci dans l’Explorateur.
- **Lettres de lecteur personnalisées :** Cliquez sur la lettre de lecteur d’un volume pour choisir celle que vous préférez (par exemple `R:` ou `S:`). Si le volume est monté, APFS Access vous demande s’il faut changer la lettre maintenant ou la prochaine fois.
- **Éjecter en toute sécurité et récupérer l’accès :**
  - Cliquez toujours sur **`Éjecter`** (ou clic droit sur l’icône de la zone de notification → Éjecter) avant de débrancher un disque USB, afin que les écritures en attente se terminent correctement. APFS Access vous indique ensuite si le disque peut être débranché, ou ce qui y est encore monté.
  - Si vous avez éjecté un volume en toute sécurité en laissant le câble branché, cliquez sur **`Monter`** pour faire revenir uniquement ce volume.
  - Si un volume est bloqué ou est passé de lui-même en lecture seule, **`Rétablir l’accès complet`** apparaît sur sa carte. Cette action vérifie d’abord le disque et ne réactive l’écriture que si c’est sûr. Sinon, le volume reste en lecture seule et la carte indique pourquoi.
  - Vous pouvez aussi choisir **`Remonter en lecture seule`** dans le menu d’un volume, et **`Remonter avec accès en écriture`** pour revenir en arrière.
- **Rapports de problème sans données privées :** Cliquez sur **`Copier le rapport de problème…`** dans le menu des paramètres. Le texte entier vous est montré avant toute copie. Les noms des disques, volumes et fichiers, leurs identifiants et leurs emplacements sont omis.

### Gestion des disques et des volumes

Sélectionnez un disque ou un volume à gauche, puis choisissez en haut :

- **`Redimensionner` :** Agrandissez la partie APFS d’un disque, jusqu’au disque entier, ou réduisez-la. Vos fichiers sont conservés. L’agrandir prend quelques secondes ; la réduire peut prendre plus de temps quand il faut déplacer des fichiers pour libérer la place.
- **`Effacer` :** Préparez un disque entier en APFS, avec un ou plusieurs volumes. Cela supprime tout ce qu’il contient ; APFS Access vous montre donc ce qui sera perdu et vous demande de taper le nom du disque.
- **`Ajouter`** et **`Supprimer` :** Tous les volumes d’un disque partagent son espace ; en ajouter un ne demande donc aucune préparation.
- **`Renommer`** un volume, ou lui donner une **`Taille du quota`** pour qu’il ne puisse pas remplir tout le disque.
- **`Instantanés` :** Figez un volume dans son état actuel. Plus tard, ouvrez l’instantané et copiez-en les fichiers voulus. Les instantanés créés par Time Machine ou macOS figurent aussi dans la liste.
- **`Vérifier` :** Recherche des dommages sans rien modifier et donne le nom des fichiers touchés.

![Agrandir un conteneur APFS en faisant glisser la poignée d’un graphique circulaire](../images/resize.png)

APFS Access montre toujours ce qui va se passer avant de modifier un disque. Si une modification est interrompue, par exemple parce que le câble a été débranché, le disque est soit comme avant, soit entièrement modifié, jamais entre les deux. L’exception est **`Effacer`** : en cas d’interruption, effacez de nouveau le disque. Le disque sur lequel Windows fonctionne est affiché, mais verrouillé.

### Disques pris en charge et limites actuelles
- **Disques APFS ordinaires (sensibles à la casse ou non) :** Lecture et écriture complètes dans l’Explorateur de fichiers.
- **Disques APFS chiffrés :** Ils s’ouvrent avec leur mot de passe en **lecture seule** : vous pouvez ouvrir et copier les fichiers, mais pas les modifier. Cela a été testé avec un volume de test chiffré sur un disque USB, pas encore avec un disque chiffré sur un Mac. Un volume sans mot de passe qui partage son disque avec un volume chiffré ne peut pas encore être ouvert. Les **fichiers d’image disque** chiffrés s’ouvrent avec leur mot de passe ou leur clé de secours.
- **Instantanés :** Il n’est pas encore possible de ramener un volume entier à l’état d’un instantané ; copiez-en les fichiers dont vous avez besoin. Les volumes chiffrés ne peuvent pas être ouverts tels qu’ils étaient dans un instantané.
- **Disques Apple Fusion et disques système macOS :** Non pris en charge.
- **Réparer les dommages** trouvés par **`Vérifier`** n’est pas encore possible.

## Configuration requise

- Windows 10 ou Windows 11 (64 bits).
- Autorisation administrateur au lancement de l’application.
- [WinFsp](https://winfsp.dev/rel/) (APFS Access propose de l’installer s’il est absent).

## Choix du téléchargement

- **Recommandé pour la plupart des utilisateurs :** `APFS.Access.exe`. Lanceur en un seul fichier, prêt à l’emploi, avec réparation automatique au démarrage et mises à jour intégrées. Vous pouvez aussi démarrer un fichier que vous venez de télécharger pendant qu’une version plus ancienne fonctionne : il prend sa place de lui-même.
- **Pour les installations avancées ou manuelles :** `APFSAccess-2.0.1-win-x64-click-run.zip`. Dossier à extraire avec un script de démarrage et `README_RUN.txt`.

## Votre vie privée

APFS Access n’envoie jamais rien sur vous ni sur vos disques. Il ne se connecte à Internet que pour chercher des mises à jour et télécharger ce dont il a besoin. Un rapport de problème ne quitte votre PC que si vous le copiez et le collez volontairement.

## Consignes de sécurité

- L’accès en lecture et en écriture aux volumes APFS s’appuie sur des contrôles de sécurité intégrés. Si un disque échoue à la vérification ou semble risqué à modifier, APFS Access protège vos données en le gardant en lecture seule ou bloqué jusqu’à ce que le problème soit résolu.
- Choisissez toujours **Éjecter** avant de débrancher un disque APFS physique.
- Sauvegardez régulièrement vos données importantes avant de travailler entre plusieurs systèmes d’exploitation.
- La gestion des disques (effacer, redimensionner, etc.) a été testée sur une clé USB. Les disques internes et les SSD USB n’ont pas encore été essayés ; faites donc d’abord une sauvegarde.

## Résolution des problèmes

- **Le disque n’apparaît pas :** Vérifiez que vous avez accepté la demande d’autorisation administrateur, attendez quelques secondes, cliquez sur **`Actualiser`**, ou débranchez puis rebranchez le disque.
- **L’éjection indique que le disque est utilisé :** Le message nomme le programme qui a encore des fichiers ouverts. Fermez-le, ou choisissez d’éjecter quand même s’il n’y a rien à y enregistrer.
- **Le disque s’est ouvert en lecture seule :** Cliquez sur **`Rétablir l’accès complet`** sur ce volume. Si les contrôles de sécurité le maintiennent en lecture seule, la carte indique pourquoi, et vous pouvez toujours copier sans risque les fichiers du disque.
- **Message de Windows SmartScreen :** Pour les versions open source non signées, cliquez sur **Informations complémentaires** → **Exécuter quand même** si vous avez téléchargé le fichier depuis la page Releases de ce dépôt.
- **Besoin d’aide ?** Cliquez sur **`Copier le rapport de problème…`** dans le menu des paramètres et collez-le dans les [Issues GitHub](https://github.com/wcwishson/APFS-Access-For-Windows/issues). Tout le monde peut lire ce qui y est publié ; n’ajoutez donc pas vous-même d’informations privées.

Si vous aimez APFS Access, une étoile aide d’autres personnes à le trouver. **`L’application vous plaît ? Pensez à lui donner une étoile`** dans le menu des paramètres vous mène à la bonne page.

---

## Ligne de commande et notes pour les développeurs

Les scripts peuvent exécuter `.\APFS.Access.exe --cli --help` (ou `ApfsAccess.Cli.exe` dans le ZIP) pour obtenir toutes les commandes (`list`, `status`, `mount`, `fix`, `eject`, `quit`, `snapshots`, `verify` et les outils de disque). Tout ce que la fenêtre sait faire a sa commande, et les commandes ne mettent jamais la fenêtre au premier plan. Les réponses sont en JSON et toujours en anglais.

Pour compiler l’application vous-même, il vous faut Rust, CMake, les outils de compilation C++ de Visual Studio et WinFsp :

```powershell
pwsh -NoProfile -File .\build\publish.ps1
```

Comment l’application est construite : [docs/architecture.md](../architecture.md).
