# Surveillance réseau

Un petit programme qui surveille le réseau local de la maison : il liste les appareils connectés, regarde ce que chacun expose, et tient un journal de ce qui change. Tout reste sur votre ordinateur ; la page n'est accessible que depuis lui.

Un seul exécutable, écrit en Rust, pour Windows 64 bits et macOS (Intel et Apple Silicon).

## Ce qu'il fait

- **Appareils** : scan du réseau toutes les minutes, sans droits administrateur. Chaque appareil est suivi par son adresse MAC, avec son fabricant, son nom et un commentaire libre.
- **Plusieurs réseaux** : sur un portable, chaque réseau (maison, travail…) a ses propres appareils et son propre journal ; il est reconnu à l'adresse MAC de sa passerelle et porte son nom. Un réseau jamais vu n'est scanné qu'après votre accord dans la page.
- **Écoute passive** : les annonces que les appareils envoient d'eux-mêmes (mDNS, SSDP, DHCP, CoIoT Shelly) déclenchent un scan immédiat et complètent leur fiche.
- **Exposition** : ports ouverts de chaque appareil, vérifiés toutes les heures ou à la demande (bouton « Revérifier les risques » pour tous, « Revérifier » sur chaque appareil), avec les risques repérés (Telnet, ADB, flux caméra sans mot de passe…).
- **Shelly** : modèle, version du firmware, firmware en retard par rapport aux autres appareils du même modèle, et mise à jour disponible si le mot de passe est renseigné.
- **Ouvert sur Internet** : redirections de ports de la box, lues en UPnP (lecture seule).
- **Appareils de confiance** : marquez ceux que vous connaissez, un par un ou tous ceux affichés d'un coup ; les autres ressortent comme « non reconnus ».
- **Historique de présence** : frise des 7 derniers jours pour chaque appareil.
- **Journal** : connexions, déconnexions, ports ouverts ou fermés, changements de firmware, conservés un an par défaut.
- **Alertes** : notification du système quand un appareil inconnu arrive ou qu'un risque apparaît.
- **Assistants (MCP)** : un assistant comme Claude peut interroger l'outil, avec une clé d'API.
- **Mises à jour** : le programme se met à jour depuis les publications de ce dépôt.

## Installation

Sous Windows :

1. Téléchargez `surveillance-reseau-windows-x64.exe` dans les [publications](https://github.com/neissa/surveillance-reseau/releases/latest).
2. Placez-le dans un dossier à lui : il y range ses données.
3. (Facultatif) Ajoutez-y la liste des fabricants de l'IEEE, [oui.csv](https://standards-oui.ieee.org/oui/oui.csv), pour afficher les marques.
4. Lancez-le, puis ouvrez <http://127.0.0.1:8737>.

Sous macOS :

1. Téléchargez `surveillance-reseau-macos.dmg` dans les [publications](https://github.com/neissa/surveillance-reseau/releases/latest) et ouvrez-le.
2. Glissez « Surveillance reseau » dans Applications, puis double-cliquez dessus.
3. Au premier lancement, macOS refuse une application non signée : cliquez « Terminé », puis Réglages Système → Confidentialité et sécurité → « Ouvrir quand même ». La page s'ouvre, mais ne voit encore aucun appareil : cliquez « Quitter ».
4. macOS n'accorde l'accès au réseau local qu'aux applications signées par un développeur Apple, ou aux services lancés en administrateur. Installez donc le service, une fois pour toutes, dans le Terminal :

   ```
   sudo "/Applications/Surveillance reseau.app/Contents/MacOS/surveillance-reseau" --service
   ```

5. Ouvrez <http://127.0.0.1:8737>. Le programme démarre désormais tout seul avec le Mac, sans fenêtre ni icône ; un double-clic sur l'application rouvre la page.

Les données sont rangées dans le dossier `surveillance-reseau` de votre dossier personnel. Pour retirer le service : la même commande avec `--sans-service`. Le service tourne en administrateur : c'est le prix de l'accès au réseau local sans signature Apple.

Sous Windows, une icône bleue apparaît dans la zone de notification. Son menu propose d'ouvrir l'application, de rechercher une mise à jour, de l'installer et de quitter. Pour recevoir les annonces des appareils, le pare-feu doit autoriser le programme en entrée sur les ports UDP 67, 1900, 5353 et 5683.

Le premier argument de la ligne de commande choisit le dossier des données ; sans argument, c'est le dossier courant.

Si le scan échoue, lancez le programme avec `--diagnostic` : il essaie chaque étape (adresse de la machine, passerelle, scan), dit laquelle échoue et pourquoi, puis s'arrête sans toucher aux données.

## Fichiers du dossier de données

| Fichier | Contenu |
|---|---|
| `reseau-<MAC de la passerelle>.db` | Appareils et journal d'un réseau (SQLite), un fichier par réseau |
| `config.json` | Réglages, créé au premier lancement |
| `cle_api.txt` | Clé d'API pour les assistants, créée au premier lancement |
| `surveillance.log` | Messages d'erreur, quand le programme tourne sans console |
| `oui.csv` | Liste des fabricants (facultatif) |

## Réglages (`config.json`)

| Réglage | Défaut | Rôle |
|---|---|---|
| `journal_jours` | `365` | Durée de conservation du journal, en jours |
| `alertes` | `true` | Notifications du système |
| `shelly_mot_de_passe` | `""` | Mot de passe des Shelly, pour lire les mises à jour de firmware disponibles |

Le programme relit ce fichier à chaque lancement.

## Accès pour un assistant (MCP)

Le serveur MCP répond sur `http://127.0.0.1:8737/mcp`, depuis cet ordinateur seulement. Chaque requête doit porter l'en-tête `Authorization: Bearer <clé>`. La clé et la commande de branchement pour Claude Code se copient depuis le bas de la page. Pour changer de clé, supprimez `cle_api.txt` et relancez.

| Outil | Rôle |
|---|---|
| `appareils` | Liste des appareils, filtrable par texte, port ou état |
| `journal` | Évènements récents |
| `presence` | Périodes en ligne d'un appareil sur 7 jours |
| `internet` | Ports ouverts vers l'extérieur par la box |
| `modifier_appareil` | Nom, commentaire et confiance d'un appareil (seule écriture permise) |

## Compiler

Il faut [Rust](https://rustup.rs) et un compilateur C (pour SQLite).

```
cargo test --release
cargo build --release
```

Chaque push lance les tests, la compilation et le diagnostic du vrai programme sur Windows et macOS. Pousser un tag `v1.2.3`, égal à la version de `Cargo.toml`, publie les exécutables.

## Limites connues

- Le scan suppose un réseau en /24 sur l'interface par défaut.
- Seul le réseau où l'ordinateur se trouve est consultable ; les données des autres attendent dans leur fichier.
- Après un changement de réseau, l'écoute passive ne reprend qu'au prochain lancement du programme.
- Sous macOS : pas d'icône ni de notification, la mise à jour se lance depuis la page, et le programme ne voit le réseau local qu'installé en service (voir Installation) ; cette version est compilée et testée automatiquement, mais peu essayée en conditions réelles.
- Le firmware des caméras n'est pas lisible sans leurs identifiants.
- Un appareil qui change d'adresse MAC (adresse privée des téléphones) apparaît comme nouveau.
- Les mises à jour ne sont pas signées : le programme se fie à HTTPS et à ce dépôt.

## Licence

[MIT](LICENSE)
