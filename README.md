# IP Tray Manager (version PowerShell)

Application Windows pour changer rapidement l'IP d'une carte réseau à partir de profils enregistrés, et pour découvrir un réseau (serveur DHCP, passerelle, DNS, équipements).
Aucune installation : utilise uniquement PowerShell et .NET, déjà présents dans Windows 10/11.

## Lancer

Double-clic sur `LANCER.bat` puis accepter la demande administrateur (UAC). Changer l'IP nécessite les droits admin.

Pour l'avoir comme une application classique : page **Paramètres** > *Créer les raccourcis*. Un raccourci avec le logo est créé sur le Bureau et dans le menu Démarrer. Pour l'épingler, clic droit sur l'icône dans la barre des tâches > *Épingler*.

Relancer l'application alors qu'elle est déjà ouverte ramène simplement sa fenêtre au premier plan. Fermer la fenêtre quitte l'application.

## Fenêtre

Interface moderne (WPF) : barre de navigation à gauche (Profils, IP rapide, Découverte réseau, Paramètres), cartes claires, boutons principaux dans le jaune du logo.

### En-tête (toujours visible)

- **Carte réseau** : la carte sur laquelle portent toutes les actions (profils, IP rapide, retrait d'adresse, découverte). Seules les cartes connectées sont proposées (plus la carte déjà choisie, même câble débranché). Le choix est mémorisé.
- **Profil** + **Appliquer le profil** : la liste présélectionne le profil qui correspond à la config actuelle de la carte (ou « Choisir un profil... »). Le changement ne se fait qu'au clic sur le bouton.
- **Adresse actuelle** : l'IP de la carte et son mode (IP fixe / automatique), mise à jour toutes les 3 secondes. « ⏳ Application en cours... » pendant un changement.

La barre d'état en bas affiche le résultat des actions (profil appliqué, résultat du test ping, erreurs).

### Page Profils

Créer, modifier ou supprimer des profils. *Enregistrer* met à jour le profil qui porte ce nom, sinon en crée un nouveau, puis vide le formulaire pour le suivant. Cliquer sur un profil de la liste charge ses valeurs pour le modifier.

### Page IP rapide

- Appliquer une adresse ponctuelle sur la carte choisie en haut. Options :
  - *Ajouter à l'adresse actuelle* : garde l'adresse existante et en ajoute une (la carte doit être en IP fixe) ;
  - *Tester (ping)* : vérifie qu'un équipement répond après le changement ;
  - *Enregistrer sous* : sauvegarde la saisie comme profil.
- **Adresses de la carte** : les adresses actuelles, avec *Retirer l'adresse sélectionnée* quand la carte en a plusieurs.

### Page Découverte réseau

- Cadre **Infrastructure réseau**, analysé à l'ouverture de la page, au changement de carte et au scan (si la dernière analyse a plus d'une minute), sans modifier la config IP du PC :
  - *Serveur DHCP* : l'outil envoie une demande DHCP et écoute les réponses pendant 3 s sans en accepter aucune. Il affiche le serveur et l'adresse qu'il donnerait, et signale en rouge si plusieurs serveurs répondent (conflit probable) ;
  - *Passerelle* et *Serveur DNS* : ceux de la carte et ceux proposés par le DHCP, avec ✓ répond / ✗ ne répond pas ;
  - *Domaine* : suffixe DNS proposé par le DHCP ou configuré sur la carte ;
  - si aucune réponse DHCP n'arrive et que le pare-feu Windows bloque PowerShell, le bouton *Autoriser la détection DHCP* propose (après confirmation) de supprimer les règles « Windows PowerShell » qui bloquent le trafic entrant et d'ajouter la règle limitée « IP Tray Manager - réponses DHCP » (UDP, port local 68, depuis le port 67).
- Couleurs : vert = trouvé et répond ; rouge = absent ou ne répond pas ; gris = sans objet. Le ⓘ au bout de chaque ligne (ou le survol du texte) explique le résultat en détail : ce qu'est l'élément, d'où vient l'adresse, ce que proposerait le serveur DHCP (IP, masque, passerelle, DNS, durée du bail).
- Scan des adresses *de ... à ...* (1024 maximum ; le sous-réseau de la carte est proposé par défaut), avec barre de progression et « ✓ Terminé » à la fin. Une ligne par adresse (en gris : pas de réponse) avec MAC, ping, fabricant (déduit du début de la MAC) et nom ; les équipements qui bloquent le ping sont trouvés via la table ARP. La colonne Nom indique aussi les rôles : [DHCP], [Passerelle], [DNS]. Double-clic pour copier l'IP.

### Page Paramètres

Démarrer avec Windows (la fenêtre s'ouvre réduite dans la barre des tâches), créer les raccourcis Bureau et menu Démarrer, ouvrir le journal ou le dossier des profils, mettre à jour la liste des fabricants (au plus une fois par semaine).

L'application utilise `logo.png` pour ses icônes (à garder dans le dossier ; sans lui, une icône de secours s'affiche). Pendant un changement d'IP, le logo de la fenêtre s'estompe.

## Champs d'un profil

Un profil ne contient pas de carte réseau : il s'applique à la carte choisie en haut de la fenêtre.

| Champ | Exemple | Remarque |
|---|---|---|
| Masque | `255.255.255.0` ou `24` | |
| IP supplémentaires | `192.168.0.50/24; 10.0.0.5/8` | plusieurs IP sur la même carte (/24 par défaut) |
| Tester (ping) | `192.168.0.10` | résultat « répond » ou « ne répond pas » dans la barre d'état après application |
| DNS | | vides = DNS inchangés |

## Fichiers (`%APPDATA%\IPTrayManager\`)

- `profiles.json` : les profils (les anciens profils restent lisibles).
- `carte.txt` : la carte choisie.
- `ip_tray_manager.log` : le journal.
- `IPTrayManager.ico` : l'icône des raccourcis (créée avec les raccourcis).

Dans le dossier de l'outil, `fabricants.txt` contient la liste des fabricants par début d'adresse MAC. Elle est convertie depuis la liste publiée par Wireshark (https://www.wireshark.org/download/automated/data/manuf), elle-même issue du registre IEEE.
