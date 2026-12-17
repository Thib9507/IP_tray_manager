# IP Tray Manager (version PowerShell)

Icône dans la zone de notification pour changer rapidement l'IP d'une carte réseau à partir de profils enregistrés.
Aucune installation : utilise uniquement PowerShell et .NET, déjà présents dans Windows 10/11.

## Lancer

Double-clic sur `LANCER.bat` puis accepter la demande administrateur (UAC). Changer l'IP nécessite les droits admin.

## Menu (clic gauche ou droit sur l'icône)

- **1re liste déroulante** : la carte réseau sur laquelle portent toutes les actions (profils, IP rapide, retrait d'IP, scan). Seules les cartes connectées sont proposées (plus la carte déjà choisie, même câble débranché). Le choix est mémorisé.
- **2e liste déroulante** : les profils. Elle affiche le profil qui correspond à la config actuelle de la carte (ou « Choisir un profil... ») ; en choisir un autre l'applique tout de suite. Le menu reste ouvert pendant l'application.
- **Ligne grisée** : l'IP actuelle de la carte (« ⏳ Application en cours... » pendant un changement).
- **IP rapide...** : saisir une IP ponctuelle. Options :
  - *Ajouter à l'IP actuelle* : garde l'IP existante et en ajoute une (la carte doit être en IP fixe) ;
  - *Tester (ping)* : vérifie qu'un équipement répond après le changement ;
  - *Enregistrer sous* : sauvegarde la saisie comme profil.
- **Retirer une IP** : apparaît quand la carte a plusieurs IP.
- **Découverte réseau...** : choix de la carte en haut, avec le rappel de sa config (IP, profil).
  - Cadre **Infrastructure réseau** (analysé à l'ouverture, au changement de carte et à chaque scan, sans modifier la config IP du PC) :
    - *Serveur DHCP* : l'outil envoie une demande DHCP et écoute les réponses pendant 3 s sans en accepter aucune. Il affiche le serveur et ce qu'il propose (IP, masque, durée du bail), et signale en rouge si plusieurs serveurs répondent (conflit probable) ;
    - *Passerelle* et *DNS* : ceux de la carte et ceux proposés par le DHCP, avec ✓ répond / ✗ ne répond pas ;
    - *Domaine* : suffixe DNS proposé par le DHCP ou configuré sur la carte ;
    - si aucune réponse DHCP n'arrive et que le pare-feu Windows bloque PowerShell, le bouton *Autoriser la détection DHCP* propose (après confirmation) de supprimer les règles « Windows PowerShell » qui bloquent le trafic entrant et d'ajouter la règle limitée « IP Tray Manager - réponses DHCP » (UDP, port local 68, depuis le port 67).
  - Couleurs : vert = trouvé et répond ; rouge = absent ou ne répond pas (DNS muet, aucun serveur DHCP, plusieurs serveurs DHCP en conflit) ; gris = sans objet. Le ⓘ au bout de chaque ligne (ou le survol du texte) explique le résultat en détail : ce qu'est l'élément, d'où vient l'adresse, et ce que proposerait le serveur DHCP (IP, masque, passerelle, DNS, durée du bail).
  - Scan des adresses *De ... à ...*, avec une barre de progression et « ✓ Terminé » à la fin : une ligne par adresse (en gris : pas de réponse) avec MAC, ping, fabricant (déduit du début de la MAC) et nom. La colonne Nom indique aussi les rôles trouvés : [DHCP], [Passerelle], [DNS]. (1024 maximum ; le sous-réseau de la carte est proposé par défaut). Affiche l'IP, la MAC et le nom des appareils trouvés, y compris ceux qui bloquent le ping. Double-clic pour copier l'IP.
- **Configurer les profils...** : créer, modifier ou supprimer des profils. *Enregistrer* met à jour le profil qui porte ce nom, sinon en crée un nouveau, puis vide le formulaire pour le suivant. Cliquer sur un profil de la liste charge ses valeurs pour le modifier.
- **Paramètres** : Démarrer avec Windows, Ouvrir le log, Ouvrir le dossier des profils, Mettre à jour la liste des fabricants (au plus une fois par semaine).

L'icône et les fenêtres utilisent `logo.png` (à garder dans le dossier ; sans lui, une icône de secours s'affiche). Pendant un changement, l'icône s'estompe et l'outil reste utilisable.

## Champs d'un profil

Un profil ne contient pas de carte réseau : il s'applique à la carte choisie dans la liste déroulante.

| Champ | Exemple | Remarque |
|---|---|---|
| Masque | `255.255.255.0` ou `24` | |
| IP supplémentaires | `192.168.0.50/24; 10.0.0.5/8` | plusieurs IP sur la même carte (/24 par défaut) |
| Tester (ping) | `192.168.0.10` | notification « répond » ou « ne répond pas » après application |
| DNS | | vides = DNS inchangés |

## Fichiers (`%APPDATA%\IPTrayManager\`)

- `profiles.json` : les profils (les anciens profils restent lisibles).
- `carte.txt` : la carte choisie.
- `ip_tray_manager.log` : le journal.

Dans le dossier de l'outil, `fabricants.txt` contient la liste des fabricants par début d'adresse MAC. Elle est convertie depuis la liste publiée par Wireshark (https://www.wireshark.org/download/automated/data/manuf), elle-même issue du registre IEEE.