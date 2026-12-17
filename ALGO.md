# Fonctionnement de l’authentification à deux facteurs et du vérificateur TOTP

## Authentification à deux facteurs

L’inscription crée dans SQLite un compte en attente, avec un mot de passe dérivé par scrypt à partir d’un sel aléatoire et un secret TOTP indépendant de 20 octets. Le serveur encode le secret en Base32 dans une URI de configuration `otpauth`. Il génère le QR code localement et le sert uniquement pendant l’enrôlement. Le premier code accepté confirme que l’application et le serveur partagent le même secret, active la double authentification et ouvre la session complète.

À la connexion, le serveur contrôle d’abord le mot de passe. Il remplace alors la session anonyme par une session partielle, utilisable pendant cinq minutes pour soumettre le second facteur. La page protégée exige une session complète, délivrée après validation d’un code TOTP du compte. La déconnexion supprime la session côté serveur. Le navigateur reçoit un jeton aléatoire dans un cookie HttpOnly et SameSite Strict. SQLite conserve son empreinte, son état, son expiration et un jeton de protection des formulaires contre les soumissions intersites.

L’activation et les connexions enregistrent le dernier compteur TOTP accepté pour le compte. La consommation du compteur et la création de la session complète font partie de la même transaction SQLite. Deux requêtes concurrentes avec le même code ne peuvent donc pas ouvrir deux sessions. Des compteurs temporaires limitent les tentatives de mot de passe par adresse et par compte ainsi que les tentatives de code par compte.

## Architecture du vérificateur autonome

Le système comprend deux programmes Python qui peuvent être lancés séparément. Le générateur affiche le code courant dans le terminal. Le serveur web reçoit le code saisi dans le formulaire et calcule lui-même la valeur attendue. Les deux programmes partagent un secret et les mêmes paramètres TOTP. Le navigateur transmet uniquement le code saisi.

Cette architecture permet de vérifier qu’un code produit par le générateur est reconnu par une implémentation distincte côté serveur.

## Création et partage du secret

Au premier lancement, le générateur crée un secret aléatoire de 20 octets avec le générateur cryptographique fourni par Python. Il l’enregistre dans le fichier privé `.totp-secret`, à la racine commune des deux projets. Le fichier est écrit intégralement avant d’être mis en place. Si plusieurs instances démarrent ensemble, la première création aboutie est conservée et les autres réutilisent ce même secret.

Lors des lancements suivants, le générateur relit le fichier. Le serveur le lit lorsqu’il reçoit une demande de vérification. Si le générateur n’a encore jamais été lancé, le serveur indique que la configuration doit être initialisée. Le fichier reste en dehors des ressources servies par le site et sa valeur ne transite jamais par le navigateur.

## Calcul du code

Le TOTP découpe le temps en périodes de 30 secondes. Chaque programme prend l’heure Unix de sa machine et divise le nombre de secondes écoulées par 30, en arrondissant à l’entier inférieur. Le résultat est le compteur de la période en cours. Le fuseau horaire n’intervient pas dans ce calcul.

Le compteur est représenté sur huit octets et passé à HMAC avec le secret partagé. HMAC combine la clé et le compteur en utilisant SHA-1 par défaut. La troncature dynamique du TOTP utilise les quatre bits de poids faible du dernier octet du résultat pour repérer quatre octets dans ce même résultat. Ces quatre octets fournissent un entier positif ou nul sur 31 bits. Le reste de sa division par un million donne le code à six chiffres, complété à gauche par des zéros si nécessaire.

Avec le même secret et les mêmes paramètres, le résultat est identique pendant toute la période. À la prochaine période, le calcul repart avec un nouveau compteur. [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html)

## Vérification côté serveur

Le formulaire envoie le code par une requête HTTP POST. Le serveur contrôle que la valeur contient le nombre attendu de chiffres ASCII et conserve les éventuels zéros initiaux. Il recalcule ensuite le code à partir du secret partagé et de sa propre horloge, puis compare les deux valeurs au moyen d’une comparaison conçue pour éviter les écarts de durée liés au contenu des chaînes. La page affiche le résultat de cette comparaison.

Par défaut, le serveur vérifie uniquement la période en cours. Un code produit juste avant un changement de période peut donc être refusé s’il est soumis après le changement. Pour les tests, le serveur peut vérifier également la période précédente et la suivante. La vérification affiche un résultat et ne crée pas de session de connexion.

## Tests reproductibles

L’utilisateur saisit uniquement le code. Pour reproduire un cas précis, on peut configurer un horodatage fixe au lancement de chaque programme. Avec la même heure de référence des deux côtés, le code doit être accepté. Avec un horodatage dans la période suivante et la fenêtre par défaut, le serveur recalcule le code de cette nouvelle période. On peut ainsi tester l’expiration sans attendre le changement réel de période.

Les deux programmes proposent également des codes à huit chiffres et les variantes HMAC-SHA-256 et HMAC-SHA-512. Pour tester l’interopérabilité, il faut choisir le même nombre de chiffres et le même algorithme de chaque côté.
