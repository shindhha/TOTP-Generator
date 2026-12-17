# Avancement

- [x] Examiner le générateur et le serveur existants.
- [x] Ajouter les comptes SQLite, l’enrôlement par QR et les sessions à deux facteurs.
- [x] Ajouter la protection contre la réutilisation et la limitation des tentatives.
- [x] Exécuter les sept tests d’intégration du gestionnaire HTTP, dont le vérificateur autonome.
- [x] Décoder indépendamment le QR généré et vérifier son URI TOTP.
- [x] Documenter le lancement et le parcours utilisateur.

Le lancement du serveur a été tenté. Le sandbox bloque l’ouverture d’un port TCP ou d’un socket Unix. La suite exerce les requêtes HTTP et SQLite avec un transport en mémoire.
