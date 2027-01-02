## Desktop application strings (French)
## Strings are organized by feature area. Brand names use terms defined in tray.ftl (-app-name, -server-name).

## Common actions and labels
common-cancel = Annuler
common-confirm = Confirmer
common-confirm-password = Confirmer le mot de passe
common-master-password = Mot de passe principal
common-deny = Refuser
common-approve = Approuver
common-quit = Quitter
common-copy = Copier
common-esc = Échap
common-return = Entrée
common-fingerprint = EMPREINTE
common-fingerprint-phrase = Phrase d'empreinte
common-fingerprint-phrase-header = PHRASE D'EMPREINTE
common-request = Demande

## Browser pair prompt
browser-pair-window-title = Connecter le navigateur
browser-pair-title = Connecter { $browser } ?
browser-pair-body = L'extension { -app-name } dans { $browser } veut se connecter. Vérifiez que ce code correspond à celui de l'extension :
browser-pair-deny-tooltip = Refuser la connexion
browser-pair-approve-tooltip = Autoriser ce navigateur
browser-pair-approve = Connecter

## Browser picker prompt
browser-picker-fill-card = Remplir la carte
browser-picker-fill-login = Remplir
browser-picker-insecure-http = Non chiffré (http)
browser-picker-cancel-tooltip = Ne pas remplir
browser-picker-fill-anyway-tooltip = Remplir malgré l'alerte
browser-picker-fill-anyway = Remplir quand même
browser-picker-confirm-password-tooltip = Confirmer le mot de passe principal
browser-picker-search-cards = Rechercher une carte
browser-picker-search-vault = Rechercher dans le coffre
browser-picker-no-matches = Aucun résultat
browser-picker-no-cards = Aucune carte
browser-picker-no-login-for-host = Aucun identifiant pour { $host }
browser-picker-add-card-hint = Ajoutez une carte dans { -app-name }
browser-picker-type-to-search = Tapez pour rechercher
browser-picker-other-site = autre site
browser-picker-return-biometric = Entrée · puis { $biometric }
browser-picker-return-fill = Entrée · remplir

## Browser save / passkey prompt
browser-save-window-title = Enregistrer
browser-save-title-passkey-save = Enregistrer la passkey ?
browser-save-title-passkey-sign-in = Se connecter avec une passkey ?
browser-save-title-address = Ajouter cette adresse ?
browser-save-title-update = Mettre à jour le mot de passe ?
browser-save-title-save-password = Enregistrer le mot de passe ?
browser-save-title-new-login = Enregistrer ce nouvel identifiant ?
browser-save-title-login = Enregistrer l'identifiant ?
browser-save-password-step-hint = Saisissez votre mot de passe principal pour continuer.
browser-save-account-on-site = Compte sur le site
browser-save-username-from-page = Nom d'utilisateur de la page
browser-save-no-username = Aucun nom d'utilisateur ici
browser-save-updating = Mise à jour
browser-save-generated = Mot de passe généré par { -app-name }
browser-save-add-host-to = Ajouter { $host } à
browser-save-so-it-matches = pour qu'il corresponde la prochaine fois.
browser-save-label-save-in = Enregistrer dans
browser-save-label-passkey = Passkey
browser-save-label-login-to-update = Identifiant à modifier
browser-save-click-to-answer = Cliquez pour répondre
browser-save-cancel-tooltip = Laisser faire le navigateur
browser-save-never-tooltip = Ne jamais proposer sur ce site
browser-save-never = Jamais sur ce site
browser-save-not-now-tooltip = Ignorer cette fois
browser-save-not-now = Plus tard
browser-save-sign-in-tooltip = Se connecter avec la passkey
browser-save-add-tooltip = Ajouter au coffre
browser-save-update-tooltip = Modifier l'identifiant enregistré
browser-save-save-tooltip = Enregistrer dans le coffre
browser-save-sign-in = Connexion
browser-save-add = Ajouter
browser-save-update = Modifier
browser-save-save = Enregistrer

## SSH sign prompt
ssh-window-title = Demande de signature SSH
ssh-request-body = { $process } veut utiliser { $key }
ssh-request-body-purpose = { $process } veut utiliser { $key } ({ $purpose })
ssh-remember-label = Ne plus demander pour cette clé
ssh-ask-every-time = Toujours demander
ssh-deny-tooltip = Refuser la signature
ssh-approve-tooltip = Autoriser la signature
ssh-approve-with-biometric = Approuver avec { $biometric }
ssh-denies-in = Refus automatique dans { $seconds } s

## Login request prompt
login-request-window-title = Demande de connexion
login-request-title = Essayez-vous de vous connecter ?
login-request-body = { $device } demande à se connecter à { $email }.
login-request-body-ip = { $device } demande à se connecter à { $email } depuis { $ip }.
login-request-body-created = { $device } demande à se connecter à { $email } ({ $created }).
login-request-body-ip-created = { $device } demande à se connecter à { $email } depuis { $ip } ({ $created }).
login-request-confirm-hint = Confirmez seulement si l'appareil demandeur affiche la même phrase. Confirmer lui donne accès à votre coffre.
login-request-waiting = { $count ->
    [one] Encore { $count } demande après celle-ci
   *[other] Encore { $count } demandes après celle-ci
}
login-request-deny-tooltip = Refuser la connexion
login-request-deny-label = Refuser la connexion
login-request-approve-tooltip = Approuver la connexion
login-request-approve = Confirmer

## Startup refusal window
refusal-window-title = { -app-name } n'a pas démarré
refusal-start-anyway-tooltip = Lancer malgré le risque
refusal-start-anyway = Démarrer quand même (déconseillé)
refusal-quit-tooltip = Quitter { -app-name }

## Shared UI controls & accessibility
common-show = Afficher
common-hide = Masquer
common-show-field = Afficher { $label }
common-reveal-field = Révéler { $label }
common-hide-field = Masquer { $label }
common-close = Fermer
common-yes = Oui
common-no = Non
common-delete = Supprimer
common-delete-question = Supprimer ?
common-remove = Retirer
common-reject = Refuser
common-restore = Restaurer
common-back = Retour
common-none = Aucun
common-email = E-mail
common-pin = PIN
common-password = Mot de passe
common-code = Code
common-settings = Réglages
common-lock = Verrouiller
common-unlock = Déverrouiller
common-log-out = Se déconnecter
common-log-in = Se connecter
common-accounts = Comptes
common-empty-state = État vide
common-copy-totp = Copier le TOTP
common-copy-totp-code = Copier le code TOTP
common-copy-value = Copier : { $value }
shortcut-press-prompt = Tapez un raccourci…
shortcut-hint-clearable = Cliquez et tapez un raccourci ; Suppr l'efface
shortcut-hint = Cliquez et tapez un raccourci

## Security issues badge
security-badge-label = Problèmes de sécurité ignorés
security-badge-accessible = Démarré avec des problèmes de sécurité ignorés

## Account switcher
accounts-add = Ajouter un compte
accounts-logout-question = Se déconnecter de { $email } ? Les données locales de ce compte sont supprimées.
accounts-logout-tooltip = Se déconnecter de ce compte
accounts-logout-confirm = Confirmer la déconnexion
accounts-logout-cancel-tooltip = Rester connecté
accounts-logout-cancel = Annuler la déconnexion
accounts-email-at-host = { $email } @ { $host }

## Lock & login windows
auth-lock-window-title = { -app-name } — verrouillé
auth-vault-locked = Coffre verrouillé
auth-unlock-with-biometric = Déverrouiller avec { $biometric }
auth-waiting-for-biometric = En attente de { $biometric }…
auth-or-enter-pin = ou saisissez votre PIN
auth-or-enter-master-password = ou saisissez le mot de passe principal
auth-use-master-password-instead = Utiliser le mot de passe principal
auth-get-hint = Obtenir l'indice du mot de passe
auth-info-label = Message
auth-unlock-with-pin = Déverrouiller par PIN
auth-unlock-error = Erreur de déverrouillage
auth-unlock-with-master-tooltip = Déverrouiller avec le mot de passe principal
auth-unlocking = Déverrouillage…
auth-settings-shortcut = Réglages  { $mod },
auth-login-window-title = { -app-name } — connexion
auth-step-two-step = Connexion en deux étapes
auth-step-login-with-device = Connexion par appareil
auth-step-verify-device = Vérifiez cet appareil
auth-server-url = URL du serveur
auth-server-placeholder = https://vault.example.com
auth-saved-servers = Serveurs enregistrés
auth-server-error = Erreur du serveur
auth-server-warning = Alerte du serveur
auth-server-status = État du serveur
auth-email-placeholder = vous@example.com
auth-two-step-provider = Méthode en deux étapes
auth-two-step-hint = Aide pour la connexion en deux étapes
auth-open-duo = Ouvrir Duo dans le navigateur
auth-duo-placeholder = Adresse de la page finale de Duo
auth-duo-label = Adresse de la page Duo
auth-verification-code = Code de vérification
auth-security-key-status = État de la clé de sécurité
auth-security-key-pin = PIN de la clé
auth-use-bluetooth-key = Utiliser une clé Bluetooth
auth-send-email-code = Envoyer le code par e-mail
auth-remember-device = Mémoriser cet appareil
auth-new-device-hint = Nous vous avons envoyé un code par e-mail pour confirmer ce nouvel appareil.
auth-device-verification-code = Code de vérification de l'appareil
auth-device-login-hint = Approuvez la demande sur un appareil déjà connecté : le coffre web, une app mobile ou une autre app de bureau. Approuvez seulement si cette phrase s'affiche :
auth-waiting-approval = En attente d'approbation…
auth-login-error = Erreur de connexion
auth-continue = Continuer
auth-working = En cours…
auth-waiting-for-key = En attente de la clé…
auth-use-security-key = Clé de sécurité
auth-back-tooltip = Retour
auth-cancel-signin-tooltip = Annuler la connexion

## Quick search panel
quick-window-title = Recherche rapide { -app-name }
quick-search-label = Recherche rapide
quick-use-master-password = Mot de passe principal
quick-use-pin = Utiliser le PIN
quick-enter-pin-to-search = Saisissez votre PIN pour rechercher
quick-enter-master-to-search = Saisissez le mot de passe principal pour rechercher
quick-hint-user = nom
quick-hint-username = utilisateur
quick-hint-password = mot de passe
quick-hint-totp = TOTP
quick-hint-type = saisir
quick-hint-auto-type = saisie auto
quick-hint-open = ouvrir
quick-hint-edit = modifier

## Auto-type row button
row-auto-type-label = Saisie auto
row-auto-type-desc = Saisit le nom d'utilisateur, Tab et le mot de passe dans l'app derrière
row-auto-type-tooltip = Saisir l'identifiant

## Password generator
generator-title = Générateur de mots de passe
generator-close-label = Fermer le générateur
generator-type-label = Type de générateur
generator-type-password = Mot de passe
generator-type-passphrase = Phrase de passe
generator-value-label = Valeur générée
generator-copy-value-label = Copier la valeur générée
generator-regenerate = Régénérer
generator-use-tooltip = Remplir ce mot de passe
generator-use-button = Utiliser ce mot de passe
generator-length = Longueur
generator-min-numbers = Chiffres minimum
generator-min-special = Symboles minimum
generator-num-words = Nombre de mots
generator-separator = Séparateur
generator-capitalize = Majuscules
generator-include-number = Inclure un chiffre
generator-avoid-ambiguous = Éviter les caractères ambigus
generator-unsaved-header = Mots de passe de sites non enregistrés
generator-copy-password-tooltip = Copier le mot de passe
generator-copy-password-for = Copier le mot de passe de { $host }
generator-save-as-login-tooltip = Enregistrer comme nouvel identifiant
generator-save-as-login = Enregistrer
generator-save-as-login-for = Enregistrer comme identifiant pour { $host }
generator-remove-history-tooltip = Retirer de l'historique
generator-remove-password-for = Retirer le mot de passe de { $host }

## Folder namer
folder-namer-offline = Hors ligne : serveur requis
folder-namer-exists = Ce dossier existe : les éléments vont dans { $existing }
folder-namer-placeholder = Dossier, ou Parent/Enfant
folder-namer-label = Nom du nouveau dossier
folder-namer-status = État du nom de dossier
folder-namer-cancel-label = Annuler le nouveau dossier
folder-namer-move-tooltip = Déplacer vers un dossier
folder-namer-create-tooltip = Créer le dossier et déplacer
folder-namer-move = Déplacer
folder-namer-create-and-move = Créer et déplacer
folder-namer-move-to = Déplacer vers { $existing }

## Item list bar
list-bar-move-tooltip = Déplacer vers un dossier
list-bar-move = Dossier
list-bar-move-selected-label = Déplacer les éléments sélectionnés vers un dossier
list-bar-new-folder = Nouveau dossier…
list-bar-item-count = { $count ->
    [one] { $count } élément
   *[other] { $count } éléments
}
list-bar-trash-count = { $count ->
    [one] { $count } élément dans la corbeille
   *[other] { $count } éléments dans la corbeille
}
list-bar-select-tooltip = Sélectionner plusieurs éléments
list-bar-select = Choisir
list-bar-select-label = Sélectionner des éléments
list-bar-empty-trash-tooltip = Tout supprimer définitivement
list-bar-empty-trash = Vider la corbeille
list-bar-confirm-empty-trash = { $count ->
    [one] Supprimer définitivement { $count } élément ? C'est irréversible
   *[other] Supprimer définitivement { $count } éléments ? C'est irréversible
}
list-bar-confirm-empty-trash-label = Confirmer le vidage de la corbeille
list-bar-cancel-empty-trash-label = Annuler le vidage de la corbeille
list-bar-select-all = Tout sélectionner
list-bar-deselect-all = Tout désélectionner
list-bar-selected = Sélection : { $count }
list-bar-selected-hidden = Sélection : { $count } (dont { $hidden } masqués)
list-bar-selection-label = Sélection
list-bar-leave-select-mode = Quitter la sélection
list-bar-archive-tooltip = Archiver la sélection
list-bar-archive = Archiver
list-bar-archive-label = Archiver les éléments sélectionnés
list-bar-unarchive-tooltip = Désarchiver la sélection
list-bar-unarchive = Désarchiver
list-bar-unarchive-label = Désarchiver les éléments sélectionnés
list-bar-trash-tooltip = Mettre la sélection à la corbeille
list-bar-trash-label = Mettre les éléments sélectionnés à la corbeille
list-bar-restore-tooltip = Restaurer la sélection
list-bar-restore-label = Restaurer les éléments sélectionnés
list-bar-delete-perm-tooltip = Supprimer définitivement la sélection
list-bar-delete-perm = Supprimer définitivement
list-bar-delete-perm-label = Supprimer définitivement les éléments sélectionnés
list-bar-confirm-move-trash = Mettre { $items } à la corbeille ?
list-bar-confirm-delete-perm = Supprimer définitivement { $items } ? C'est irréversible
list-bar-confirm-move-trash-label = Confirmer la mise à la corbeille
list-bar-cancel-move-trash-label = Annuler la mise à la corbeille
list-bar-confirm-delete-perm-label = Confirmer la suppression définitive
list-bar-cancel-delete-perm-label = Annuler la suppression définitive
list-bar-purpose-move = Créer le dossier et déplacer { $items }
list-bar-one-item-hidden = 1 élément ({ $hidden } non affichés)
list-bar-many-items-hidden = { $count } éléments ({ $hidden } non affichés)

## System protection (Settings — Security)
security-protection-intro = Ce que { -app-name } utilise sur cet ordinateur pour protéger votre coffre des autres programmes.
security-protection-summary-label = Protection du système : { $summary }
security-recheck-tooltip = Vérifier à nouveau
security-checking = Vérification…
security-checking-label = Vérification
security-recheck = Revérifier
security-copy-report-tooltip = Copier le rapport
security-copy-details = Copier les détails
security-open-help-tooltip = Ouvrir l'aide
security-learn-more = En savoir plus
security-accepted-issues-header = PROBLÈMES ACCEPTÉS
security-accepted-next-start = Prend effet au prochain démarrage
security-forget-tooltip = Écarter ce problème
security-forget = Oublier
security-forget-issue = Oublier { $name }
security-row-action-label = { $action } { $title }

## Inline confirm accessible labels (used across panes)
confirm-delete-label = Confirmer la suppression
cancel-delete-label = Annuler la suppression
confirm-delete-folder-label = Confirmer la suppression du dossier
cancel-delete-folder-label = Annuler la suppression du dossier
confirm-delete-attachment-label = Confirmer la suppression de { $name }
cancel-delete-attachment-label = Annuler la suppression de { $name }
confirm-restore-history-label = Confirmer la restauration du mot de passe utilisé jusqu'au { $date }
cancel-restore-history-label = Annuler la restauration du mot de passe utilisé jusqu'au { $date }
confirm-delete-send-label = Confirmer la suppression du Send
cancel-delete-send-label = Annuler la suppression du Send
confirm-remove-password-label = Confirmer le retrait du mot de passe
cancel-remove-password-label = Annuler le retrait du mot de passe
confirm-removal-label = Confirmer le retrait
cancel-removal-label = Annuler le retrait
confirm-rejection-label = Confirmer le refus
cancel-rejection-label = Annuler le refus

## Settings window & Generator window
settings-window-title = { -app-name } — réglages
settings-generator-window-title = { -app-name } — générateur de mots de passe
settings-sections-label = Sections des réglages
settings-tab-general = Général
settings-tab-appearance = Apparence
settings-tab-security = Sécurité
settings-tab-browsers = Navigateurs
settings-tab-shortcuts = Raccourcis
settings-tab-backup = Sauvegarde
settings-tab-ssh-cli = SSH et CLI
settings-error-label = Erreur de réglages
settings-auto-update-default-desc = Consulte GitHub chaque jour et installe une fois le coffre verrouillé
settings-quick-unlock-pin = le PIN
settings-quick-unlock-biometric-or-pin = { $biometric } ou le PIN

## Settings — General
settings-general-account = COMPTE
settings-general-server = Serveur
settings-general-server-software = Logiciel du serveur
settings-general-encryption = Chiffrement
settings-general-upgrade = Migrer
settings-general-upgrading = Migration…
settings-general-upgrade-label = Migrer vers le nouveau chiffrement
settings-general-upgrade-tooltip = Passer ce compte au nouveau chiffrement de Bitwarden (V2)
settings-general-upgrade-explain = Le compte passe au nouveau chiffrement de Bitwarden (V2), comme avec les apps officielles. Vos éléments, dossiers, Sends et pièces jointes restent tels quels, et le déverrouillage par PIN, Touch ID et Windows Hello continue de fonctionner. Ensuite, déconnectez-vous puis reconnectez-vous dans toutes les autres apps et extensions de navigateur qui utilisent ce compte : d'ici là, elles affichent des erreurs de chiffrement et ne peuvent pas se synchroniser. Saisissez votre mot de passe principal pour continuer.
settings-general-upgrade-error-label = Erreur de migration
settings-general-upgraded = Le compte utilise maintenant le nouveau chiffrement
settings-general-upgraded-relogin = Le compte utilise maintenant le nouveau chiffrement. Déconnectez-vous puis reconnectez-vous dans toutes les autres apps et extensions de navigateur qui utilisent ce compte : d'ici là, elles affichent des erreurs de chiffrement et ne peuvent pas se synchroniser.
account-encryption-v1 = V1
account-encryption-v2 = V2
account-encryption-v2-security = V2 (version de sécurité { $version })
settings-general-startup = DÉMARRAGE
settings-general-start-at-login = Lancer à la connexion
settings-general-auto-update = Mise à jour automatique
settings-general-updates = Mises à jour
settings-general-ask-unlock = Déverrouiller au démarrage
settings-general-about = À PROPOS
settings-general-app-version = Version de { -app-name }
settings-general-website = Site web

## Settings — Appearance
settings-appearance-language = Langue
settings-appearance-language-system = Système (par défaut)
settings-appearance-language-machine = Cette langue a été traduite automatiquement. Signalez les erreurs sur GitHub.
settings-appearance-language-report = Signaler une erreur
settings-appearance-theme = Thème
settings-appearance-theme-system = Système
settings-appearance-theme-light = Clair
settings-appearance-theme-dark = Sombre
settings-appearance-tray-icon-default = Icône de la barre des menus
settings-appearance-tray-auto = Auto
settings-appearance-tray-white = Blanc
settings-appearance-tray-black = Noir
settings-appearance-tray-blue = Bleu
settings-appearance-text-size = Taille du texte
settings-appearance-size-default = Normale
settings-appearance-size-large = Grande
settings-appearance-size-larger = Très grande
settings-appearance-site-icons = Icônes des sites
settings-appearance-site-icons-desc = Chargées via votre serveur, qui apprend ainsi vos sites et peut les transmettre à son service d'icônes
settings-appearance-shortcuts = Afficher les raccourcis clavier
settings-appearance-shortcuts-desc = Rappels près des boutons et dans les champs ; les raccourcis marchent dans tous les cas

## Settings — Security
settings-security-locking = VERROUILLAGE
settings-security-lock-after = Verrouiller après
settings-security-logout-on-timeout = Se déconnecter au lieu de verrouiller
settings-security-logout-on-timeout-desc = Une fois le délai écoulé, même si le coffre était déjà verrouillé, le compte est supprimé de cet ordinateur. Pour revenir, il vous faut le serveur, votre mot de passe principal et l'éventuel code à deux étapes.
settings-security-lock-on-sleep = Verrouiller en veille ou écran verrouillé
settings-security-clear-clipboard = Vider le presse-papiers
settings-security-hide-capture = Masquer { -app-name } des captures et partages d'écran
settings-security-hide-capture-desc = Windows affiche les fenêtres en noir dans les captures et les exclut de Recall
settings-security-unlock = DÉVERROUILLAGE
settings-security-require-master = Exiger le mot de passe principal au démarrage
settings-security-require-master-desc = Désactivé : { $method } suffit après un redémarrage
settings-security-biometric-enrolled = { $biometric } est configuré
settings-security-biometric-unavailable = { $biometric } n'est pas disponible
settings-security-enrol-tooltip = Configurer { $biometric }
settings-security-enrol = Activer
settings-security-enrol-label = Activer { $biometric }
settings-security-remove-biometric-tooltip = Désactiver { $biometric }
settings-security-remove-biometric-label = Retirer { $biometric }
settings-security-biometric-right-away = Déverrouiller aussitôt avec { $biometric }
settings-security-biometric-right-away-desc = Saute l'écran de verrouillage ; il s'ouvre si { $biometric } est annulé
settings-security-biometric-enrol-hint = Activez { $biometric } pour utiliser ceci
settings-security-pin-on = Déverrouillage par PIN activé
settings-security-pin-change-tooltip = Changer le PIN
settings-security-pin-set-tooltip = Déverrouiller par PIN
settings-security-pin-change = Changer le PIN
settings-security-pin-set = Définir un PIN
settings-security-pin-remove-tooltip = Désactiver le déverrouillage par PIN
settings-security-pin-remove-label = Retirer le PIN
settings-security-new-pin-placeholder = Nouveau PIN (4 caractères ou plus)
settings-security-new-pin-label = Nouveau PIN
settings-security-repeat-pin-placeholder = Répétez le PIN
settings-security-repeat-pin-label = Répéter le PIN
settings-security-pin-error-label = Erreur de PIN
settings-security-save-pin = Enregistrer le PIN
settings-security-pin-note = Le PIN ne déverrouille que cet ordinateur. Cinq PIN erronés le désactivent jusqu'à ce que vous en définissiez un autre. Avec « Exiger le mot de passe principal au démarrage » activé, le premier déverrouillage après un démarrage exige quand même le mot de passe principal.
password-change-tooltip = Changer le mot de passe avec lequel vous vous connectez
password-change-explain = Vos autres appareils et extensions de navigateur sont déconnectés et demandent ensuite le nouveau mot de passe. Le déverrouillage par PIN, Touch ID et Windows Hello continue de fonctionner sur cet ordinateur. L'indice remplace celui du serveur ; vide, il le supprime. Personne ne peut récupérer un mot de passe principal oublié.
password-change-current = Mot de passe principal actuel
password-change-hint = Indice du mot de passe (facultatif)
password-change-error-label = Erreur du mot de passe principal
password-change-changing = Modification…
password-change-done = Mot de passe principal changé
password-change-log-in = Le mot de passe principal est changé. Terminez la connexion avec celui-ci pour continuer
password-change-same = Le nouveau mot de passe principal est identique à l'actuel
password-change-hint-is-password = L'indice ne doit pas être le mot de passe lui-même
password-change-hint-too-long = L'indice peut avoir au plus 50 caractères
settings-security-breach-checks = FUITES DE DONNÉES
settings-security-check-exposed = Vérifier les mots de passe dans les fuites connues
settings-security-check-exposed-desc = Le rapport Exposés envoie alors les 5 premiers caractères du hachage SHA-1 de chaque mot de passe à api.pwnedpasswords.com ; jamais le mot de passe
settings-security-check-sites = Vérifier mes sites dans les fuites connues
settings-security-check-sites-desc = Le rapport Piratés télécharge la liste publique des sites piratés de haveibeenpwned.com et la compare sur cet ordinateur ; rien du coffre n'est envoyé
settings-security-system-protection = PROTECTION DU SYSTÈME

## Settings — Shortcuts
settings-shortcuts-note-label = Note sur { $label }
settings-shortcuts-quick-panel = Quick Panel
settings-shortcuts-generator = Générateur de mots de passe
settings-shortcuts-new-send = Nouveau Send
settings-shortcuts-open-system-tooltip = Ouvrir les raccourcis du système
settings-shortcuts-change-system = Modifier dans les réglages système…
settings-shortcuts-binding-lines-label = Lignes de raccourcis
settings-shortcuts-copy-bindings-tooltip = Copier les raccourcis
settings-shortcuts-copy-bindings-label = Copier les lignes de raccourcis

## Settings — Browsers
settings-browsers-integration = Intégration aux navigateurs
settings-browsers-detected-header = NAVIGATEURS DÉTECTÉS
settings-browsers-extension-notice = Chaque navigateur a aussi besoin de l'extension { -app-name } : depuis le Chrome Web Store (Chrome, Edge et autres navigateurs Chromium), Firefox Add-ons (Firefox et dérivés comme LibreWolf, Waterfox, Zen, Floorp et IceCat) ou la page des versions GitHub (github.com/avbel/vaultkeeper/releases).
settings-browsers-extension-notice-label = Avis sur l'extension
settings-browsers-none-found = Aucun navigateur compatible sur cet ordinateur
settings-browsers-use-with = Utiliser avec { $name }
settings-browsers-allow-unverified = Autoriser les navigateurs non vérifiés
settings-browsers-allow-unverified-desc = Pour les navigateurs Chromium que { -app-name } ne peut pas vérifier, comme les versions portables ou compilées soi-même. Laissez désactivé si vous n'en avez pas besoin.
settings-browsers-unverified-warning = Sécurité faible : tout programme lancé sous votre compte peut se faire passer pour un navigateur et demander à se connecter. N'approuvez qu'un navigateur que vous venez de configurer vous-même. Les navigateurs non vérifiés affichent toujours le sélecteur et ne remplissent jamais seuls.
settings-browsers-warning-label = Alerte
settings-browsers-filling-header = REMPLISSAGE
settings-browsers-require-biometric = Exiger { $biometric } pour remplir
settings-browsers-save-prompts = Proposer d'enregistrer les identifiants
settings-browsers-copy-totp = Copier le code TOTP après remplissage
settings-browsers-fill-single = Remplir aussitôt si un seul identifiant correspond
settings-browsers-fill-single-desc = Saute le sélecteur quand un seul identifiant correspond à un site où vous en avez déjà choisi un dans ce navigateur. { $biometric } s'applique toujours.
settings-browsers-autofill = Remplir les identifiants mémorisés à l'ouverture d'une page
settings-browsers-autofill-desc = Remplit au chargement un identifiant déjà choisi, seulement si le coffre est déverrouillé et { $biometric } désactivé. Les scripts de la page peuvent le lire.
settings-browsers-passkeys = Utiliser des passkeys
settings-browsers-passkeys-desc = Les sites créent des passkeys dans le coffre et vous connectent avec, après { $biometric } ou, à défaut, votre mot de passe principal. Désactivé : les passkeys du navigateur répondent.
settings-browsers-match-by = Comparer par
settings-browsers-match-domain = Domaine
settings-browsers-match-exact = Hôte exact
settings-browsers-paired-header = NAVIGATEURS ASSOCIÉS
settings-browsers-none-paired = Aucun navigateur connecté
settings-browsers-last-use-label = Dernière utilisation de { $name }
settings-browsers-fingerprint-label = Empreinte de { $name }
settings-browsers-unpair-tooltip = Dissocier ce navigateur
settings-browsers-remove-label = Retirer { $name }

## Settings — Backup
settings-backup-password-error-label = Erreur du mot de passe de sauvegarde
settings-backup-password-placeholder = Mot de passe de sauvegarde
settings-backup-repeat-placeholder = Répétez le mot de passe de sauvegarde
settings-backup-repeat-label = Répéter le mot de passe de sauvegarde
settings-backup-remove-password-tooltip = Retirer le mot de passe de sauvegarde
settings-backup-remove-password = Retirer le mot de passe
settings-backup-discard-tooltip = Abandonner les modifications
settings-backup-save-password-tooltip = Enregistrer le mot de passe de sauvegarde
settings-backup-save-password = Enregistrer
settings-backup-export-master-label = Mot de passe principal pour l'export
settings-backup-export-password-placeholder = Mot de passe du fichier d'export
settings-backup-export-password-label = Mot de passe du fichier d'export
settings-backup-export-repeat-placeholder = Répétez le mot de passe d'export
settings-backup-export-repeat-label = Répéter le mot de passe du fichier d'export
settings-backup-export-error-label = Erreur d'export
settings-backup-export-cancel-tooltip = Annuler l'export
settings-backup-export-pick-tooltip = Choisir un dossier et exporter
settings-backup-export-pick = Choisir un dossier et exporter…
settings-backup-restore-protected = { $file } est protégé par mot de passe
settings-backup-restore-password-label = Mot de passe du fichier
settings-backup-restore-error-label = Erreur de restauration
settings-backup-restore-cancel-tooltip = Annuler la restauration
settings-backup-restore-cancel-label = Annuler la restauration
settings-backup-restore-selected-tooltip = Ouvrir le fichier et ajouter ses éléments
settings-backup-auto = Sauvegarde automatique
settings-backup-auto-desc = Coffre déverrouillé : un fichier JSON Bitwarden protégé par mot de passe et un zip des pièces jointes, dans le dossier de votre choix
settings-backup-folder = Dossier
settings-backup-none-chosen = Aucun choisi
settings-backup-folder-label = Dossier de sauvegarde
settings-backup-choose-tooltip = Choisir le dossier de sauvegarde
settings-backup-choose = Choisir…
settings-backup-choose-label = Choisir le dossier de sauvegarde
settings-backup-frequency = Fréquence
settings-backup-daily = Quotidienne
settings-backup-weekly = Hebdomadaire
settings-backup-keep = Copies à garder
settings-backup-password-set = Mot de passe de sauvegarde défini
settings-backup-change-tooltip = Changer le mot de passe de sauvegarde
settings-backup-encrypt-tooltip = Chiffrer les sauvegardes
settings-backup-change = Changer
settings-backup-change-label = Changer le mot de passe de sauvegarde
settings-backup-set-password = Définir
settings-backup-set-label = Définir le mot de passe de sauvegarde
settings-backup-password-note = Bitwarden et { -server-name } demandent ce mot de passe à l'import d'une sauvegarde. Personne ne peut le récupérer : si vous l'oubliez, les sauvegardes ne s'ouvriront plus.
settings-backup-status-label = État des sauvegardes
settings-backup-run-now-tooltip = Sauvegarder maintenant
settings-backup-run-now = Sauvegarder
settings-backup-export-once = Exporter une fois
settings-backup-export-tooltip = Exporter le coffre dans un fichier
settings-backup-export-button = Exporter…
settings-backup-restore-row = Restaurer ou importer
settings-backup-restore-button = Choisir un fichier…
settings-backup-restore-choose-label = Choisir un fichier à restaurer ou importer
settings-backup-restore-note = Ajoute ce qui manque à ce coffre : depuis un export Bitwarden (.json ou .zip), une sauvegarde { -app-name } (.json, avec le zip des pièces jointes à côté), une base KeePass (.kdbx) ouverte par mot de passe ou un export CSV d'un navigateur ou d'un autre gestionnaire de mots de passe. Les éléments déjà présents ne changent pas. Supprimez ensuite le fichier CSV : ses mots de passe ne sont pas chiffrés.

## Settings — SSH & CLI
settings-ssh-header = AGENT SSH
settings-ssh-agent = Agent SSH
settings-ssh-error-label = Erreur de l'agent SSH
settings-ssh-pipe = Pipe
settings-ssh-socket = Socket
settings-ssh-copy-socket = Copier le chemin du socket
settings-ssh-config-hint = Pour l'utiliser, ajoutez à ~/.ssh/config :
settings-ssh-config-lines-label = Lignes de configuration SSH
settings-ssh-copy-config-tooltip = Copier la configuration SSH
settings-ssh-copy-config-label = Copier les lignes de configuration SSH
settings-ssh-approval = SSH exige un accord
settings-ssh-approval-always = Toujours
settings-ssh-approval-remember = Mémorisation possible
settings-ssh-approval-remember-desc = Chaque demande propose alors « Ne plus demander pour cette clé » pour quelques minutes ou jusqu'au verrouillage. Les accords mémorisés prennent fin au verrouillage du coffre, et au bout d'une heure s'il ne se verrouille jamais seul. Une clé approuvée pour les demandes locales redemande pour les demandes transférées.
settings-ssh-approval-always-desc = Chaque signature demande votre accord.
settings-ssh-approval-label = Accord SSH
settings-ssh-remembered-header = CLÉS MÉMORISÉES
settings-ssh-forget-all-tooltip = Redemander pour toutes les clés mémorisées
settings-ssh-forget-all = Tout oublier
settings-ssh-forget-all-label = Oublier tous les accords SSH mémorisés
settings-ssh-none-remembered = Aucune clé mémorisée. Choisissez une durée dans la demande SSH pour éviter les accords répétés.
settings-ssh-remembered-label = { $name } mémorisée
settings-ssh-forget-key-tooltip = Redemander pour cette clé
settings-ssh-forget-key-label = Oublier l'accord pour { $name }
settings-ssh-require-biometric = SSH exige { $biometric }
settings-ssh-exceptions-biometric = Les clés SSH marquées « Utiliser sans accord » dans leur formulaire signent sans demander, et sans { $biometric }.
settings-ssh-exceptions-plain = Les clés SSH marquées « Utiliser sans accord » dans leur formulaire signent sans demander.
settings-ssh-exceptions-label = Exceptions à l'accord SSH
settings-cli-header = ACCÈS CLI
settings-cli-enable = Activer l'accès CLI
settings-cli-enable-desc = Si activé, les commandes CLI peuvent lire les identifiants marqués « Autoriser l'accès CLI ». { -app-name } vous demande de déverrouiller le coffre si besoin.
settings-cli-sends = Autoriser la CLI à créer des Sends
settings-cli-sends-desc = vaultkeeper send --send-immediately crée un Send et copie son lien sans fenêtre. Tout programme lancé sous votre compte peut alors publier du texte en votre nom.
settings-cli-note = Hormis la création de Sends, l'accès CLI est en lecture seule. Les programmes peuvent conserver les identifiants lus. Gérez l'accès dans { -app-name }.
settings-cli-setup-label = Commande d'installation CLI
settings-cli-copy-setup-tooltip = Copier la commande d'installation
settings-cli-copy-setup-label = Copier la commande d'installation CLI

## Common status & editing
common-edit = Modifier
common-save = Enregistrer
common-saving = Enregistrement…
common-uploading = Envoi…
common-status = État
common-offline-changes-hint = Hors ligne · les modifications sont désactivées tant que le serveur est injoignable
common-edit-error-label = Erreur de modification
common-discard-changes = Abandonner les modifications
common-reveal = Révéler
common-warning = Alerte
common-hidden = masqué

## Manager window
manager-new-item = Nouvel élément
manager-kind-login = Identifiant
manager-kind-note = Note sécurisée
manager-kind-card = Carte
manager-kind-identity = Identité
manager-kind-ssh = Clé SSH
manager-kind-bank = Compte bancaire
manager-kind-license = Permis de conduire
manager-kind-passport = Passeport
manager-kind-send = Send
manager-clipboard-label = Presse-papiers
manager-clipboard-clears-in = { $label } · effacé dans { $seconds } s
manager-no-items = Aucun élément
manager-lock-vault = Verrouiller le coffre
manager-empty-title = Aucun élément
manager-empty-body = Ajoutez un premier identifiant
manager-empty-action = + Nouveau
manager-no-results-title = Aucun résultat pour « { $query } »
manager-no-results-body = Vérifiez l'orthographe ou cherchez partout
manager-clear-filters = Effacer les filtres
manager-show-all-items = Tout afficher
manager-no-sends-title = Aucun Send
manager-no-sends-body = Partagez du texte par un lien chiffré qui s'efface tout seul
manager-new-send-action = + Nouveau Send
manager-select-item-title = Choisissez un élément
manager-selecting-count = { $count ->
    [one] { $count } élément sélectionné
   *[other] { $count } éléments sélectionnés
}
manager-selecting-hint = Cliquez pour cocher · { $mod }A tout · Échap annule
manager-select-item-hint = ↑↓ naviguer · Entrée copie le mot de passe · { $mod }E modifier
manager-select-send-title = Choisissez un Send
manager-select-send-hint = ↑↓ naviguer · Entrée copie le lien · { $mod }E modifier
manager-batch-progress-label = Action groupée en cours

## Sidebar
sidebar-new-subfolder = Nouveau sous-dossier
sidebar-rename = Renommer
sidebar-new-folder = Nouveau dossier
sidebar-folder-name-label = Nom du dossier
sidebar-folder-actions = Actions du dossier
sidebar-folder-actions-for = Actions du dossier { $path }
sidebar-delete-folder-subfolders = Supprimer le dossier ? Les éléments vont dans Sans dossier, les sous-dossiers remontent d'un niveau
sidebar-delete-folder = Supprimer le dossier ? Les éléments vont dans Sans dossier
sidebar-show-sidebar = Afficher la barre latérale
sidebar-hide-sidebar = Masquer la barre latérale
sidebar-creating-folder = Création du dossier…

## Item detail & edit form
detail-totp-code-label = Code TOTP
detail-open-in-browser = Ouvrir dans le navigateur
detail-open-field = Ouvrir { $label }
detail-copy-field = Copier { $label }
detail-reprompt-hint = Cet élément demande votre mot de passe principal avant d'afficher ou de copier ses secrets.
detail-reprompt-master-label = Mot de passe principal à confirmer
detail-cancel-reprompt = Annuler la confirmation
detail-reprompt-error-label = Erreur de confirmation
detail-organization = Organisation
detail-no-collections = Aucune collection où vous puissiez ajouter des éléments
detail-save-collections = Enregistrer les collections
detail-move-to-org = Déplacer vers l'organisation
detail-cancel-collections = Annuler les collections
detail-password-history-header = HISTORIQUE DES MOTS DE PASSE
detail-close-history-tooltip = Fermer l'historique
detail-close-history-label = Fermer l'historique des mots de passe
detail-history-password-label = Mot de passe utilisé jusqu'au { $date }
detail-history-hide-password = Masquer le mot de passe utilisé jusqu'au { $date }
detail-history-reveal-password = Révéler le mot de passe utilisé jusqu'au { $date }
detail-history-copy-tooltip = Copier l'ancien mot de passe
detail-history-copy-label = Copier le mot de passe utilisé jusqu'au { $date }
detail-history-make-current-tooltip = En faire le mot de passe actuel
detail-history-restore-label = Restaurer le mot de passe utilisé jusqu'au { $date }
detail-history-make-current-question = En faire le mot de passe actuel ?
detail-attachments-header = PIÈCES JOINTES
detail-attach-file-tooltip = Joindre un fichier
detail-attach-file-label = Joindre un fichier
detail-attachments-offline = Hors ligne · les pièces jointes exigent le serveur
detail-no-attachments = Aucune pièce jointe
detail-save-file-tooltip = Enregistrer le fichier
detail-save-attachment-label = Enregistrer { $name }
detail-delete-file-tooltip = Supprimer le fichier
detail-delete-attachment-label = Supprimer { $name }
detail-delete-attachment-question = Supprimer { $name } ?
detail-item-name-label = Nom de l'élément
detail-unfavorite = Retirer des favoris
detail-favorite = Favori
detail-remove-favorite-label = Retirer des favoris
detail-add-favorite-label = Ajouter aux favoris
detail-breach-warning-label = Alerte de fuite
detail-collections = Collections
detail-change-collections = Changer les collections
detail-change-ellipsis = Changer…
detail-move-to-org-ellipsis = Vers une organisation…
detail-purpose-move-item = Créer le dossier et déplacer l'élément
detail-edit-item = Modifier l'élément
detail-clone-item = Cloner l'élément
detail-clone = Cloner
detail-share-tooltip = Partager par lien Send
detail-share = Partager
detail-share-label = Partager par lien Send à usage unique
detail-history-hide-tooltip = Masquer l'historique des mots de passe
detail-history-show-tooltip = Afficher l'historique des mots de passe
detail-history-button = Historique ({ $count })
detail-restore-from-trash = Restaurer de la corbeille
detail-archive-item = Archiver l'élément
detail-unarchive-item = Désarchiver l'élément
detail-delete-forever-tooltip = Supprimer définitivement
detail-move-to-trash-tooltip = Mettre à la corbeille
detail-delete-forever-question = Supprimer définitivement ?
detail-unsaved-changes = Modifications non enregistrées
detail-leave-save-tooltip = Enregistrer, puis changer
detail-leave-save-label = Enregistrer les modifications et changer
detail-leave-discard-tooltip = Abandonner, puis changer
detail-leave-discard = Abandonner
detail-leave-discard-label = Abandonner les modifications et changer
detail-leave-cancel-tooltip = Continuer la modification
detail-custom-field-name = Nom du champ personnalisé
detail-remove-field-tooltip = Retirer le champ
detail-checked = Coché
detail-generate-tooltip = Générer une nouvelle valeur
detail-generate-field = Générer { $label }
detail-add-uri-tooltip = Ajouter un site web
detail-add-uri = + URI
detail-match-rule-label = Règle de correspondance de { $label }
detail-match-default = Par défaut
detail-match-domain = Domaine de base
detail-match-host = Hôte
detail-match-starts-with = Commence par
detail-match-exact = Exacte
detail-match-regex = Expression régulière
detail-match-never = Jamais
detail-match-regex-hint = { -app-name } ignore les motifs ; les autres apps Bitwarden les utilisent
detail-match-domain-hint = Réglages → Navigateurs compare par hôte exact, donc cette adresse aussi
detail-add-text-tooltip = Ajouter un champ texte
detail-add-text = + Champ texte
detail-add-hidden-tooltip = Ajouter un champ masqué
detail-add-hidden = + Champ masqué
detail-add-checkbox-tooltip = Ajouter une case à cocher
detail-add-checkbox = + Case à cocher
detail-add-linked-tooltip = Ajouter un champ lié
detail-add-linked = + Champ lié
detail-linked-target = Lié à
detail-passkey = Passkey
detail-passkey-created = Créée le { $date }
detail-passkey-saved = Enregistrée dans cet identifiant
detail-passkey-remove-tooltip = Retirer la passkey
detail-passkey-removed = Supprimée à l'enregistrement
detail-passkey-keep = Garder
detail-passkey-keep-tooltip = Garder la passkey
detail-ask-master-password = Demander le mot de passe principal
detail-allow-cli-access = Autoriser l'accès CLI
detail-skip-ssh-approval = Utiliser sans accord
detail-skip-ssh-forwarding = Aussi pour le transfert d'agent
detail-ssh-skip-biometric-warning = « SSH exige { $biometric } » est activé, mais { $biometric } sera ignoré pour cette clé.
detail-ssh-warning-label = Alerte sur l'accord SSH
detail-save-changes-tooltip = Enregistrer les modifications

## Send detail & edit form
send-name-label = Nom du Send
send-status-label = État du Send
send-copy-link-tooltip = Copier le lien du Send
send-copy-link = Copier le lien
send-text = Texte
send-text-label = Texte du Send
send-hide-text-label = Masquer le texte
send-reveal-text-label = Révéler le texte
send-copy-text = Copier le texte
send-file = Fichier
send-deletes = Suppression
send-expires = Expire
send-views = Vues
send-required = Exigé
send-hidden-from-recipients = Masqué aux destinataires
send-private-note = Note privée
send-edit-tooltip = Modifier le Send
send-remove-password-tooltip = Retirer le mot de passe du Send
send-remove-password = Retirer le mot de passe
send-delete-tooltip = Supprimer le Send
send-delete-question = Supprimer ? Le lien ne marchera plus
send-remove-password-question = Retirer le mot de passe ? Toute personne ayant le lien pourra l'ouvrir
send-type-label = Type de Send
send-name = Nom
send-name-placeholder = Ce que vous partagez
send-text-to-share = Texte à partager
send-hide-until-revealed = Masquer le texte jusqu'à ce que le destinataire le révèle
send-file-to-share = Fichier à partager
send-pick-file-tooltip = Choisir un fichier
send-choose-file = Choisir un fichier…
send-change-file = Changer de fichier…
send-selected-file-label = Fichier choisi
send-max-file-size = Taille maximale : 100 Mo.
send-deletion = Suppression
send-deletion-date-label = Date de suppression
send-deletion-hint = Le Send et son lien sont supprimés définitivement à ce moment.
send-new-password = Nouveau mot de passe
send-password-label = Mot de passe du Send
send-password-keep-placeholder = Laissez vide pour garder l'actuel
send-password-optional-placeholder = Facultatif
send-generate-password = Générer un mot de passe
send-password-hint = Les destinataires en ont besoin pour ouvrir le lien. Transmettez-le autrement que le lien.
send-max-views = Vues maximum
send-no-limit = Sans limite
send-hide-email = Masquer mon adresse e-mail aux destinataires
send-private-note-hint = Vous seul voyez la note ; elle n'est pas partagée.
send-save-tooltip = Enregistrer le Send

## Emergency access
emergency-error-label = Erreur d'accès d'urgence
emergency-title = Accès d'urgence
emergency-empty-body = Choisissez un contact ou invitez une personne de confiance pour récupérer votre compte
emergency-row-accessible = { $name }, { $badge }
emergency-enter-invite-tooltip = Saisir une invitation
emergency-accept-invitation-ellipsis = Accepter l'invitation…
emergency-invite-tooltip = Inviter un contact de confiance
emergency-invite-button = + Inviter un contact
emergency-refresh = Actualiser
emergency-refresh-label = Actualiser l'accès d'urgence
emergency-contact-name-label = Nom du contact
emergency-access-request-label = Demande d'accès
emergency-access = Accès
emergency-wait-time = Délai
emergency-confirm-fingerprint-hint = Avant de confirmer, vérifiez que ceci correspond à ce que { $email } voit dans son app { -app-name } ou Bitwarden
emergency-confirm-contact-tooltip = Confirmer le contact
emergency-change-access = Changer l'accès
emergency-access-type-label = Type d'accès
emergency-access-view = Voir
emergency-access-takeover = Prise de contrôle
emergency-save-access-tooltip = Enregistrer les réglages d'accès
emergency-save-changes = Enregistrer
emergency-grant-now-tooltip = Accorder l'accès maintenant
emergency-reject-tooltip = Refuser la demande
emergency-resend-tooltip = Renvoyer l'invitation
emergency-resend = Renvoyer
emergency-confirm-this-contact-tooltip = Confirmer ce contact
emergency-confirm-ellipsis = Confirmer…
emergency-request-access-tooltip = Demander l'accès au coffre
emergency-request-access = Demander l'accès
emergency-view-vault-tooltip = Ouvrir le coffre partagé
emergency-view-vault = Voir le coffre
emergency-takeover-tooltip = Réinitialiser le mot de passe du propriétaire
emergency-takeover-button = Prendre le contrôle…
emergency-remove-contact-tooltip = Retirer le contact
emergency-leave-question = Renoncer ? Vous perdez l'accès d'urgence à ce compte
emergency-remove-question = Retirer ? { $name } perd l'accès d'urgence
emergency-reject-question = Refuser ? { $name } revient en attente
emergency-invite-title = Inviter un contact d'urgence
emergency-contact-email-label = E-mail du contact
emergency-contact-email-placeholder = nom@example.com
emergency-access-view-hint = Voir : peut lire les éléments de votre coffre une fois l'accès ouvert, sans rien modifier.
emergency-access-takeover-hint = Prise de contrôle : peut définir un nouveau mot de passe principal et prendre le contrôle de votre compte.
emergency-wait-time-hint = Temps dont vous disposez pour refuser une demande avant que l'accès s'ouvre seul.
emergency-send-invite-tooltip = Envoyer l'invitation
emergency-send-invite = Envoyer
emergency-accept-title = Accepter l'invitation
emergency-accept-intro = Quelqu'un vous a invité comme contact d'urgence. Ouvrez l'e-mail et collez ici le lien de son bouton.
emergency-accept-link-prompt = Collez le lien d'invitation de l'e-mail
emergency-accept-link-label = Lien d'invitation
emergency-accept-link-placeholder = https://…/#/accept-emergency?id=…&token=…
emergency-accept = Accepter
emergency-takeover-title = Prendre le contrôle de { $email }
emergency-takeover-warning = C'est irréversible. Le mot de passe principal de { $email } change. Cette personne perdra l'accès tant qu'elle n'utilise pas le nouveau.
emergency-new-master = Nouveau mot de passe principal
emergency-repeat-new-master = Répéter le nouveau mot de passe principal
emergency-set-master-tooltip = Définir le nouveau mot de passe principal
emergency-change-master = Changer le mot de passe principal
emergency-cancel-takeover-tooltip = Annuler la prise de contrôle
emergency-back-to-contact = Retour au contact
emergency-vault-owner-label = Propriétaire du coffre
emergency-unreadable-items-label = Éléments illisibles
emergency-no-readable-items = Aucun élément lisible

## Browser integration status (Settings — Browsers)
browser-status-off = Désactivée
browser-status-on = Activée
browser-status-signed-build = Démarrage impossible : exige l'app signée
browser-status-unhardened = Démarrage impossible : échec du durcissement du processus

## Assign collections panel
assign-ownership-warning = La propriété passe à { $org }. L'élément ne pourra pas revenir dans votre coffre personnel.

## Sidebar entries & reports
sidebar-all-items = Tous les éléments
sidebar-favorites = Favoris
sidebar-types-header = Types
sidebar-folders-header = Dossiers
sidebar-no-folder = Sans dossier
sidebar-reports-header = Rapports
sidebar-send = Send
sidebar-emergency-access = Accès d'urgence
sidebar-archive = Archive
sidebar-trash = Corbeille
sidebar-kind-logins = Identifiants
sidebar-kind-cards = Cartes
sidebar-kind-identities = Identités
sidebar-kind-notes = Notes sécurisées
sidebar-kind-ssh-keys = Clés SSH
sidebar-kind-bank-accounts = Comptes bancaires
sidebar-kind-drivers-licenses = Permis de conduire
sidebar-kind-passports = Passeports
report-exposed = Exposés
report-breached = Piratés
report-reused = Réutilisés
report-weak = Faibles

## Item kinds & viewmodel copy labels
kind-login = Identifiant
kind-note = Note sécurisée
kind-card = Carte
kind-identity = Identité
kind-ssh-key = Clé SSH
kind-bank-account = Compte bancaire
kind-drivers-license = Permis de conduire
kind-passport = Passeport
kind-unsupported = Type non pris en charge
copy-button-label = Copier { $label }
copy-label-username = nom d'utilisateur
copy-label-password = mot de passe
copy-label-totp = TOTP
copy-label-uri = URI
copy-label-notes = notes
copy-label-card-number = numéro de carte
copy-label-security-code = code de sécurité
copy-label-email = e-mail
copy-label-phone = téléphone
copy-label-public-key = clé publique
copy-label-private-key = clé privée
copy-label-field = champ

## Sync & footer status line
sync-not-yet = Pas encore synchronisé
sync-just-now = Synchronisé à l'instant
sync-minutes-ago = Synchronisé il y a { $minutes } min
sync-hours-ago = Synchronisé il y a { $hours } h
sync-days-ago = Synchronisé il y a { $days } j
sync-failed = Échec de synchronisation : { $error }
status-offline-cached = Hors ligne — copie locale
status-line = { $sync } · { $items } · { $ssh }
status-ssh-keys = { $count ->
    [one] Agent SSH : { $count } clé
   *[other] Agent SSH : { $count } clés
}
status-ssh-off = Agent SSH inactif

## Account badges
account-badge-logged-out = déconnecté
account-badge-locked = verrouillé

## Server probe & errors
probe-reachable = Joignable
probe-reachable-software = Joignable · { $software }
server-software-unknown = Inconnu
error-locked = Le coffre est verrouillé
error-logged-out = Non connecté
error-invalid-password = Mot de passe principal incorrect
error-not-found = Élément introuvable
error-no-such-field = Rien à copier
error-read-only = Cet élément est en lecture seule
error-decryption-failed = Échec du déchiffrement
error-storage = Erreur de stockage : { $error }
error-cache-damaged = Le cache local est endommagé ; synchronisez à nouveau
error-logout-single = Déconnecté, mais une étape a échoué : { $error }
error-logout-multiple = Déconnecté, mais { $count } étapes ont échoué
error-sandbox-file-refused = La sandbox de { -app-name } (VAULTKEEPER_LANDLOCK) ne peut pas lire de fichiers hors de ses dossiers : déplacez le fichier dans ~/.cache ou redémarrez sans la sandbox
error-cant-reach-server = Serveur injoignable
error-not-compatible-server = Serveur non compatible avec Bitwarden
error-untrusted-host = Requête bloquée vers un hôte non fiable : { $host }
error-invalid-server-url = URL de serveur non valide
error-server-url-refused = URL de serveur refusée : { $reason }
error-session-expired = Session expirée ; reconnectez-vous
error-tls-failed = Échec de la connexion sécurisée : { $detail }
error-not-valid-url = URL non valide
error-wrong-credentials = E-mail ou mot de passe principal incorrect
error-offline = Hors ligne : le coffre est en lecture seule tant que le serveur est injoignable
error-conflict = Cet élément a été modifié ailleurs depuis son ouverture ; vos modifications n'ont pas été enregistrées
error-kdf-downgrade = Le serveur demande un chiffrement du mot de passe principal plus faible qu'auparavant pour ce compte ; le mot de passe n'a donc pas été envoyé. Si vous l'avez abaissé vous-même, déconnectez ce compte dans vaultkeeper et reconnectez-vous
error-password-change-unconfirmed = Le serveur n'a pas confirmé le changement ; l'un ou l'autre mot de passe peut donc être le bon. Déconnectez-vous et reconnectez-vous avec le nouveau ; si le serveur le refuse, utilisez l'ancien
error-other-server = Ce compte est déjà sur cet appareil avec l'adresse de serveur { $server }. Si votre serveur a changé d'adresse, déconnectez d'abord ce compte, puis connectez-vous ici. Sinon, ne faites pas confiance à ce serveur
error-unverified-address = « { $login } » contient une adresse web qui ne peut pas être vérifiée. Modifiez l'identifiant (restaurez-le d'abord s'il est dans la corbeille), saisissez l'adresse dans le champ vide, enregistrez-le, puis réessayez
error-pin-unavailable = Le déverrouillage par PIN est désactivé pour ce compte. Déverrouillez avec votre mot de passe principal et définissez un PIN dans Réglages
error-account-v2-unsupported = { -app-name } ne peut pas encore ouvrir ce compte : il utilise le chiffrement plus récent de Bitwarden. Mettez { -app-name } à jour, ou utilisez pour l'instant les apps Bitwarden officielles
error-key-algorithm-unsupported = La clé de chiffrement de ce compte utilise un algorithme que { -app-name } ne prend pas en charge ({ $alg })
error-account-keys-tampered = Le serveur a envoyé des clés de compte dont la signature n'est pas valide ; le coffre n'a donc pas été déverrouillé. Contactez l'administrateur du serveur
error-account-keys-changed = Les clés de chiffrement de votre compte ont changé sur un autre appareil. Déverrouillez à nouveau avec votre mot de passe principal
error-item-date-invalid = Cet élément contient une date que le nouveau format ne peut pas stocker ; il n'a donc pas été enregistré. Modifiez-le dans l'app Bitwarden officielle
error-security-version-newer = Le niveau de sécurité de ce compte (version { $version }) est plus récent que ce que { -app-name } prend en charge ; le coffre est donc en lecture seule
error-item-newer-format = Cet élément a été enregistré dans un format plus récent. Modifiez-le dans l'app Bitwarden officielle
error-emergency-takeover-v2 = La prise de contrôle d'un compte avec le nouveau chiffrement n'est pas encore possible. Utilisez l'app Bitwarden officielle
error-upgrade-blocked = Le compte n'a pas été migré vers le nouveau chiffrement : { $reason }
error-upgrade-syncing = La migration vers le nouveau chiffrement se termine ; les modifications ne peuvent pas encore être enregistrées. Elles le pourront une fois le coffre synchronisé, ce qui se fait tout seul dès que le serveur est joignable
error-upgrade-unfinished = La migration vers le nouveau chiffrement n'est pas terminée ; les modifications ne peuvent pas encore être enregistrées. Ouvrez Réglages › Général et cliquez sur Migrer pour la terminer
upgrade-blocked-old-attachments = un élément a une pièce jointe dans un ancien format ; ouvrez-le dans l'app Bitwarden officielle et enregistrez à nouveau la pièce jointe
upgrade-blocked-private-key = la clé privée du compte ne peut pas être ouverte
upgrade-blocked-items-unreadable = certains éléments ne peuvent pas être déchiffrés
upgrade-blocked-no-master-password = le compte n'a pas de mot de passe principal
upgrade-blocked-account-recovery = le compte est inscrit à la récupération de compte d'une organisation
upgrade-blocked-emergency-access = le compte donne un accès d'urgence à quelqu'un
upgrade-blocked-item-not-convertible = un élément contient des données que le nouveau format ne peut pas stocker, comme une date inhabituelle
item-newer-format = Élément enregistré par une version plus récente de Bitwarden

## Scheduled backups status & tray warnings
backup-tray-not-set-up = Sauvegardes non configurées — ouvrir Réglages
backup-tray-failed = Échec de la sauvegarde : { $error }
backup-tray-no-backup-yet = Aucune sauvegarde — déverrouillez pour sauvegarder
backup-tray-days-ago = Dernière sauvegarde il y a { $days } jours
backup-tray-skipped = La dernière sauvegarde a omis { $count } éléments, adresses web ou fichiers illisibles
backup-password-mismatch = Les mots de passe diffèrent
backup-password-too-short = Utilisez au moins 8 caractères
backup-status-failed = Échec de la dernière sauvegarde : { $error }
backup-status-set-password = Définissez un mot de passe de sauvegarde pour commencer
backup-status-none-yet = Aucune sauvegarde
backup-status-today = Dernière sauvegarde aujourd'hui, { $time }
backup-status-at = Dernière sauvegarde : { $time }
sidebar-collections-header = Collections
sidebar-kind-other = Autres

## Settings timeout labels
settings-minutes = { $count ->
    [one] { $count } minute
   *[other] { $count } minutes
}
settings-after-seconds = Après { $seconds } s
settings-never = Jamais

## Send views & forms
send-preset-1h = 1 heure
send-preset-1d = 1 jour
send-preset-2d = 2 jours
send-preset-3d = 3 jours
send-preset-7d = 7 jours
send-preset-14d = 14 jours
send-preset-30d = 30 jours
send-span-under-minute = moins d'une minute
send-span-minutes = { $count } min
send-span-hours = { $count } h
send-span-days = { $count ->
    [one] { $count } jour
   *[other] { $count } jours
}
send-unavailable-disabled = Désactivé
send-unavailable-pending-deletion = Suppression en attente
send-unavailable-expired = Expiré
send-unavailable-view-limit = Limite de vues atteinte
send-views-of = { $count } sur { $max }
send-views-count = { $count ->
    [one] { $count } vue
   *[other] { $count } vues
}
send-subtitle-deletes-in = Suppression dans { $span }
send-subtitle-views = { $count }/{ $max } vues
send-subtitle-password = mot de passe
send-kind-text = Send de texte
send-kind-file = Send de fichier
send-kind-other = Send
send-status-link-works = Le lien fonctionne
send-deletion-in = { $date } (dans { $span })
send-deletion-keep = Garder · { $date }
send-err-name-required = Donnez un nom au Send
send-err-text-required = Saisissez le texte à partager
send-err-max-views = Le maximum de vues doit être un entier d'au moins 1

## Emergency access views
emergency-not-invitation = Ce n'est pas un lien d'invitation d'accès d'urgence
emergency-empty-invitation = Collez le lien d'invitation de l'e-mail
emergency-days = { $count ->
    [one] { $count } jour
   *[other] { $count } jours
}
emergency-status-invited = Invité
emergency-status-accepted = Accepté
emergency-status-confirmed = Confirmé
emergency-status-recovery-initiated = Récupération demandée
emergency-status-recovery-approved = Récupération approuvée
emergency-remove-label-remove = Retirer
emergency-remove-label-leave = Renoncer
emergency-notice-asked = { $name } a demandé l'accès
emergency-info-waiting-accept = En attente que { $name } accepte l'invitation reçue par e-mail
emergency-info-waiting-confirm = En attente de confirmation par { $name }
emergency-info-waiting-recovery = En attente : l'accès s'ouvre après { $wait } sauf accord plus tôt
emergency-info-approved = { $name } a approuvé votre demande
emergency-group-trusted = Contacts de confiance
emergency-empty-trusted = Personne ne peut encore récupérer votre compte
emergency-group-granted = Ils vous font confiance
emergency-empty-granted = Personne ne vous a encore désigné
emergency-err-invite-empty = Saisissez l'adresse e-mail du contact
emergency-err-invite-invalid = Cela ne ressemble pas à une adresse e-mail
emergency-err-password-empty = Saisissez le nouveau mot de passe principal
emergency-err-password-mismatch = Les mots de passe ne correspondent pas
emergency-err-password-short = Le mot de passe principal doit avoir au moins 12 caractères

## Refusal notification
refusal-summary = Vaultkeeper n'a pas démarré

## Item fields & edit errors
field-name = Nom
field-title = Civilité
field-first-name = Prénom
field-middle-name = Deuxième prénom
field-full-name = Nom complet
field-last-name = Nom
field-company = Société
field-email = E-mail
field-phone = Téléphone
field-address = Adresse
field-address-1 = Adresse 1
field-address-2 = Adresse 2
field-address-3 = Adresse 3
field-city = Ville
field-state = État / Région
field-postal-code = Code postal
field-country = Pays
field-username = Utilisateur
field-password = Mot de passe
field-totp = TOTP
field-totp-key = Clé d'authentification (TOTP)
field-uri = URI
field-uri-numbered = URI { $number }
field-url = URL
field-ssn = N° de sécu
field-passport = Passeport
field-passport-number = N° de passeport
field-license = Permis
field-license-number = N° de permis
field-cardholder = Titulaire
field-cardholder-name = Nom du titulaire
field-brand = Marque
field-number = Numéro
field-expires = Expire
field-exp-month = Mois d'expiration
field-exp-year = Année d'expiration
field-security-code = Code de sécurité
field-public-key = Clé publique
field-private-key = Clé privée
field-fingerprint = Empreinte
field-notes = Notes
field-custom-field = Champ personnalisé
field-ssh-approval = Accord SSH
detail-ssh-approval-forwarded = Non demandé, transfert d'agent compris
detail-ssh-approval-only = Non demandé (sauf transfert d'agent)
detail-checkbox-checked = Coché
detail-checkbox-unchecked = Décoché
detail-linked = Lié : { $field }
detail-linked-unknown = Lié à un champ inconnu
edit-err-name-required = Le nom est obligatoire
edit-err-custom-name-required = Le champ doit avoir un nom
edit-err-reserved-custom-name = Ce nom de champ est réservé aux options ci-dessous
edit-err-unsupported = Ce type d'élément n'est pas modifiable

## Password breach notice
report-breach-with-date = Fuite chez { $title } le { $date } · mot de passe défini : { $set }. Changez-le.
report-breach-unknown-date = Fuite chez { $title } le { $date } · le coffre ignore quand ce mot de passe a été défini. Changez-le si vous ne l'avez pas fait depuis la fuite.

## Server URL validation
server-url-http-warning = http non chiffré : à utiliser uniquement sur un réseau local de confiance ou pour des tests.
server-url-err-empty = Saisissez l'URL du serveur
server-url-err-invalid = URL non valide
server-url-err-insecure-public = Utilisez https:// — http n'est permis que pour localhost et les réseaux privés
server-url-err-unsupported-scheme = Seules les URL https:// sont prises en charge

## Shortcut recorder notices
hotkey-unavailable-macos = Ce raccourci est utilisé par une autre app ou réservé par macOS. Choisissez-en un autre.
hotkey-unavailable-windows = Ce raccourci est utilisé par une autre app ou réservé par Windows. Choisissez-en un autre.
hotkey-unavailable-other = Ce raccourci est utilisé par une autre app ou réservé par votre bureau. Choisissez-en un autre.
hotkey-altgr-warning = Ctrl+Alt équivaut à AltGr sur certains claviers et peut empêcher de taper des caractères comme @. Pensez à ajouter Maj.
hotkey-err-needs-modifier = Ajoutez { $modifiers } au raccourci
hotkey-err-unsupported-key = Cette touche ne peut pas être un raccourci global

## Auth & Login controllers
auth-provider-authenticator = Authentificateur
auth-provider-email = E-mail
auth-provider-recovery-code = Code de récupération
auth-provider-yubikey = YubiKey OTP
auth-provider-duo = Duo
auth-provider-duo-org = Duo (organisation)
auth-hint-yubikey = Cliquez dans le champ, branchez votre YubiKey et touchez-la : elle saisit le code.
auth-hint-duo = Approuvez la connexion dans Duo, puis copiez l'adresse de la page finale du navigateur et collez-la ici. Si le navigateur propose d'ouvrir Bitwarden, refusez.
auth-wrong-pin = { $count ->
    [one] PIN incorrect · encore { $count } essai avant désactivation du PIN
   *[other] PIN incorrect · encore { $count } essais avant désactivation du PIN
}
auth-wrong-password-attempt = Mot de passe principal incorrect (essai { $attempts }) · vérifiez Verr. Maj et réessayez
auth-biometric-failed = Échec de { $biometric } : { $error } · utilisez votre mot de passe principal
auth-enter-credentials = Saisissez votre e-mail et votre mot de passe principal
auth-hint-enter-email = Saisissez d'abord votre e-mail
auth-hint-sent = Si ce compte a un indice de mot de passe, le serveur l'envoie par e-mail à { $email }
auth-hint-shown = Indice de mot de passe de { $email } : { $hint }
auth-enter-code = Saisissez le code
auth-paste-duo-url = Collez l'adresse complète de la page où Duo a envoyé votre navigateur
auth-unsupported-2fa = Ce compte exige une méthode en deux étapes que Vaultkeeper ne prend pas encore en charge
auth-enter-email = Saisissez votre e-mail
auth-duo-no-prompt = Le serveur n'a pas envoyé de demande Duo utilisable
auth-duo-no-browser = Impossible d'ouvrir le navigateur

## Auto-type toasts
autotype-accessibility-needed = Autorisez Vaultkeeper dans Réglages Système → Confidentialité et sécurité → Accessibilité, puis réessayez
autotype-no-target = Aucune app où saisir : ouvrez Quick Panel depuis cette app
autotype-keys-held = Relâchez les touches du raccourci et réessayez
autotype-no-password = Cet identifiant n'a pas de mot de passe à saisir
autotype-locked-while-typing = Saisie auto arrêtée : le coffre s'est verrouillé
autotype-control-characters = Le champ « { $field } » de cet identifiant contient des caractères de contrôle (comme un saut de ligne) et n'a pas été saisi, pour éviter des frappes inattendues
autotype-field-username = nom d'utilisateur
autotype-field-password = mot de passe

## Browser prompts
browser-another-site = un autre site
browser-confirm-other-site = { $item } est enregistré pour { $savedHost }, pas { $pageHost }. Remplir quand même ici ?
browser-wrong-password = Mot de passe principal incorrect · réessayez
browser-password-check-failed = Impossible de vérifier le mot de passe · réessayez
browser-new-login-choice = Nouvel identifiant

## Clipboard & copy feedback
copy-waiting-permission = En attente de l'accès au presse-papiers : dans la fenêtre du système, activez « Autoriser l'interaction à distance », puis cliquez sur « Partager »
copy-waiting-clipboard = En attente du presse-papiers…
copy-nothing = Rien à copier
copy-copied = Copié : { $label }
copy-failed = Échec de la copie : { $error }
copy-label-generated-password = mot de passe généré

## Generated passwords list
generated-saved-login = Enregistré comme identifiant. Ajoutez le nom d'utilisateur dans le coffre.
generated-password-copied = Mot de passe copié
generated-copy-failed = Copie impossible : { $error }
generated-save-failed = Enregistrement impossible : { $error }
generated-remove-failed = Retrait impossible : { $error }
generated-age-just-now = À l'instant
generated-age-minutes = il y a { $count } min
generated-age-hours = il y a { $count } h

## Login requests
login-request-confirmed = Connexion confirmée
login-request-denied = Connexion refusée

## Reprompt
reprompt-confirm-in-manager-mac = Ouvrez la fenêtre principale (⌘O) pour confirmer votre mot de passe principal
reprompt-confirm-in-manager-other = Ouvrez la fenêtre principale (Ctrl+O) pour confirmer votre mot de passe principal

## App-wide toasts
toast-offline = Hors ligne — copie locale affichée
toast-synced = Coffre synchronisé
toast-settings-reset = Les réglages étaient illisibles et ont été réinitialisés ; l'ancien fichier est conservé sous settings.json.broken

## Manager list, empty states & actions
manager-empty-checking = Vérification des mots de passe…
manager-empty-exposed-unchecked = Non vérifiés dans les fuites connues
manager-empty-breached-unavailable = La liste des sites piratés n'est pas disponible
manager-empty-nothing-found = Rien trouvé
manager-empty-trash = La corbeille est vide
manager-empty-archive = L'archive est vide
manager-empty-ssh = Aucune clé SSH
manager-collections-saved = Collections enregistrées
manager-moved-to-org = Déplacé vers l'organisation

## Manager batch actions
batch-moving-to = { $count ->
    [one] Déplacement de { $count } élément vers { $folder }…
   *[other] Déplacement de { $count } éléments vers { $folder }…
}
batch-removing-from-folders = { $count ->
    [one] Retrait de { $count } élément de son dossier…
   *[other] Retrait de { $count } éléments de leurs dossiers…
}
batch-trashing = { $count ->
    [one] Mise à la corbeille de { $count } élément…
   *[other] Mise à la corbeille de { $count } éléments…
}
batch-restoring = { $count ->
    [one] Restauration de { $count } élément…
   *[other] Restauration de { $count } éléments…
}
batch-archiving = { $count ->
    [one] Archivage de { $count } élément…
   *[other] Archivage de { $count } éléments…
}
batch-unarchiving = { $count ->
    [one] Désarchivage de { $count } élément…
   *[other] Désarchivage de { $count } éléments…
}
batch-deleting = { $count ->
    [one] Suppression définitive de { $count } élément…
   *[other] Suppression définitive de { $count } éléments…
}
batch-done-moved = { $count ->
    [one] { $count } élément déplacé
   *[other] { $count } éléments déplacés
}
batch-done-partial-moved = { $count ->
    [one] { $count } élément déplacé ; { $left } modifiés ailleurs ou déjà traités
   *[other] { $count } éléments déplacés ; { $left } modifiés ailleurs ou déjà traités
}
batch-done-trashed = { $count ->
    [one] À la corbeille : { $count } élément
   *[other] À la corbeille : { $count } éléments
}
batch-done-partial-trashed = { $count ->
    [one] À la corbeille : { $count } élément ; { $left } modifiés ailleurs ou déjà traités
   *[other] À la corbeille : { $count } éléments ; { $left } modifiés ailleurs ou déjà traités
}
batch-done-restored = { $count ->
    [one] { $count } élément restauré
   *[other] { $count } éléments restaurés
}
batch-done-partial-restored = { $count ->
    [one] { $count } élément restauré ; { $left } modifiés ailleurs ou déjà traités
   *[other] { $count } éléments restaurés ; { $left } modifiés ailleurs ou déjà traités
}
batch-done-archived = { $count ->
    [one] { $count } élément archivé
   *[other] { $count } éléments archivés
}
batch-done-partial-archived = { $count ->
    [one] { $count } élément archivé ; { $left } modifiés ailleurs ou déjà traités
   *[other] { $count } éléments archivés ; { $left } modifiés ailleurs ou déjà traités
}
batch-done-unarchived = { $count ->
    [one] { $count } élément désarchivé
   *[other] { $count } éléments désarchivés
}
batch-done-partial-unarchived = { $count ->
    [one] { $count } élément désarchivé ; { $left } modifiés ailleurs ou déjà traités
   *[other] { $count } éléments désarchivés ; { $left } modifiés ailleurs ou déjà traités
}
batch-done-deleted = { $count ->
    [one] Supprimé définitivement : { $count } élément
   *[other] Supprimés définitivement : { $count } éléments
}
batch-done-partial-deleted = { $count ->
    [one] Supprimé définitivement : { $count } élément ; { $left } modifiés ailleurs ou déjà traités
   *[other] Supprimés définitivement : { $count } éléments ; { $left } modifiés ailleurs ou déjà traités
}

## Manager detail & edit
detail-offline-changes = Hors ligne : modifications impossibles sans serveur
detail-attachments-need-server = Les pièces jointes exigent le serveur
detail-saving-file = Enregistrement de { $name }…
detail-deleting-file = Suppression de { $name }…
detail-uploading-file = Envoi de { $name }…
edit-offline-save = Hors ligne : enregistrement impossible sans serveur
edit-conflict-hint = { $message } · Annulez pour charger la dernière version
edit-clone-name = { $name } - copie
edit-clone-notice-passkey = La passkey n'est pas copiée
edit-clone-notice-both = Les pièces jointes et la passkey ne sont pas copiées
edit-clone-notice-attachments = Les pièces jointes ne sont pas copiées
edit-title-new-login = Nouvel identifiant
edit-title-edit-login = Modifier l'identifiant
edit-title-new-note = Nouvelle note sécurisée
edit-title-edit-note = Modifier la note sécurisée
edit-title-new-card = Nouvelle carte
edit-title-edit-card = Modifier la carte
edit-title-new-identity = Nouvelle identité
edit-title-edit-identity = Modifier l'identité
edit-title-new-ssh-key = Nouvelle clé SSH
edit-title-edit-ssh-key = Modifier la clé SSH
edit-title-new-bank-account = Nouveau compte bancaire
edit-title-edit-bank-account = Modifier le compte bancaire
edit-title-new-drivers-license = Nouveau permis de conduire
edit-title-edit-drivers-license = Modifier le permis de conduire
edit-title-new-passport = Nouveau passeport
edit-title-edit-passport = Modifier le passeport
edit-title-new-unsupported = Nouvel élément (type inconnu)
edit-title-edit-unsupported = Modifier l'élément (type inconnu)

## Manager emergency access toasts
emergency-offline-write = L'accès d'urgence ne peut pas être modifié hors ligne
emergency-role-trusted = Peut récupérer votre compte
emergency-role-granted = Vous pouvez récupérer son compte
emergency-invite-resent = Invitation renvoyée
emergency-access-approved = Accès approuvé
emergency-request-rejected = Demande refusée
emergency-access-requested = Accès demandé
emergency-left = Accès abandonné
emergency-contact-removed = Contact retiré
emergency-contact-confirmed = Contact confirmé
emergency-changes-saved = Modifications enregistrées
emergency-invite-sent = Invitation envoyée
emergency-invite-accepted = Invitation acceptée. En attente de confirmation du contact
emergency-master-changed = Mot de passe principal changé
emergency-vault-unreadable = { $count ->
    [one] { $count } élément n'a pas pu être déchiffré
   *[other] { $count } éléments n'ont pas pu être déchiffrés
}
emergency-vault-owner-title = Coffre de { $owner }

## Manager history
history-copy-label-old-password = ancien mot de passe
history-password-restored = Mot de passe restauré · le précédent est dans l'historique

## Manager new folder
folder-creating-and-moving = { $count ->
    [one] Création de { $name } et déplacement de { $count } élément…
   *[other] Création de { $name } et déplacement de { $count } éléments…
}
folder-moved-to-new = Déplacé vers le nouveau dossier { $folder }
folder-moved = { $count ->
    [one] { $count } élément déplacé vers { $folder }
   *[other] { $count } éléments déplacés vers { $folder }
}
folder-moved-new = { $count ->
    [one] { $count } élément déplacé vers le nouveau dossier { $folder }
   *[other] { $count } éléments déplacés vers le nouveau dossier { $folder }
}
folder-moved-partial = { $count ->
    [one] { $count } élément déplacé vers { $folder } ; { $left } modifiés ailleurs ou déjà traités
   *[other] { $count } éléments déplacés vers { $folder } ; { $left } modifiés ailleurs ou déjà traités
}
folder-moved-new-partial = { $count ->
    [one] { $count } élément déplacé vers le nouveau dossier { $folder } ; { $left } modifiés ailleurs ou déjà traités
   *[other] { $count } éléments déplacés vers le nouveau dossier { $folder } ; { $left } modifiés ailleurs ou déjà traités
}
folder-created-move-failed = { $folder } créé, mais le déplacement a échoué : { $error }
folder-create-failed = Impossible de créer le dossier : { $error }

## Manager report warnings
report-exposed-unchecked = Impossible de vérifier les mots de passe dans les fuites connues
report-sites-unchecked = Impossible de charger la liste des sites piratés
report-sites-stale = Impossible d'actualiser la liste des sites piratés ; celle du { $date } est utilisée

## Manager Sends
send-save-or-cancel-first = Enregistrez ou annulez d'abord le Send
send-copy-label-link = Lien du Send
send-copy-label-text = Texte du Send
send-offline-write = Les Sends ne peuvent pas être modifiés hors ligne
send-only-text-editable = Seuls les Sends de texte sont modifiables ici
send-save-or-cancel-edit-first = Enregistrez ou annulez d'abord la modification
send-form-already-open = Un formulaire de Send est déjà ouvert. Enregistrez-le ou annulez-le, puis relancez vaultkeeper send
send-edit-title = Modifier le Send
send-new-title = Nouveau Send
send-views-hint = Ouvert jusqu'ici : { $views }
send-choose-regular-file = Choisissez un fichier ordinaire à partager
send-file-too-large = Les Sends de fichiers sont limités à 100 Mo
send-file-unreadable = Impossible de lire le fichier choisi
send-choose-file-error = Choisissez un fichier à partager
send-created-copied = Send créé · lien copié

## Manager share & trash & sidebar
share-copy-label-link = Lien de partage
share-copied-toast = { $shown } a été copié dans le presse-papiers
trash-empty-none = Rien de supprimé : les éléments restants sont en lecture seule
trash-empty-done = { $count ->
    [one] { $count } élément supprimé définitivement
   *[other] { $count } éléments supprimés définitivement
}
sidebar-offline-folders = Les dossiers ne peuvent pas être modifiés hors ligne

## Settings — Backup
settings-backup-unchanged = Rien n'a changé depuis la dernière sauvegarde
settings-backup-saved-both = { $file } et { $attachments } enregistrés
settings-backup-saved-one = { $file } enregistré
settings-backup-left-out = { $saved }. Omis car illisibles ou non vérifiables : { $items } éléments ou adresses web et { $attachments } pièces jointes
settings-backup-restored = Ajoutés : { $items } éléments, { $folders } dossiers et { $attachments } pièces jointes
# Two sentences of one restore result.
settings-backup-sentences = { $first }. { $second }
settings-backup-already-present = Déjà dans le coffre : { $count }
settings-backup-in-trash = Dans la corbeille : { $count } (à restaurer de là)
settings-backup-restore-left-out = Omis car illisibles ou sans correspondance : { $items } éléments et { $attachments } pièces jointes
settings-backup-attachments-missing = Le zip des pièces jointes est introuvable à côté de la sauvegarde sous son nom d'origine
settings-backup-restore-stopped = Arrêt : { $reason } ; choisissez de nouveau le fichier pour continuer. { $summary }
settings-backup-enter-master = Saisissez votre mot de passe principal
settings-backup-failed = Échec de la sauvegarde : { $error }
settings-backup-enter-password = Saisissez le mot de passe du fichier
settings-backup-wrong-password = Mot de passe incorrect pour ce fichier
settings-backup-password-required = Saisissez le mot de passe utilisé pour ce fichier
settings-backup-restore-failed = Impossible d'ajouter les éléments : { $error }

## Settings — Browsers
settings-browser-idle-hint = Inutilisé depuis 3 mois
settings-browser-last-used = Dernière utilisation : { $time }
settings-browser-never-used = Jamais utilisé
settings-browser-not-used-since-update = Inutilisé depuis la mise à jour
settings-browser-unverifiable = Vérification impossible sur ce système : ne se connecte que si les navigateurs non vérifiés sont autorisés
settings-browser-safari-note = Activez aussi { -app-name } dans Safari → Réglages → Extensions

## Settings — General, Appearance, SSH, CLI, Security
settings-tray-icon-label = Icône de la barre système
settings-menu-bar-icon-label = Icône de la barre des menus
settings-cli-path-hint = Copiez et collez cette commande dans votre terminal (sh, Bash ou Zsh). Elle ajoute Vaultkeeper au PATH de ce shell (dans fish, passez le même dossier à fish_add_path). Pour l'avoir dans les nouveaux terminaux, ajoutez la commande au fichier de démarrage du shell. Lancez-la aussi dans le shell de l'agent s'il en utilise un autre. Puis lancez vaultkeeper --help.
settings-cli-path-hint-configured = { $file } met déjà vaultkeeper dans le PATH ; les nouveaux terminaux de ce shell le trouvent donc. Pour un autre shell, ou celui d'un agent qui ne lit pas ce fichier, ajoutez cette commande à son fichier de démarrage. Puis lancez vaultkeeper --help.
settings-checking = Vérification…
settings-auto-update-linux = Cherche chaque jour une nouvelle version et renvoie vers sa page quand elle sort
settings-copy-ssh-config = lignes de configuration SSH
settings-copy-socket-path = chemin du socket
settings-copy-cli-command = commande d'installation CLI
settings-biometric-unlock-to-enroll = Déverrouillez le coffre pour activer { $biometric }
settings-pin-mismatch = Les PIN diffèrent
settings-pin-too-short = Utilisez au moins 4 caractères
settings-pin-too-long = Utilisez 64 caractères au plus
settings-pin-saved = PIN enregistré
settings-pin-removed = PIN retiré
settings-windows-ssh-hint = OpenSSH de Windows (ssh.exe) utilise ce pipe de lui-même ; arrêtez et désactivez d'abord le service « OpenSSH Authentication Agent ». Git pour Windows a besoin de core.sshCommand = C:/Windows/System32/OpenSSH/ssh.exe, et WSL d'un relais comme npiperelay.
settings-updates-managed = Géré par { $manager } — lancez { $command }

## Settings — Shortcuts
settings-hotkey-slot-quick = Quick Panel
settings-hotkey-slot-generator = Générateur de mots de passe
settings-hotkey-slot-send = Nouveau Send
settings-hotkey-hyprland-not-bound = Pas encore attribué. Ajoutez la ligne ci-dessous à votre configuration Hyprland.
settings-hotkey-hyprland-lua-hint = Ajoutez à ~/.config/hypr/bindings.lua, puis lancez hyprctl reload (Hyprland n'a pas de fenêtre de raccourcis pour les apps) :
settings-hotkey-hyprland-global-hint = Ajoutez à votre configuration Hyprland, puis lancez hyprctl reload (Hyprland n'a pas de fenêtre de raccourcis pour les apps) :
settings-hotkey-pending = En attente de votre confirmation du raccourci dans la fenêtre du bureau (peut-être derrière d'autres fenêtres).
settings-hotkey-unassigned = Pas encore attribué par votre bureau. Utilisez « Modifier dans les réglages système… ».
settings-hotkey-assigned = Votre bureau utilise : { $trigger }
settings-hotkey-manual-sway = Ce bureau ne peut pas enregistrer de raccourcis globaux pour les apps. Ajoutez à votre configuration Sway :
settings-hotkey-manual-hyprland = Ce bureau ne peut pas enregistrer de raccourcis globaux pour les apps. Ajoutez à votre configuration Hyprland :
settings-hotkey-manual-omarchy = Ce bureau ne peut pas enregistrer de raccourcis globaux pour les apps. Ajoutez à ~/.config/hypr/bindings.lua :
settings-hotkey-manual-other = Ce bureau ne peut pas enregistrer de raccourcis globaux pour les apps. Associez `vaultkeeper search` (et `vaultkeeper generator` ou `vaultkeeper send`) à des touches dans les réglages clavier de votre bureau.
settings-hotkey-copy-lines = lignes de raccourcis
settings-hotkey-quick-required = Quick Panel a besoin d'un raccourci
settings-hotkey-already-used = Déjà utilisé pour : { $slot }

## SSH approval prompt & remembered keys
ssh-remember-ask = Toujours demander
ssh-remember-5m = Pendant 5 minutes
ssh-remember-5m-short = 5 min
ssh-remember-15m = Pendant 15 minutes
ssh-remember-15m-short = 15 min
ssh-remember-30m = Pendant 30 minutes
ssh-remember-30m-short = 30 min
ssh-remember-1h = Pendant 1 heure
ssh-remember-1h-short = 1 heure
ssh-remember-until-lock = Jusqu'au verrouillage
ssh-remember-until-lock-short = jusqu'au verrouillage
ssh-process-pid = { $process } (pid { $pid })
ssh-until-today = jusqu'à { $time }
ssh-until-tomorrow = jusqu'à demain { $time }
ssh-until-date = jusqu'au { $date } { $time }
ssh-until-forwarding = { $when } · transfert

## Security key (WebAuthn 2FA)
security-key-label = Clé de sécurité
security-key-prompt-windows = Suivez l'invite de Windows
security-key-prompt-other = Branchez votre clé de sécurité et touchez-la, ou approchez-la du lecteur NFC
security-key-prompt-bluetooth = Allumez votre clé Bluetooth et appuyez sur son bouton. Jumelez-la d'abord dans les réglages Bluetooth du système.
security-key-enter-pin = Saisissez le PIN de la clé de sécurité
security-key-checking-pin = Vérification du PIN…
security-key-no-challenge = Le serveur n'a pas envoyé de défi utilisable pour la clé
security-key-touch = Touchez votre clé de sécurité
security-key-choose-key = Plusieurs clés sont branchées : touchez celle à utiliser
security-key-enter-your-pin = Saisissez le PIN de votre clé de sécurité
security-key-wrong-pin-left = PIN incorrect, encore { $left } essais
security-key-wrong-pin-retry = PIN incorrect, réessayez
security-key-unavailable-mac = Les clés de sécurité sont inutilisables sur ce Mac
security-key-unavailable-pc = Les clés de sécurité sont inutilisables sur ce PC
security-key-unavailable-computer = Les clés de sécurité sont inutilisables sur cet ordinateur

## Security / Protection catalog & controller
security-status-updated = État de protection actualisé
security-copy-command = cette commande
security-copy-install-command = la commande d'installation
security-copy-label-details = détails de protection
security-enroll-no-binary = Version introuvable : { $error }
security-enroll-waiting = En attente du mot de passe administrateur…
security-enroll-done = Cette version est inscrite
security-enroll-failed = Non inscrite : { $error }
security-group-memory = MÉMOIRE
security-group-stored-secrets = SECRETS STOCKÉS
security-group-isolation = ISOLATION
security-group-session = SESSION
security-group-desktop = INTÉGRATION AU BUREAU · non comptée ci-dessus
security-level-active = Active
security-level-limited = Limitée
security-level-off = Inactive
security-level-missing = Absente
security-action-enroll = Inscrire…
security-action-install = Installer…
security-accessible-row = { $title }, { $level }. { $detail }
security-summary-all-one = 1 protection active
security-summary-all = Les { $total } protections sont actives
security-summary-some = { $active ->
    [one] { $active } protection active sur { $total }
   *[other] { $active } protections actives sur { $total }
}
security-summary-limited = · { $count } limitées
security-summary-off = · { $count } inactives
security-summary-missing = · { $count } absentes
security-section-attention = À VÉRIFIER

## Protection catalog rows
prot-key-memory-title = Clés de chiffrement en mémoire
prot-key-memory-protects = Garde vos clés hors de portée des autres programmes, du swap et des vidages mémoire tant que le coffre est déverrouillé.
prot-key-memory-none = Aucune mémoire protégée disponible.
prot-key-memory-memfd = Les clés sont dans une mémoire que même les outils du noyau ne peuvent pas lire.
prot-key-memory-keyctl = Les clés sont dans le trousseau du noyau : à l'abri du swap, mais moins isolées qu'en mémoire secrète.
prot-key-memory-mlock = Les clés sont verrouillées en mémoire normale : à l'abri du swap seulement.

prot-memory-read-title = Lecture de la mémoire par d'autres programmes
prot-memory-read-protects = Empêche les autres programmes lancés sous votre compte de lire la mémoire de Vaultkeeper ou d'y attacher un débogueur.
prot-memory-read-active = Vaultkeeper est fermé aux débogueurs et aux vidages mémoire.
prot-not-in-effect = Non appliquée :
prot-not-available = Indisponible :

prot-bpf-title = Protection contre les autres programmes
prot-bpf-protects = Empêche les programmes que vous lancez, même sous votre compte, de lire les fichiers de Vaultkeeper, de parler à ses sockets ou de lire sa mémoire.
prot-bpf-active = Active. Seule cette version de Vaultkeeper peut ouvrir son dossier, utiliser ses sockets ou s'y attacher.
prot-bpf-not-installed = Inactive. Facultative ; exige une installation unique en administrateur.
prot-bpf-not-enrolled = Installée, mais cette version de Vaultkeeper n'est pas encore inscrite, comme après une mise à jour.
prot-bpf-not-registered = Installée, mais vos dossiers ne sont pas encore protégés : Vaultkeeper les enregistre à son démarrage.

prot-secret-files-title = Données de connexion sur le disque
prot-secret-files-protects = Garde les jetons de connexion illisibles si quelqu'un copie vos fichiers ou votre disque.
prot-secret-files-tpm = Chiffrées, et la clé est liée à la puce de sécurité (TPM) de cet ordinateur.
prot-secret-files-host = Chiffrées, avec une clé liée à cette installation du système, pas à une puce de sécurité. Une copie du disque entier contient encore la clé.
prot-secret-files-unknown = Chiffrées et liées à cet ordinateur, mais le type de clé n'a pas pu être lu.
prot-secret-files-unreachable = Le service d'identifiants du système (systemd-creds) a redémarré ; Vaultkeeper pourra le joindre après son propre redémarrage.
prot-secret-files-unreachable-manual = Le service d'identifiants du système (systemd-creds) a redémarré ; Vaultkeeper pourra le joindre quand vous l'aurez redémarré.
prot-secret-files-failing = Les jetons de connexion ne peuvent être ni lus ni enregistrés pour le moment.
prot-secret-files-no-creds = Chiffrées, mais pas liées à cet ordinateur : systemd-creds est inutilisable.

prot-sandbox-title = Sandbox de l'app
prot-sandbox-protects = Limite les fichiers et programmes que Vaultkeeper peut toucher, pour qu'un bug ne permette pas d'atteindre vos clés SSH ou votre profil de navigateur.
prot-sandbox-full = Active. Vaultkeeper n'accède qu'à ses fichiers et au système.
prot-sandbox-partial = Active, mais ce noyau n'applique qu'une partie des règles (Landlock ABI { $abi }).
prot-sandbox-not-requested = Inactive. Facultative pour l'instant, car elle bloque aussi l'ouverture de fichiers hors des dossiers de Vaultkeeper.
prot-sandbox-no-landlock = Vous l'avez demandée, mais ce noyau n'a pas Landlock.
prot-sandbox-failed-prefix = Vous l'avez demandée, mais elle n'a pas pu être appliquée :

prot-kernel-title = Qui se connecte
prot-kernel-protects = Vérifie quel programme est à l'autre bout de chaque connexion (navigateur, ligne de commande, SSH), pour que rien ne se fasse passer pour Vaultkeeper.
prot-kernel-none = Ce noyau ne peut pas identifier les programmes qui se connectent.
prot-kernel-peer-pidfd = Les programmes sont identifiés par un contrôle plus ancien (noyau antérieur à 6.13).
prot-kernel-pidfd-get-info = Chaque programme est identifié directement par le noyau.

prot-runtime-dir-title = Dossier privé pour les connexions
prot-runtime-dir-protects = Garde les connexions internes de Vaultkeeper dans un dossier que seul votre compte peut ouvrir, effacé à la déconnexion.
prot-runtime-dir-active = Utilise le dossier privé de votre session.
prot-runtime-dir-off = Aucun dossier privé de session.

prot-wayland-title = Isolation de l'écran et du clavier
prot-wayland-protects = Les autres apps ne peuvent ni enregistrer vos frappes ni lire les fenêtres de Vaultkeeper, ce que l'ancien système X11 permettait.
prot-wayland-active = Dans une session Wayland.
prot-wayland-off = Pas une session Wayland.

prot-clipboard-title = Mots de passe copiés
prot-clipboard-protects = Garde les mots de passe copiés hors de l'historique du presse-papiers et les efface après le délai choisi.
prot-clipboard-off = La copie est indisponible.
prot-clipboard-secret = Les copies sont marquées secrètes ; les gestionnaires de presse-papiers les ignorent.
prot-clipboard-portal = Les copies passent par l'autorisation de presse-papiers du bureau.
prot-clipboard-plain = Les copies utilisent le presse-papiers normal : une app d'historique peut les enregistrer. Elles sont quand même effacées à temps.

prot-lock-sleep-title = Verrouillage avec l'ordinateur
prot-lock-sleep-protects = Verrouille le coffre quand l'ordinateur se met en veille, s'éteint ou verrouille l'écran, pour qu'il ne reste jamais ouvert.
prot-lock-sleep-off = Vaultkeeper ne reçoit aucun signal de verrouillage ou de veille. La minuterie « Verrouiller après » fonctionne toujours.
prot-lock-sleep-screensaver = Vaultkeeper détecte le verrouillage d'écran, pas la veille ni l'arrêt.
prot-lock-sleep-logind = Vaultkeeper détecte la veille, l'arrêt et le verrouillage d'écran.

prot-tray-title = Icône de la barre système
prot-tray-protects = Accès rapide depuis le panneau.
prot-tray-active = Visible dans la barre système du panneau.
prot-tray-off = Ce bureau n'a pas de barre système. Utilisez le raccourci ou le lanceur d'apps.

prot-portal-title = Portail du bureau
prot-portal-protects = Ouvre les liens et fenêtres de fichiers et enregistre les raccourcis via le bureau.
prot-portal-active = Connecté.
prot-portal-off = Inactif : liens, raccourcis et fenêtres de fichiers peuvent ne pas marcher.

prot-notifications-title = Notifications
prot-notifications-protects = Vous prévient quand Vaultkeeper refuse une demande.
prot-notifications-active = Affichées comme notifications du bureau.
prot-notifications-off = Aucun service de notifications : les refus n'apparaissent que dans la fenêtre et le journal.

prot-hotkey-title = Raccourcis globaux
prot-hotkey-protects = Ouvre Vaultkeeper depuis n'importe quelle app.
prot-hotkey-compositor = Définis par vous dans la configuration du compositeur (voir Raccourcis ci-dessus).
prot-hotkey-portal = Enregistrés auprès du bureau.

prot-unknown-active = Utilisée.

## Protection catalog remedies
remedy-title-enable = Comment l'activer
remedy-title-fix = Comment corriger
remedy-title-nothing = Rien à faire
remedy-title-tray = Obtenir une icône dans la barre système
remedy-title-sandbox = Activer la sandbox
remedy-title-kernel = Mettre à jour le noyau
remedy-title-tpm = Lier à une puce de sécurité

remedy-bpf-enroll-1 = Cliquez sur Inscrire… et saisissez le mot de passe administrateur.
remedy-bpf-enroll-2 = Ou lancez dans un terminal : vaultkeeper security enroll
remedy-bpf-install-1 = Copiez la commande et lancez-la dans un terminal ; elle demande votre mot de passe.
remedy-bpf-install-2 = Redémarrez Vaultkeeper.
remedy-bpf-install-note = Exige Linux 6.12 ou plus récent avec bpf dans la liste LSM du noyau.
remedy-bpf-not-registered = Redémarrez Vaultkeeper. Si cela persiste, le journal indique pourquoi l'enregistrement a échoué.
remedy-run-in-terminal = Lancez dans un terminal : { $command }
remedy-restart = Redémarrez Vaultkeeper.
remedy-memory-read = Fermez le débogueur ou programme cité ci-dessus et redémarrez Vaultkeeper.
remedy-runtime-dir = Connectez-vous par votre écran de connexion habituel, ou définissez XDG_RUNTIME_DIR=/run/user/$(id -u) avant de lancer Vaultkeeper.
remedy-lock-sleep-screensaver = Rien à faire sur ce bureau ; « Verrouiller après » couvre la veille.
remedy-lock-sleep-1 = Sous Sway ou Hyprland, faites en sorte que l'outil d'inactivité verrouille via le système : loginctl lock-session
remedy-lock-sleep-2 = Voir « Lock on Linux » dans le guide (en anglais).
remedy-clipboard = Utilisez un bureau dont le presse-papiers reconnaît les secrets (KDE, Sway, Hyprland) ou, sous GNOME, acceptez l'autorisation du presse-papiers à la prochaine copie.
remedy-portal-1 = Installez xdg-desktop-portal et le backend de votre bureau (-gnome, -kde, -hyprland ou -wlr).
remedy-portal-2 = Déconnectez-vous puis reconnectez-vous.
remedy-notifications-omarchy = Redémarrez le shell Omarchy, qui héberge le service de notifications.
remedy-notifications-other = Lancez un service de notifications (mako ou dunst sous Sway et Hyprland).
remedy-sandbox-1 = Créez le fichier ~/.config/environment.d/vaultkeeper.conf avec une ligne : VAULTKEEPER_LANDLOCK=1
remedy-sandbox-2 = Déconnectez-vous puis reconnectez-vous.
remedy-sandbox-3 = Rouvrez cette liste : « Sandbox de l'app » doit afficher « Active ».
remedy-sandbox-note-1 = Pour l'essayer une fois, quittez Vaultkeeper et lancez : VAULTKEEPER_LANDLOCK=1 vaultkeeper
remedy-sandbox-note-2 = Avec la sandbox, joignez des fichiers depuis ~/.cache ou les dossiers de Vaultkeeper.
remedy-sandbox-note-3 = Sous Sway, ajoutez aussi « export VAULTKEEPER_LANDLOCK=1 » à ~/.profile.
remedy-sandbox-partial = Passez à un noyau plus récent pour la sandbox complète. Rien d'autre à faire : les règles connues de ce noyau sont appliquées.
remedy-sandbox-no-landlock-1 = Vérifiez : cat /sys/kernel/security/lsm (la liste doit contenir « landlock »)
remedy-sandbox-no-landlock-2 = S'il manque, ajoutez lsm=landlock,<la liste actuelle> à la ligne de commande du noyau, ou utilisez le noyau standard de votre distribution.
remedy-sandbox-no-landlock-3 = Redémarrez l'ordinateur.
remedy-sandbox-failed = Rien à changer dans le système. Redémarrez Vaultkeeper ; si cela se répète, envoyez le journal.
remedy-sandbox-failed-why = Rien à changer dans le système. Redémarrez Vaultkeeper ; si cela se répète, envoyez le journal. { $why }
remedy-creds-unreachable = Vaultkeeper redémarre seul quelques minutes après le verrouillage du coffre et la fermeture de ses fenêtres ; ou quittez-le et relancez-le.
remedy-creds-unreachable-manual = Quittez et relancez Vaultkeeper.
remedy-tpm-1 = Vérifiez la présence d'une puce : systemd-creds has-tpm2
remedy-tpm-2 = Si le firmware en a une mais qu'elle est désactivée, activez « TPM 2.0 » (aussi appelé fTPM ou PTT) dans les réglages UEFI. Dans une machine virtuelle, ajoutez un TPM virtuel.
remedy-tpm-3 = Redémarrez Vaultkeeper : il ne cherche la puce qu'au démarrage. Les données déjà stockées gardent leur ancienne clé jusqu'au prochain enregistrement ; déconnectez-vous et reconnectez-vous pour les lier maintenant.
remedy-tpm-note = Aucune puce : rien à faire. Vos données restent chiffrées ; le chiffrement complet du disque couvre ce qu'une puce apporterait.
remedy-key-memory = La mémoire secrète n'est pas disponible sur ce noyau. Retirez secretmem.enable=0 de la ligne de commande du noyau, ou utilisez un noyau compilé avec CONFIG_SECRETMEM, puis redémarrez.
remedy-key-memory-omarchy = La mémoire secrète n'est pas disponible sur ce noyau. Retirez secretmem.enable=0 de la ligne de commande du noyau, ou utilisez un noyau compilé avec CONFIG_SECRETMEM, puis redémarrez. Sous Omarchy : modifiez KERNEL_CMDLINE dans /etc/default/limine, puis lancez sudo omarchy-refresh-limine.
remedy-kernel-omarchy = Passez au noyau 6.13 ou plus récent : démarrez linux-omarchy, linux ou linux-lts avec sudo omarchy kernel set linux-omarchy
remedy-kernel-distro = Passez au noyau 6.13 ou plus récent : démarrez le noyau standard de la distribution.
remedy-kernel-other = Passez au noyau 6.13 ou plus récent.

## Daemon & OS user-facing copy
daemon-hotkey-waiting = en attente de votre confirmation des raccourcis dans la fenêtre du bureau
daemon-hotkey-quick-panel = Ouvrir Quick Panel de Vaultkeeper
daemon-hotkey-generator = Ouvrir le générateur de mots de passe Vaultkeeper
daemon-hotkey-new-send = Créer un Send Vaultkeeper
daemon-ssh-purpose-git = signature d'un commit git
daemon-ssh-purpose-file = signature d'un fichier
daemon-ssh-purpose-generic = signature
daemon-ssh-purpose-forwarded = { $signing } via transfert d'agent
daemon-ssh-purpose-agent-forwarding = transfert d'agent
daemon-ssh-start-failed = L'agent SSH n'a pas pu démarrer : { $error }
daemon-browser-start-failed = L'intégration aux navigateurs n'a pas pu démarrer : { $error }
daemon-safari-socket-taken = Un autre programme perturbe peut-être la connexion à Safari. Si ce message réapparaît, désactivez Safari dans les réglages des navigateurs.
daemon-browser-unverified = un navigateur non vérifié
daemon-browser-reason-fill-card = remplir une carte dans { $browser }
daemon-browser-reason-passkey = utiliser une passkey dans { $browser }
daemon-browser-reason-fill-login = remplir un identifiant dans { $browser }
daemon-browser-save-locked = le coffre est verrouillé
daemon-browser-save-logged-out = vous êtes déconnecté
daemon-browser-save-read-only = l'élément est en lecture seule
daemon-browser-save-rejected = le serveur n'a pas accepté la modification

os-biometrics-invalidated-windows = Windows Hello a été réinitialisé depuis son activation · déverrouillez avec votre mot de passe principal et réactivez-le
os-biometrics-invalidated-other = les empreintes ont changé depuis l'activation · déverrouillez avec votre mot de passe principal et activez à nouveau
os-biometrics-not-set-up-windows = Windows Hello n'est pas configuré. Ouvrez Paramètres > Comptes > Options de connexion, configurez un code PIN (Windows Hello), puis réessayez.
os-biometrics-not-set-up-other = Touch ID n'est pas configuré. Ajoutez une empreinte dans Réglages Système, puis réessayez.
os-biometrics-unlock-reason = déverrouiller votre coffre
os-settings-not-read = Réglages non lus : { $error }
os-settings-not-saved = Réglages non enregistrés : { $error }
os-startup-cannot-start = Vaultkeeper ne peut pas démarrer
os-startup-refusal-windows = Le dossier de données de Vaultkeeper n'est pas sûr ; Vaultkeeper ne démarrera pas.

    { $refusal }

    Retirez cette entrée de ses autorisations ou restaurez le dossier depuis une sauvegarde fiable, puis relancez Vaultkeeper.

os-startup-refusal-linux = Le dossier de données de Vaultkeeper n'est pas sûr ; Vaultkeeper ne démarrera pas.

    { $refusal }
    Retirez le lien ou corrigez le propriétaire du dossier, ou restaurez-le depuis une sauvegarde fiable, puis relancez Vaultkeeper.

os-tray-way-omarchy = redémarrez le shell Omarchy, qui héberge la barre système
os-tray-way-ubuntu = activez l'extension Ubuntu AppIndicators dans Extensions
os-tray-way-fedora = installez gnome-shell-extension-appindicator et activez-la dans Extensions
os-tray-way-gnome = installez et activez l'extension AppIndicator
os-tray-way-kde = ajoutez le composant Boîte à miniatures au tableau de bord Plasma ; la barre système est intégrée
os-tray-way-sway = ajoutez un module tray à votre barre (`tray` dans Waybar ou `tray_output` dans swaybar)
os-tray-way-hyprland = ajoutez un module tray à votre barre (`tray` dans Waybar, ou celui de votre shell)
os-tray-way-other = lancez un hôte StatusNotifierItem (un module tray du panneau, ou l'extension AppIndicator sous GNOME)

os-security-key-timeout = Aucune clé de sécurité enregistrée n'a répondu à temps
os-security-key-not-registered = Cette clé de sécurité n'est pas enregistrée pour ce compte
os-security-key-failed = La clé de sécurité n'a pas pu être utilisée
os-security-key-no-pin = Cette clé ne peut pas vérifier de PIN, ce que le serveur demande
os-security-key-short-answer = La clé de sécurité a envoyé une réponse incomplète
os-security-key-connection-lost = La connexion à la clé de sécurité a été perdue
os-security-key-challenge-too-large = Le défi de la clé de sécurité est trop grand
os-security-key-cred-id-too-large = Un identifiant de clé est trop grand
os-security-key-no-answer = La clé de sécurité n'a renvoyé aucune réponse
os-security-key-no-key-named = La clé de sécurité n'a pas nommé sa clé
os-security-key-ble-off = Bluetooth est désactivé : activez-le pour utiliser une clé Bluetooth
os-security-key-ble-no-paired = Aucune clé Bluetooth jumelée : jumelez-la d'abord dans les réglages Bluetooth du système
os-security-key-ble-no-fido = La clé Bluetooth n'offre aucun service FIDO utilisable
os-security-key-ble-no-fido-service = La clé Bluetooth n'offre aucun service FIDO
os-security-key-ble-bluetooth-unauth = Bluetooth est inutilisable sur cet ordinateur
os-security-key-ble-bluetooth-mac-unauth = Autorisez Vaultkeeper à utiliser Bluetooth dans Réglages Système, Confidentialité et sécurité, Bluetooth
os-security-key-ble-lost = La connexion à la clé Bluetooth a été perdue
os-security-key-ble-no-answer = La clé Bluetooth n'a pas répondu

## Record fields & bank account types
record-field-bank-name = Banque
record-field-name-on-account = Titulaire
record-field-account-type = Type de compte
record-field-account-number = N° de compte
record-field-routing-number = Code banque
record-field-branch-number = Code guichet
record-field-pin = PIN
record-field-swift-code = Code SWIFT
record-field-iban = IBAN
record-field-bank-contact-phone = Tél. de la banque
record-field-date-of-birth = Né(e) le
record-field-issuing-country = Pays émetteur
record-field-issuing-state = Région émettrice
record-field-issuing-authority = Autorité
record-field-issue-date = Délivré le
record-field-expiration-date = Expire le
record-field-license-class = Catégorie
record-field-given-name = Prénom
record-field-surname = Nom
record-field-sex = Sexe
record-field-birth-place = Lieu de naissance
record-field-nationality = Nationalité
record-field-passport-type = Type de passeport
record-field-national-id = N° d'identité
record-account-type-checking = Courant
record-account-type-savings = Épargne
record-account-type-cd = Dépôt à terme
record-account-type-loc = Ligne de crédit
record-account-type-investment = Investissement / titres
record-account-type-money-market = Marché monétaire
record-account-type-other = Autre

## Backup, login with device and emergency access problems
error-backup-already-running = Une sauvegarde ou restauration est déjà en cours
error-backup-no-password = Définissez d'abord un mot de passe de sauvegarde dans Réglages
error-backup-empty-password = Le mot de passe de sauvegarde ne peut pas être vide
error-backup-unreadable-password = Le mot de passe de sauvegarde stocké n'est plus lisible (la clé du compte a changé) ; redéfinissez-le dans Réglages
error-backup-folder-unavailable = Le dossier de sauvegarde { $detail } n'est pas disponible
error-backup-read-back-differs = La sauvegarde écrite diffère à la relecture
error-backup-not-password-protected = Ce n'est pas un export protégé par mot de passe
error-backup-not-afile = Choisissez un fichier
error-backup-not-an-export = Ce fichier n'est pas une sauvegarde Bitwarden ou { -app-name }, une base KeePass ni un export CSV
error-backup-too-large = Ce fichier est trop grand
error-backup-own-zip = Ce zip n'est pas un export Bitwarden. Pour une sauvegarde { -app-name }, choisissez son fichier .json : le zip des pièces jointes est cherché à côté
error-backup-unreadable-file = { -app-name } ne peut pas lire ce fichier. Avec la sandbox (Linux), choisissez un fichier du dossier de sauvegarde
error-backup-other-key = Ce compte ne peut pas ouvrir cet export chiffré : il vient d'un autre compte ou d'une organisation, ou date d'avant le changement de clé de ce compte. Exportez-le à nouveau avec un mot de passe
error-backup-zip-compression = Le zip utilise une compression que { -app-name } ne peut pas lire ; utilisez le zip tel que Bitwarden ou { -app-name } l'a écrit
error-backup-zip-unreadable = Le zip est illisible : { $detail }
error-backup-csv-columns = { -app-name } ne reconnaît pas les colonnes de ce fichier CSV. La première ligne doit les nommer, avec au moins password et name, username ou url
error-backup-csv-quote = La ligne { $row } de ce fichier CSV contient un guillemet qui n'est jamais fermé
error-backup-keepass-version = Seules les bases KeePass 2 (.kdbx, version 3 ou 4) peuvent être importées ; enregistrez-la d'abord dans ce format
error-backup-keepass-unreadable = Cette base KeePass est endommagée ou utilise une fonction que { -app-name } ne connaît pas
error-backup-keepass-kdf = Déverrouiller cette base KeePass demande trop de temps ou de mémoire. Réduisez dans KeePass les réglages de dérivation de la clé et enregistrez-la de nouveau
error-restore-stop-locked = le coffre a été verrouillé
error-restore-stop-offline = le serveur était injoignable
error-restore-stop-session-ended = le serveur a mis fin à la session
error-restore-stop-rate-limited = le serveur refuse d'autres requêtes pour l'instant
error-device-login-unknown-device = Le serveur n'a pas accepté de demande de connexion depuis cet appareil. Il n'en accepte que d'un appareil déjà connecté une fois à ce compte : connectez-vous une fois avec votre mot de passe principal et vérifiez l'adresse e-mail
error-device-login-denied = La demande de connexion a été refusée ou a expiré. Lancez-en une autre
error-device-login-expired = La demande de connexion a expiré. Lancez-en une autre
error-device-login-old-approver = La demande a été approuvée par une app trop ancienne pour cette connexion. Approuvez-la depuis une app Bitwarden à jour ou le coffre web
error-device-login-unconfirmed = Cet appareil a été connecté via un autre appareil ; vos modifications attendent la confirmation de la clé du coffre. Verrouillez le coffre et déverrouillez-le avec votre mot de passe maître
error-device-login-key-mismatch = La clé du coffre reçue lors de la connexion avec un appareil n'est pas celle qu'ouvre votre mot de passe maître. Le serveur a peut-être répondu lui-même à la demande, ou les clés du compte ont changé depuis. Déconnectez-vous, puis connectez-vous avec votre mot de passe maître
error-device-login-wrong-key = La clé approuvée n'ouvre aucun élément du serveur, la connexion a donc été refusée. Connectez-vous avec votre mot de passe maître
error-emergency-no-private-key = Ce compte n'a pas de paire de clés ; il ne peut donc pas utiliser l'accès d'urgence
error-emergency-key-changed = La clé du contact n'est pas celle que vous avez comparée. Rien n'a été envoyé ; rouvrez le contact
error-emergency-not-approved = La récupération n'est pas encore approuvée
error-emergency-view-only = Ce contact peut seulement voir le coffre, pas en prendre le contrôle
error-emergency-takeover-only = Ce contact peut seulement prendre le contrôle du compte, pas voir le coffre
error-emergency-no-key-from-server = Le serveur n'a pas envoyé la clé du coffre
error-emergency-unreadable-public-key = Le serveur a envoyé une clé publique illisible
error-emergency-no-email-from-server = Le serveur n'a pas envoyé l'e-mail du compte

## Auto-type and system errors
autotype-layout-missing = il manque des caractères au clavier actif ; changez-le ou copiez
autotype-layout-switch = passez au clavier { $layout } pour saisir cet identifiant, ou copiez-le
autotype-layout-unknown = tous les claviers n'ont pas tous les caractères ; copiez plutôt
autotype-layout-per-window = avec un clavier par fenêtre, chacun doit avoir tous les caractères ; copiez
autotype-locked-modifier = un modificateur bloqué comme Verr. Maj changerait le texte ; désactivez-le
autotype-layout-unchecked = impossible de vérifier le clavier ; copiez plutôt ({ $reason })
autotype-unavailable = Saisie auto indisponible : { $reason }
autotype-stopped = Saisie auto arrêtée : { $reason }
autotype-dialog-dismissed = Saisie auto arrêtée : la demande d'autorisation du clavier a été fermée
autotype-already-running = Saisie auto déjà en cours
autotype-untypable = Saisie auto arrêtée : le texte contient un caractère impossible à taper
autotype-cannot-start = Saisie auto arrêtée : impossible de commencer
autotype-main-thread = La saisie auto doit démarrer dans le fil principal
autotype-no-key-events = Impossible de créer des frappes
autotype-app-quit = Saisie auto arrêtée : { $app } s'est fermée
autotype-stopped-no-key-events = Saisie auto arrêtée : impossible de créer des frappes
os-private-key-unusable = Clé privée inutilisable : { $error }
os-not-web-address = Pas une adresse web : { $text }
os-link-scheme = Seuls les liens http et https s'ouvrent : { $scheme }
os-link-not-opened = Impossible d'ouvrir le lien : { $error }
os-not-shortcut = Pas un raccourci : { $error }
os-link-portal-refused = Lien refusé par le portail : { $error }
os-paired-browsers-not-saved = Impossible de modifier les navigateurs associés
copy-abandoned = la copie a été abandonnée
os-security-key-no-host = L'adresse du serveur n'a pas d'hôte
os-security-key-other-site = Le serveur a demandé à la clé de se connecter à un autre site, pas à { $host }
os-security-key-foreign-appid = Le serveur a envoyé un AppID de clé de sécurité qui n'appartient pas à { $host }
hook-unavailable = Indisponible : { $what }
hook-cancelled = annulé
autotype-not-activated = Saisie auto arrêtée : { $app } n'est pas passée au premier plan
autotype-front-changed = Saisie auto arrêtée : une autre app est passée au premier plan
autotype-modifiers-held = Saisie auto arrêtée : des touches de modification étaient enfoncées
os-link-no-portal = pas de portail : ouvrez { $url } vous-même

## Why auto-type could not type; shown inside autotype-stopped and autotype-unavailable
autotype-why-portal-runtime = impossible de démarrer l'environnement du portail ({ $error })
autotype-why-no-portal = pas de portail RemoteDesktop ({ $error })
autotype-why-portal-silent = le portail RemoteDesktop n'a pas répondu à temps
autotype-why-portal-no-keyboard = le portail RemoteDesktop n'offre pas de clavier
autotype-why-not-granted = l'autorisation du clavier n'a pas été accordée ({ $error })
autotype-why-no-keyboard-access = la session a démarré sans accès au clavier
autotype-why-keysym = un keysym est hors limites
autotype-why-no-answer = { $what } n'a pas répondu à temps
autotype-why-call-failed = { $what } a échoué ({ $error })
autotype-why-no-wayland = pas de connexion Wayland pour la saisie ({ $error })
autotype-why-registry = le registre Wayland a échoué ({ $error })
autotype-why-no-seat = le compositeur n'offre aucun seat
autotype-why-keyboard-refused = le compositeur a refusé le clavier virtuel ({ $error })
autotype-why-compositor-silent = le compositeur n'a pas répondu à temps
autotype-why-keymap-large = la disposition des touches est trop grande
autotype-why-connection-broke = la connexion au compositeur a été coupée ({ $error })
autotype-why-keymap-share = impossible de partager la disposition des touches ({ $what } : { $error })
autotype-why-no-virtual-keyboard = le compositeur n'a pas de clavier virtuel (zwp_virtual_keyboard_v1 est offert par ceux basés sur wlroots, comme Sway et Hyprland)
autotype-why-both = { $first }; { $second }
autotype-why-thread = le fil de saisie s'est arrêté de façon inattendue
autotype-why-no-data-dir = pas de dossier de données ({ $error })

## Record field names inside "… copied"
copy-label-record-bank-name = banque
copy-label-record-name-on-account = titulaire du compte
copy-label-record-account-type = type de compte
copy-label-record-account-number = numéro de compte
copy-label-record-routing-number = code banque
copy-label-record-branch-number = code guichet
copy-label-record-pin = PIN
copy-label-record-swift-code = code SWIFT
copy-label-record-iban = IBAN
copy-label-record-bank-contact-phone = téléphone de la banque
copy-label-record-first-name = prénom
copy-label-record-middle-name = deuxième prénom
copy-label-record-last-name = nom
copy-label-record-license-number = numéro de permis
copy-label-record-date-of-birth = date de naissance
copy-label-record-issuing-country = pays émetteur
copy-label-record-issuing-state = région émettrice
copy-label-record-issuing-authority = autorité de délivrance
copy-label-record-issue-date = date de délivrance
copy-label-record-expiration-date = date d'expiration
copy-label-record-license-class = catégorie de permis
copy-label-record-given-name = prénom
copy-label-record-surname = nom
copy-label-record-sex = sexe
copy-label-record-birth-place = lieu de naissance
copy-label-record-nationality = nationalité
copy-label-record-passport-number = numéro de passeport
copy-label-record-passport-type = type de passeport
copy-label-record-national-id = numéro d'identité

## Dates. The month is the form used next to a day; { $year } and { $day } are plain digits
date-month-1 = janv.
date-month-2 = févr.
date-month-3 = mars
date-month-4 = avr.
date-month-5 = mai
date-month-6 = juin
date-month-7 = juil.
date-month-8 = août
date-month-9 = sept.
date-month-10 = oct.
date-month-11 = nov.
date-month-12 = déc.
date-day-month = { $day } { $month }
date-day-month-year = { $day } { $month } { $year }
date-with-time = { $date }, { $time }

## Notices from the daemon about browsers
daemon-browser-file-restored = Le fichier de connexion de { $browser } a été modifié ; il est restauré
daemon-browser-save-failed = Impossible d'enregistrer l'identifiant : { $error }
daemon-browser-never-save-failed = Impossible de mémoriser ce choix

## Refused PINs, generator options and TOTP keys
error-invalid-pin = PIN incorrect (encore { $left } essais)
error-gen-length = La longueur doit être entre 5 et 128
error-gen-minimums = Les minimums doivent être entre 0 et 9
error-gen-no-set = Activez au moins un type de caractère
error-gen-too-short = Les minimums dépassent la longueur du mot de passe
error-gen-words = Une phrase de passe compte entre 3 et 20 mots
error-gen-totp-uri = La clé d'authentification doit être une clé simple ou une adresse otpauth://totp
error-gen-totp-no-secret = L'adresse otpauth n'a pas de secret
error-gen-totp-algorithm = La clé d'authentification utilise un algorithme non pris en charge
error-gen-totp-digits = Le code d'authentification doit avoir entre 1 et 10 chiffres
error-gen-totp-period = La période d'authentification doit être un nombre positif de secondes
error-gen-totp-empty = La clé d'authentification est vide
error-gen-totp-base32 = La clé d'authentification contient des caractères non valides

## Names used when the system gives none
name-previous-window = la fenêtre précédente
name-ssh-key = clé SSH
name-unknown-process = un processus inconnu
name-some-app = L'app
autotype-windows-blocked = Windows a bloqué les frappes ; l'app tourne peut-être en administrateur
autotype-needs-wayland = La saisie auto exige une session Wayland ; elle ne marche pas sous X11

## Security key PIN errors
os-security-key-pin-blocked = Le PIN de la clé est bloqué : réinitialisez la clé pour la réutiliser
os-security-key-pin-replug = Trop de PIN erronés : débranchez la clé et rebranchez-la
os-security-key-fingerprint-blocked = L'empreinte est bloquée sur cette clé : utilisez son PIN
os-security-key-pin-short = Ce PIN est trop court
os-security-key-pin-long = Ce PIN est trop long
os-security-key-pin-refused = La clé de sécurité a refusé le PIN
os-open-link-failed = Impossible d'ouvrir le lien ({ $error })

## Why a protection is not in effect; the English text is what the probe reports
prot-why-creds-stopped = systemd-creds ne marche plus depuis le démarrage de Vaultkeeper : { $a }
prot-why-creds-not-installed = systemd-creds n'est pas installé
prot-why-creds-version-failed = échec de systemd-creds --version : { $a }
prot-why-creds-too-old = systemd { $a } est trop ancien pour systemd-creds --user (exige { $b })
prot-why-creds-encrypt = systemd-creds ne peut pas chiffrer : { $a }
prot-why-creds-decrypt = systemd-creds ne peut pas déchiffrer : { $a }
prot-why-creds-round-trip = l'aller-retour systemd-creds a renvoyé des données différentes
prot-why-creds-null-key = systemd-creds a utilisé la clé nulle, qui ne protège rien
prot-why-creds-timeout = systemd-creds n'a pas fini à temps
prot-why-creds-signal = échec de systemd-creds (arrêté par un signal)
prot-why-creds-exit-status = échec de systemd-creds (code de sortie { $a })
prot-why-bpf-no-lsm = bpf manque dans la liste LSM du noyau ({ $a })
prot-why-bpf-stopped = le service vaultkeeper-bpf est arrêté
prot-why-bpf-abi = l'assistant installé utilise l'ABI { $a }, cette version l'ABI { $b } ; lancez sa mise à jour
prot-why-bpf-self-test = l'autotest a échoué : { $a }
prot-why-bpf-not-tested = pas d'autotest depuis le démarrage de Vaultkeeper ; redémarrez-le
prot-why-bpf-status-file = fichier d'état illisible : { $a }
prot-why-bpf-measure = impossible de mesurer cette version : { $a }
prot-why-bpf-cat-timeout = cat n'a pas fini en une seconde
prot-why-dumpable = le processus autorise les vidages mémoire
prot-why-traced = le processus { $a } trace Vaultkeeper
prot-why-unknown-paths = le dossier personnel ou le chemin du binaire vaultkeeper est inconnu
prot-why-not-applied = non appliquée au démarrage
prot-why-apply-failed = échec de l'application : { $a }
prot-why-no-portal-clipboard = l'app n'a pas fourni le presse-papiers du portail
prot-why-no-runtime-dir = XDG_RUNTIME_DIR n'est pas défini
prot-why-no-wayland-display = WAYLAND_DISPLAY n'est pas défini
prot-why-cannot-connect = connexion à { $a } impossible : { $b }
prot-why-wrong-owner = { $a } appartient à l'uid { $b }, pas à { $c }
prot-why-wrong-mode = { $a } a le mode { $b }, pas 700
prot-why-not-tmpfs = { $a } n'est pas sur tmpfs
prot-why-not-directory = { $a } n'est pas un dossier

## Names inside "Copied …"
copy-label-name = nom
copy-label-company = société
copy-label-address = adresse
copy-label-ssn = numéro de sécurité sociale
copy-label-cardholder = nom du titulaire
copy-label-brand = marque
copy-label-expires = date d'expiration
copy-label-fingerprint = empreinte

## SSH agent and keys
daemon-ssh-already-running = un autre agent SSH occupe déjà { $path }
daemon-ssh-not-a-socket = { $path } existe et n'est pas un socket
daemon-ssh-cannot-prepare = impossible de préparer { $path } : { $error }
daemon-ssh-pipe-service = OpenSSH Authentication Agent de Windows est déjà actif et occupe le pipe de l'agent SSH. Pour utiliser l'agent de { -app-name }, lancez dans PowerShell en administrateur : { $commands } — puis réactivez l'agent SSH.
daemon-ssh-pipe-other = Un autre programme occupe déjà le pipe de l'agent SSH de Windows ({ $pipe }). Fermez-le, puis réactivez l'agent SSH.
os-ssh-key-not-generated = La clé SSH n'a pas pu être générée : { $error }
ssh-import-not-a-key = l'entrée n'est pas une clé privée
ssh-import-format = format de clé non pris en charge : { $format }
ssh-import-algorithm = algorithme de clé non pris en charge : { $algorithm }
ssh-import-passphrase = la clé est chiffrée, une phrase de passe est requise
ssh-import-wrong-passphrase = phrase de passe incorrecte
ssh-import-encrypted-pem = les clés PEM et PKCS#8 chiffrées ne sont pas prises en charge ; retirez d'abord la phrase de passe, par exemple avec { $command }
ssh-import-malformed = clé privée { $kind } endommagée ou non prise en charge

## Biometrics and autostart
os-biometrics-account-changed = le compte actif a changé
os-biometrics-bad-account = id de compte inattendu { $id }
os-biometrics-no-data = ce compte n'a pas encore de données locales ; connectez-vous d'abord
os-biometrics-not-removed = Impossible de retirer { $biometric } : { $error }
os-autostart-failed = Impossible de changer le lancement à la connexion : { $error }

## Reasons and fixes from the probes and the system
why-bpf-cat-failed = cat a échoué autrement : { $a }
why-cannot-write = impossible d'écrire { $a } : { $b }
why-bpf-cat-not-run = impossible de lancer /bin/cat : { $a }
why-traced-at-start = le processus { $a } trace Vaultkeeper et pourrait lire sa mémoire ; fermez ce programme ou débogueur et relancez Vaultkeeper
why-memory-unconfirmed = Vaultkeeper n'a pas pu confirmer que d'autres programmes ne peuvent pas lire sa mémoire : { $a }
fix-kernel-omarchy = démarrez linux-omarchy, linux ou linux-lts (6.13 ou plus récent) : sudo omarchy kernel set linux-omarchy
fix-kernel-stock = démarrez le noyau standard de la distribution (6.13 ou plus récent)
fix-kernel = démarrez un noyau 6.13 ou plus récent
fix-runtime-dir = connectez-vous via un gestionnaire de session (logind) ou lancez export XDG_RUNTIME_DIR=/run/user/$(id -u)
fix-wayland-ubuntu = connectez-vous à la session « Ubuntu » (Wayland)
fix-wayland-omarchy = lancez Hyprland via UWSM (par défaut sur Omarchy)
fix-wayland = connectez-vous à une session Wayland ; X11 n'est pas pris en charge
fix-bpf-omarchy = La liste LSM du noyau ({ $a }) ne contient pas bpf. Ajoutez-le avec un drop-in Limine, puis redémarrez l'ordinateur :
fix-bpf-ubuntu = La liste LSM du noyau ({ $a }) ne contient pas bpf. Ajoutez lsm={ $b } à GRUB_CMDLINE_LINUX_DEFAULT dans /etc/default/grub, puis :
fix-bpf-fedora = La liste LSM du noyau ({ $a }) ne contient pas bpf. Ajoutez-le, puis redémarrez l'ordinateur :
fix-bpf-other = La liste LSM du noyau ({ $a }) ne contient pas bpf. Ajoutez bpf à la liste lsm= de la ligne de commande du noyau dans votre chargeur de démarrage (gardez les entrées présentes : lsm={ $b },bpf), redémarrez l'ordinateur et relancez l'installation.
fix-bpf-install-again = Relancez ensuite l'installation.
fix-bpf-reboot-install-again = Redémarrez l'ordinateur et relancez l'installation.
why-clipboard-portal-stopped = le processus du portail du presse-papiers s'est arrêté
why-clipboard-portal-silent = le portail du presse-papiers n'a pas répondu
why-clipboard-owner-silent = le propriétaire du presse-papiers n'a pas répondu
why-clipboard-refused-recently = l'autorisation du portail du presse-papiers a été refusée récemment
why-clipboard-dialog-dismissed = la demande d'autorisation du presse-papiers a été fermée
why-clipboard-no-portal = pas de portail RemoteDesktop : { $a }
why-clipboard-portal-old = la version { $a } du portail RemoteDesktop ne gère pas le presse-papiers
why-clipboard-not-granted = l'autorisation n'a pas été accordée : { $a }
why-clipboard-no-access = la session a démarré sans accès au presse-papiers
why-path-not-text = le chemin de l'exécutable n'est pas en UTF-8 : { $a }
why-no-config-home = ni XDG_CONFIG_HOME ni HOME n'est défini
why-no-executable = exécutable en cours introuvable
why-enroll-not-installed = la protection BPF n'est pas installée ; installez-la avec : sudo "$(command -v vaultkeeper)" security install
why-enroll-path = le chemin du binaire n'est pas du texte
why-enroll-silent = pas de réponse à la demande d'inscription
why-enroll-not-authorized = non autorisé pour { $a }
why-folder-reparse-point = { $a } est un point d'analyse
why-folder-owner = { $a } appartient à l'uid { $b }, pas à cet utilisateur
why-folder-owner-windows = { $a } appartient à { $b }, pas à l'utilisateur ni aux administrateurs
why-folder-foreign-access = { $a } donne accès à { $b }
why-folder-symlink = { $a } est un lien symbolique
why-folder-unchecked = impossible de vérifier { $a } : { $b }
why-no-answer-in-time = { $a } n'a pas répondu à temps
why-failed = { $a } a échoué : { $b }
why-secret-store = stockage des secrets : { $a }
why-keychain = erreur du trousseau : { $a }
why-creds-not-started = impossible de démarrer systemd-creds : { $a }
why-creds-io = erreur d'E/S de systemd-creds : { $a }
why-creds-too-large = les données dépassent la limite de { $a } octets de systemd-creds
why-creds-token-wrapped = le jeton est chiffré par systemd-creds, qui n'est pas disponible
why-secret-no-key = aucune clé chargée pour ce compte
why-secret-undecryptable = le secret stocké ne peut pas être déchiffré ; reconnectez-vous
why-random-failed = échec du générateur aléatoire du système : { $a }

## A refused start
refusal-heading = { -app-name } ne démarrera pas : une protection requise manque.
refusal-item = { $name } : { $seen } — { $fix }
refusal-item-no-fix = { $name } : { $seen }
refusal-not-available = indisponible
refusal-ways = Démarrez quand même une fois avec { $skip }, ou acceptez ces problèmes à chaque démarrage avec { $accept }.
refusal-bpf-not-enrolled = Cette version de { -app-name } n'est pas inscrite à la protection BPF, qui tient les programmes inconnus hors du dossier de { -app-name }.
refusal-bpf-enroll-failed = L'inscription a échoué : { $error }
refusal-bpf-enroll = Inscrivez-la avec :  { $command }
refusal-bpf-enroll-sudo = ou, sans fenêtre de mot de passe :  { $command }
refusal-bpf-binary = <chemin de vaultkeeper>
refusal-bpf-traced = La protection BPF refuse cette version de { -app-name } bien qu'elle soit inscrite : elle a été lancée sous un débogueur, strace ou un superviseur seccomp. Lancez-la normalement.
refusal-bpf-still-refused = le dossier est encore refusé après l'inscription
chain-name-kernel = Noyau
chain-name-runtime-dir = Dossier d'exécution
chain-name-wayland = Session Wayland
chain-name-key-memory = Clés en mémoire

## Feature names in "… is not available"
feature-auto-type = Saisie auto
feature-opening-links = Ouverture des liens
feature-security-key = Clé de sécurité
feature-security-key-access = Accès à la clé de sécurité
feature-touch-id = Touch ID
feature-touch-id-enrolment = Activation de Touch ID
feature-windows-hello = Windows Hello

browser-unverified = Navigateur non vérifié
copy-no-clipboard = le presse-papiers n'est pas disponible
