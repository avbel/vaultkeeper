## Desktop application strings (Spanish)
## Strings are organized by feature area. Brand names use terms defined in tray.ftl (-app-name, -server-name).

## Common actions and labels
common-cancel = Cancelar
common-confirm = Confirmar
common-confirm-password = Confirmar contraseña
common-master-password = Contraseña maestra
common-deny = Denegar
common-approve = Aprobar
common-quit = Salir
common-copy = Copiar
common-esc = Esc
common-return = Intro
common-fingerprint = HUELLA
common-fingerprint-phrase = Frase de huella
common-fingerprint-phrase-header = FRASE DE HUELLA
common-request = Solicitud

## Browser pair prompt
browser-pair-window-title = Conectar navegador
browser-pair-title = ¿Conectar { $browser }?
browser-pair-body = La extensión de { -app-name } en { $browser } quiere conectarse. Comprueba que este código coincide con el de la extensión:
browser-pair-deny-tooltip = Rechazar conexión
browser-pair-approve-tooltip = Permitir este navegador
browser-pair-approve = Conectar

## Browser picker prompt
browser-picker-fill-card = Rellenar tarjeta
browser-picker-fill-login = Rellenar acceso
browser-picker-insecure-http = Sin cifrar (http)
browser-picker-cancel-tooltip = No rellenar
browser-picker-fill-anyway-tooltip = Rellenar pese al aviso
browser-picker-fill-anyway = Rellenar igualmente
browser-picker-confirm-password-tooltip = Confirmar contraseña maestra
browser-picker-search-cards = Buscar tarjetas
browser-picker-search-vault = Buscar en la caja fuerte
browser-picker-no-matches = Sin resultados
browser-picker-no-cards = No hay tarjetas
browser-picker-no-login-for-host = No hay accesos para { $host }
browser-picker-add-card-hint = Añade una tarjeta en { -app-name }
browser-picker-type-to-search = Escribe para buscar
browser-picker-other-site = otro sitio
browser-picker-return-biometric = Intro · luego { $biometric }
browser-picker-return-fill = Intro · rellenar

## Browser save / passkey prompt
browser-save-window-title = Guardar acceso
browser-save-title-passkey-save = ¿Guardar passkey?
browser-save-title-passkey-sign-in = ¿Entrar con una passkey?
browser-save-title-address = ¿Añadir esta dirección?
browser-save-title-update = ¿Actualizar contraseña?
browser-save-title-save-password = ¿Guardar contraseña?
browser-save-title-new-login = ¿Guardar nuevo acceso?
browser-save-title-login = ¿Guardar acceso?
browser-save-password-step-hint = Escribe tu contraseña maestra para continuar.
browser-save-account-on-site = Cuenta en el sitio
browser-save-username-from-page = Usuario de la página
browser-save-no-username = Sin usuario en la página
browser-save-updating = Actualizando
browser-save-generated = Contraseña generada por { -app-name }
browser-save-add-host-to = Añadir { $host } a
browser-save-so-it-matches = para que coincida la próxima vez.
browser-save-label-save-in = Guardar en
browser-save-label-passkey = Passkey
browser-save-label-login-to-update = Acceso a actualizar
browser-save-click-to-answer = Haz clic para responder
browser-save-cancel-tooltip = Dejarlo al navegador
browser-save-never-tooltip = No ofrecer nunca en este sitio
browser-save-never = Nunca en este sitio
browser-save-not-now-tooltip = Omitir esta vez
browser-save-not-now = Ahora no
browser-save-sign-in-tooltip = Entrar con passkey
browser-save-add-tooltip = Añadir a la caja fuerte
browser-save-update-tooltip = Actualizar acceso guardado
browser-save-save-tooltip = Guardar en la caja fuerte
browser-save-sign-in = Entrar
browser-save-add = Añadir
browser-save-update = Actualizar
browser-save-save = Guardar

## SSH sign prompt
ssh-window-title = Solicitud de firma SSH
ssh-request-body = { $process } quiere usar { $key }
ssh-request-body-purpose = { $process } quiere usar { $key } ({ $purpose })
ssh-remember-label = No volver a preguntar por esta clave
ssh-ask-every-time = Preguntar siempre
ssh-deny-tooltip = Rechazar firma
ssh-approve-tooltip = Permitir firma
ssh-approve-with-biometric = Aprobar con { $biometric }
ssh-denies-in = Se deniega solo en { $seconds } s

## Login request prompt
login-request-window-title = Solicitud de acceso
login-request-title = ¿Intentas iniciar sesión?
login-request-body = { $device } pide entrar en { $email }.
login-request-body-ip = { $device } pide entrar en { $email } desde { $ip }.
login-request-body-created = { $device } pide entrar en { $email } ({ $created }).
login-request-body-ip-created = { $device } pide entrar en { $email } desde { $ip } ({ $created }).
login-request-confirm-hint = Confirma solo si el dispositivo que lo pide muestra la misma frase. Al confirmar le das acceso a tu caja fuerte.
login-request-waiting = { $count ->
    [one] { $count } solicitud más después de esta
   *[other] { $count } solicitudes más después de esta
}
login-request-deny-tooltip = Denegar acceso
login-request-deny-label = Denegar acceso
login-request-approve-tooltip = Aprobar acceso
login-request-approve = Confirmar acceso

## Startup refusal window
refusal-window-title = { -app-name } no se ha iniciado
refusal-start-anyway-tooltip = Ejecutar pese al riesgo
refusal-start-anyway = Iniciar igualmente (no recomendado)
refusal-quit-tooltip = Salir de { -app-name }

## Shared UI controls & accessibility
common-show = Mostrar
common-hide = Ocultar
common-show-field = Mostrar { $label }
common-reveal-field = Revelar { $label }
common-hide-field = Ocultar { $label }
common-close = Cerrar
common-yes = Sí
common-no = No
common-delete = Eliminar
common-delete-question = ¿Eliminar?
common-remove = Quitar
common-reject = Rechazar
common-restore = Restaurar
common-back = Atrás
common-none = Ninguno
common-email = Correo
common-pin = PIN
common-password = Contraseña
common-code = Código
common-settings = Ajustes
common-lock = Bloquear
common-unlock = Desbloquear
common-log-out = Cerrar sesión
common-log-in = Iniciar sesión
common-accounts = Cuentas
common-empty-state = Estado vacío
common-copy-totp = Copiar TOTP
common-copy-totp-code = Copiar código TOTP
common-copy-value = Copiar: { $value }
shortcut-press-prompt = Pulsa un atajo…
shortcut-hint-clearable = Haz clic y pulsa un atajo; Supr lo quita
shortcut-hint = Haz clic y pulsa un atajo

## Security issues badge
security-badge-label = Problemas de seguridad omitidos
security-badge-accessible = Iniciado con problemas de seguridad omitidos

## Account switcher
accounts-add = Añadir cuenta
accounts-logout-question = ¿Cerrar sesión de { $email }? Se borran los datos locales de esta cuenta.
accounts-logout-tooltip = Cerrar sesión de esta cuenta
accounts-logout-confirm = Confirmar cierre de sesión
accounts-logout-cancel-tooltip = Mantener la sesión
accounts-logout-cancel = Cancelar cierre de sesión
accounts-email-at-host = { $email } @ { $host }

## Lock & login windows
auth-lock-window-title = { -app-name } — bloqueado
auth-vault-locked = Caja fuerte bloqueada
auth-unlock-with-biometric = Desbloquear con { $biometric }
auth-waiting-for-biometric = Esperando { $biometric }…
auth-or-enter-pin = o escribe tu PIN
auth-or-enter-master-password = o escribe tu contraseña maestra
auth-use-master-password-instead = Usar la contraseña maestra
auth-get-hint = Pedir la pista de la contraseña
auth-info-label = Mensaje
auth-unlock-with-pin = Desbloquear con PIN
auth-unlock-error = Error al desbloquear
auth-unlock-with-master-tooltip = Desbloquear con contraseña maestra
auth-unlocking = Desbloqueando…
auth-settings-shortcut = Ajustes  { $mod },
auth-login-window-title = { -app-name } — iniciar sesión
auth-step-two-step = Acceso en dos pasos
auth-step-login-with-device = Entrar con dispositivo
auth-step-verify-device = Verifica este dispositivo
auth-server-url = URL del servidor
auth-server-placeholder = https://vault.example.com
auth-saved-servers = Servidores guardados
auth-server-error = Error del servidor
auth-server-warning = Aviso del servidor
auth-server-status = Estado del servidor
auth-email-placeholder = tu@example.com
auth-two-step-provider = Proveedor de dos pasos
auth-two-step-hint = Ayuda de dos pasos
auth-open-duo = Abrir Duo en el navegador
auth-duo-placeholder = Dirección de la página final de Duo
auth-duo-label = Dirección de la página de Duo
auth-verification-code = Código de verificación
auth-security-key-status = Estado de la llave de seguridad
auth-security-key-pin = PIN de la llave
auth-use-bluetooth-key = Usar llave Bluetooth
auth-send-email-code = Enviar código por correo
auth-remember-device = Recordar este dispositivo
auth-new-device-hint = Te enviamos un código por correo para confirmar este dispositivo nuevo.
auth-device-verification-code = Código de verificación del dispositivo
auth-device-login-hint = Aprueba la solicitud en un dispositivo donde ya tengas sesión: la caja fuerte web, una app móvil u otra app de escritorio. Aprueba solo si muestra esta frase:
auth-waiting-approval = Esperando aprobación…
auth-login-error = Error de inicio de sesión
auth-continue = Continuar
auth-working = Procesando…
auth-waiting-for-key = Esperando la llave…
auth-use-security-key = Usar llave de seguridad
auth-back-tooltip = Volver
auth-cancel-signin-tooltip = Cancelar inicio de sesión

## Quick search panel
quick-window-title = Búsqueda rápida de { -app-name }
quick-search-label = Búsqueda rápida
quick-use-master-password = Usar contraseña maestra
quick-use-pin = Usar PIN
quick-enter-pin-to-search = Escribe tu PIN para buscar
quick-enter-master-to-search = Escribe tu contraseña maestra para buscar
quick-hint-user = usuario
quick-hint-username = usuario
quick-hint-password = contraseña
quick-hint-totp = TOTP
quick-hint-type = escribir
quick-hint-auto-type = autoescribir
quick-hint-open = abrir
quick-hint-edit = editar

## Auto-type row button
row-auto-type-label = Autoescritura
row-auto-type-desc = Escribe el usuario, Tab y la contraseña en la app de detrás
row-auto-type-tooltip = Autoescribir acceso

## Password generator
generator-title = Generador de contraseñas
generator-close-label = Cerrar generador
generator-type-label = Tipo de generador
generator-type-password = Contraseña
generator-type-passphrase = Frase de paso
generator-value-label = Valor generado
generator-copy-value-label = Copiar valor generado
generator-regenerate = Regenerar
generator-use-tooltip = Rellenar esta contraseña
generator-use-button = Usar esta contraseña
generator-length = Longitud
generator-min-numbers = Mínimo de números
generator-min-special = Mínimo de símbolos
generator-num-words = Número de palabras
generator-separator = Separador
generator-capitalize = Mayúsculas
generator-include-number = Incluir número
generator-avoid-ambiguous = Evitar caracteres ambiguos
generator-unsaved-header = Contraseñas de sitios sin guardar
generator-copy-password-tooltip = Copiar contraseña
generator-copy-password-for = Copiar la contraseña de { $host }
generator-save-as-login-tooltip = Guardar como nuevo acceso
generator-save-as-login = Guardar acceso
generator-save-as-login-for = Guardar como acceso de { $host }
generator-remove-history-tooltip = Quitar del historial
generator-remove-password-for = Quitar la contraseña de { $host }

## Folder namer
folder-namer-offline = Sin conexión: hace falta el servidor
folder-namer-exists = La carpeta existe: los elementos van a { $existing }
folder-namer-placeholder = Carpeta o Principal/Secundaria
folder-namer-label = Nombre de la carpeta nueva
folder-namer-status = Estado del nombre de carpeta
folder-namer-cancel-label = Cancelar carpeta nueva
folder-namer-move-tooltip = Mover a carpeta
folder-namer-create-tooltip = Crear carpeta y mover
folder-namer-move = Mover
folder-namer-create-and-move = Crear y mover
folder-namer-move-to = Mover a { $existing }

## Item list bar
list-bar-move-tooltip = Mover a carpeta
list-bar-move = Mover
list-bar-move-selected-label = Mover los elementos seleccionados a una carpeta
list-bar-new-folder = Nueva carpeta…
list-bar-item-count = { $count ->
    [one] { $count } elemento
   *[other] { $count } elementos
}
list-bar-trash-count = { $count ->
    [one] { $count } elemento en la papelera
   *[other] { $count } elementos en la papelera
}
list-bar-select-tooltip = Seleccionar varios
list-bar-select = Seleccionar
list-bar-select-label = Seleccionar elementos
list-bar-empty-trash-tooltip = Vaciar la papelera para siempre
list-bar-empty-trash = Vaciar papelera
list-bar-confirm-empty-trash = { $count ->
    [one] ¿Eliminar { $count } elemento para siempre? No se puede deshacer
   *[other] ¿Eliminar { $count } elementos para siempre? No se puede deshacer
}
list-bar-confirm-empty-trash-label = Confirmar vaciar papelera
list-bar-cancel-empty-trash-label = Cancelar vaciar papelera
list-bar-select-all = Seleccionar todo
list-bar-deselect-all = Quitar selección
list-bar-selected = { $count } seleccionados
list-bar-selected-hidden = { $count } seleccionados ({ $hidden } ocultos)
list-bar-selection-label = Selección
list-bar-leave-select-mode = Salir de la selección
list-bar-archive-tooltip = Archivar selección
list-bar-archive = Archivar
list-bar-archive-label = Archivar los elementos seleccionados
list-bar-unarchive-tooltip = Desarchivar selección
list-bar-unarchive = Desarchivar
list-bar-unarchive-label = Desarchivar los elementos seleccionados
list-bar-trash-tooltip = Mover selección a la papelera
list-bar-trash-label = Mover los elementos seleccionados a la papelera
list-bar-restore-tooltip = Restaurar selección
list-bar-restore-label = Restaurar los elementos seleccionados
list-bar-delete-perm-tooltip = Eliminar selección para siempre
list-bar-delete-perm = Eliminar para siempre
list-bar-delete-perm-label = Eliminar para siempre los elementos seleccionados
list-bar-confirm-move-trash = ¿Mover { $items } a la papelera?
list-bar-confirm-delete-perm = ¿Eliminar { $items } para siempre? No se puede deshacer
list-bar-confirm-move-trash-label = Confirmar mover a la papelera
list-bar-cancel-move-trash-label = Cancelar mover a la papelera
list-bar-confirm-delete-perm-label = Confirmar eliminación permanente
list-bar-cancel-delete-perm-label = Cancelar eliminación permanente
list-bar-purpose-move = Crear carpeta y mover { $items }
list-bar-one-item-hidden = 1 elemento ({ $hidden } sin mostrar)
list-bar-many-items-hidden = { $count } elementos ({ $hidden } sin mostrar)

## System protection (Settings — Security)
security-protection-intro = Lo que usa { -app-name } en este equipo para proteger tu caja fuerte de otros programas.
security-protection-summary-label = Protección del sistema: { $summary }
security-recheck-tooltip = Comprobar de nuevo
security-checking = Comprobando…
security-checking-label = Comprobando
security-recheck = Revisar
security-copy-report-tooltip = Copiar informe
security-copy-details = Copiar detalles
security-open-help-tooltip = Abrir ayuda
security-learn-more = Más información
security-accepted-issues-header = PROBLEMAS ACEPTADOS
security-accepted-next-start = Se aplica en el próximo inicio
security-forget-tooltip = Descartar este problema
security-forget = Olvidar
security-forget-issue = Olvidar { $name }
security-row-action-label = { $action } { $title }

## Inline confirm accessible labels (used across panes)
confirm-delete-label = Confirmar eliminación
cancel-delete-label = Cancelar eliminación
confirm-delete-folder-label = Confirmar eliminar carpeta
cancel-delete-folder-label = Cancelar eliminar carpeta
confirm-delete-attachment-label = Confirmar eliminar { $name }
cancel-delete-attachment-label = Cancelar eliminar { $name }
confirm-restore-history-label = Confirmar restaurar la contraseña usada hasta el { $date }
cancel-restore-history-label = Cancelar restaurar la contraseña usada hasta el { $date }
confirm-delete-send-label = Confirmar eliminar Send
cancel-delete-send-label = Cancelar eliminar Send
confirm-remove-password-label = Confirmar quitar contraseña
cancel-remove-password-label = Cancelar quitar contraseña
confirm-removal-label = Confirmar quitar
cancel-removal-label = Cancelar quitar
confirm-rejection-label = Confirmar rechazo
cancel-rejection-label = Cancelar rechazo

## Settings window & Generator window
settings-window-title = { -app-name } — ajustes
settings-generator-window-title = { -app-name } — generador de contraseñas
settings-sections-label = Secciones de ajustes
settings-tab-general = General
settings-tab-appearance = Apariencia
settings-tab-security = Seguridad
settings-tab-browsers = Navegadores
settings-tab-shortcuts = Atajos
settings-tab-backup = Copias
settings-tab-ssh-cli = SSH y CLI
settings-error-label = Error de ajustes
settings-auto-update-default-desc = Consulta GitHub a diario e instala cuando la caja fuerte se bloquea
settings-quick-unlock-pin = el PIN
settings-quick-unlock-biometric-or-pin = { $biometric } o el PIN

## Settings — General
settings-general-account = CUENTA
settings-general-server = Servidor
settings-general-server-software = Software del servidor
settings-general-encryption = Cifrado
settings-general-upgrade = Migrar
settings-general-upgrading = Migrando…
settings-general-upgrade-label = Migrar al nuevo cifrado
settings-general-upgrade-tooltip = Pasar esta cuenta al nuevo cifrado de Bitwarden (V2)
settings-general-upgrade-explain = La cuenta pasa al nuevo cifrado de Bitwarden (V2), como hacen las apps oficiales. Tus elementos, carpetas, Send y adjuntos quedan igual, y el desbloqueo con PIN, Touch ID y Windows Hello sigue funcionando. Después, cierra sesión y vuelve a iniciarla en todas las demás apps y extensiones de navegador que usan esta cuenta: hasta entonces muestran errores de cifrado y no pueden sincronizar. Escribe tu contraseña maestra para continuar.
settings-general-upgrade-error-label = Error de migración
settings-general-upgraded = La cuenta ya usa el nuevo cifrado
settings-general-upgraded-relogin = La cuenta ya usa el nuevo cifrado. Cierra sesión y vuelve a iniciarla en todas las demás apps y extensiones de navegador que usan esta cuenta: hasta entonces muestran errores de cifrado y no pueden sincronizar.
account-encryption-v1 = V1
account-encryption-v2 = V2
account-encryption-v2-security = V2 (versión de seguridad { $version })
settings-general-startup = INICIO
settings-general-start-at-login = Abrir al iniciar sesión
settings-general-auto-update = Actualizar automáticamente
settings-general-updates = Actualizaciones
settings-general-ask-unlock = Pedir desbloqueo al iniciar
settings-general-about = ACERCA DE
settings-general-app-version = Versión de { -app-name }
settings-general-website = Sitio web

## Settings — Appearance
settings-appearance-language = Idioma
settings-appearance-language-system = Sistema (predeterminado)
settings-appearance-language-machine = Este idioma se tradujo automáticamente. Informe de los errores en GitHub.
settings-appearance-language-report = Informar de un error
settings-appearance-theme = Tema
settings-appearance-theme-system = Sistema
settings-appearance-theme-light = Claro
settings-appearance-theme-dark = Oscuro
settings-appearance-tray-icon-default = Icono de la barra de menús
settings-appearance-tray-auto = Auto
settings-appearance-tray-white = Blanco
settings-appearance-tray-black = Negro
settings-appearance-tray-blue = Azul
settings-appearance-text-size = Tamaño del texto
settings-appearance-size-default = Normal
settings-appearance-size-large = Grande
settings-appearance-size-larger = Más grande
settings-appearance-site-icons = Mostrar iconos de sitios
settings-appearance-site-icons-desc = Se cargan a través de tu servidor, que conoce así tus sitios y puede pasarlos a su servicio de iconos
settings-appearance-shortcuts = Mostrar atajos de teclado
settings-appearance-shortcuts-desc = Pistas junto a botones y en campos; los atajos funcionan igualmente

## Settings — Security
settings-security-locking = BLOQUEO
settings-security-lock-after = Bloquear tras
settings-security-logout-on-timeout = Cerrar sesión en vez de bloquear
settings-security-logout-on-timeout-desc = Al cumplirse el tiempo, aunque la bóveda ya estuviera bloqueada, la cuenta se elimina de este equipo. Para volver a entrar necesitas el servidor, tu contraseña maestra y, si lo usas, el código de dos pasos.
settings-security-lock-on-sleep = Bloquear al suspender o bloquear pantalla
settings-security-clear-clipboard = Vaciar portapapeles
settings-security-hide-capture = Ocultar { -app-name } en capturas y pantalla compartida
settings-security-hide-capture-desc = Windows muestra las ventanas en negro en las capturas y las excluye de Recall
settings-security-unlock = DESBLOQUEO
settings-security-require-master = Exigir contraseña maestra al iniciar la app
settings-security-require-master-desc = Desactivado: tras reiniciar basta con { $method }
settings-security-biometric-enrolled = { $biometric } está configurado
settings-security-biometric-unavailable = { $biometric } no está disponible
settings-security-enrol-tooltip = Configurar { $biometric }
settings-security-enrol = Activar
settings-security-enrol-label = Activar { $biometric }
settings-security-remove-biometric-tooltip = Desactivar { $biometric }
settings-security-remove-biometric-label = Quitar { $biometric }
settings-security-biometric-right-away = Desbloquear con { $biometric } al instante
settings-security-biometric-right-away-desc = Omite la pantalla de bloqueo; esta aparece si cancelas { $biometric }
settings-security-biometric-enrol-hint = Activa { $biometric } para usar esto
settings-security-pin-on = Desbloqueo con PIN activado
settings-security-pin-change-tooltip = Cambiar PIN
settings-security-pin-set-tooltip = Desbloquear con un PIN
settings-security-pin-change = Cambiar PIN
settings-security-pin-set = Crear PIN
settings-security-pin-remove-tooltip = Desactivar el desbloqueo con PIN
settings-security-pin-remove-label = Quitar PIN
settings-security-new-pin-placeholder = PIN nuevo (4 o más caracteres)
settings-security-new-pin-label = PIN nuevo
settings-security-repeat-pin-placeholder = Repite el PIN
settings-security-repeat-pin-label = Repetir PIN
settings-security-pin-error-label = Error de PIN
settings-security-save-pin = Guardar PIN
settings-security-pin-note = El PIN solo desbloquea este equipo. Tras cinco PIN incorrectos se desactiva hasta que crees otro. Con «Exigir contraseña maestra al iniciar la app» activado, el primer desbloqueo tras iniciar sigue pidiendo la contraseña maestra.
password-change-tooltip = Cambiar la contraseña con la que inicias sesión
password-change-explain = Se cierra la sesión en tus otros dispositivos y extensiones de navegador, que después necesitan la nueva contraseña. El desbloqueo con PIN, Touch ID y Windows Hello sigue funcionando en este equipo. La pista sustituye a la del servidor; vacía la elimina. Nadie puede recuperar una contraseña maestra olvidada.
password-change-current = Contraseña maestra actual
password-change-hint = Pista de la contraseña (opcional)
password-change-error-label = Error de la contraseña maestra
password-change-changing = Cambiando…
password-change-done = Contraseña maestra cambiada
password-change-log-in = La contraseña maestra ha cambiado. Termina de iniciar sesión con ella para continuar
password-change-same = La nueva contraseña maestra es igual que la actual
password-change-hint-is-password = La pista no puede ser la propia contraseña
password-change-hint-too-long = La pista puede tener como máximo 50 caracteres
settings-security-breach-checks = FILTRACIONES
settings-security-check-exposed = Comprobar contraseñas en filtraciones conocidas
settings-security-check-exposed-desc = El informe Expuestas envía los 5 primeros caracteres del hash SHA-1 de cada contraseña a api.pwnedpasswords.com; nunca la contraseña
settings-security-check-sites = Comprobar mis sitios en filtraciones conocidas
settings-security-check-sites-desc = El informe Filtrados descarga la lista pública de sitios filtrados de haveibeenpwned.com y la compara en este equipo; no se envía nada de la caja fuerte
settings-security-system-protection = PROTECCIÓN DEL SISTEMA

## Settings — Shortcuts
settings-shortcuts-note-label = Nota de { $label }
settings-shortcuts-quick-panel = Quick Panel
settings-shortcuts-generator = Generador de contraseñas
settings-shortcuts-new-send = Nuevo Send
settings-shortcuts-open-system-tooltip = Abrir atajos del sistema
settings-shortcuts-change-system = Cambiar en los ajustes del sistema…
settings-shortcuts-binding-lines-label = Líneas de atajos
settings-shortcuts-copy-bindings-tooltip = Copiar atajos
settings-shortcuts-copy-bindings-label = Copiar líneas de atajos

## Settings — Browsers
settings-browsers-integration = Integración con navegadores
settings-browsers-detected-header = NAVEGADORES DETECTADOS
settings-browsers-extension-notice = Cada navegador necesita además la extensión de { -app-name }: de Chrome Web Store (Chrome, Edge y otros navegadores Chromium), de Firefox Add-ons (Firefox y derivados como LibreWolf, Waterfox, Zen, Floorp e IceCat) o de la página de versiones de GitHub (github.com/avbel/vaultkeeper/releases).
settings-browsers-extension-notice-label = Aviso de la extensión
settings-browsers-none-found = No hay navegadores compatibles en este equipo
settings-browsers-use-with = Usar con { $name }
settings-browsers-allow-unverified = Permitir navegadores no verificados
settings-browsers-allow-unverified-desc = Para navegadores Chromium cuya app { -app-name } no puede verificar, como los portátiles o compilados por ti. Déjalo desactivado si no lo necesitas.
settings-browsers-unverified-warning = Seguridad débil: cualquier programa de tu cuenta puede hacerse pasar por un navegador y pedir conexión. Aprueba solo un navegador que acabes de configurar tú. Los no verificados siempre muestran el selector y nunca rellenan solos.
settings-browsers-warning-label = Aviso
settings-browsers-filling-header = RELLENADO
settings-browsers-require-biometric = Exigir { $biometric } para rellenar
settings-browsers-save-prompts = Ofrecer guardar accesos
settings-browsers-copy-totp = Copiar código TOTP tras rellenar
settings-browsers-fill-single = Rellenar al instante si solo coincide un acceso
settings-browsers-fill-single-desc = Omite el selector cuando un único acceso guardado coincide con un sitio donde ya elegiste uno en este navegador. { $biometric } se sigue aplicando.
settings-browsers-autofill = Rellenar accesos recordados al abrir una página
settings-browsers-autofill-desc = Rellena un acceso ya elegido al cargar la página, solo con la caja fuerte desbloqueada y sin { $biometric }. Los scripts de la página pueden leerlo.
settings-browsers-passkeys = Guardar y usar passkeys
settings-browsers-passkeys-desc = Los sitios crean passkeys en la caja fuerte y entran con ellas, tras { $biometric } o, si no hay, tu contraseña maestra. Desactivado: responden las passkeys del navegador.
settings-browsers-match-by = Comparar sitios por
settings-browsers-match-domain = Dominio
settings-browsers-match-exact = Host exacto
settings-browsers-paired-header = NAVEGADORES VINCULADOS
settings-browsers-none-paired = Aún no hay navegadores conectados
settings-browsers-last-use-label = Último uso de { $name }
settings-browsers-fingerprint-label = Huella de { $name }
settings-browsers-unpair-tooltip = Desvincular este navegador
settings-browsers-remove-label = Quitar { $name }

## Settings — Backup
settings-backup-password-error-label = Error de la contraseña de copia
settings-backup-password-placeholder = Contraseña de copia
settings-backup-repeat-placeholder = Repite la contraseña de copia
settings-backup-repeat-label = Repetir contraseña de copia
settings-backup-remove-password-tooltip = Quitar contraseña de copia
settings-backup-remove-password = Quitar contraseña
settings-backup-discard-tooltip = Descartar cambios
settings-backup-save-password-tooltip = Guardar contraseña de copia
settings-backup-save-password = Guardar contraseña
settings-backup-export-master-label = Contraseña maestra para exportar
settings-backup-export-password-placeholder = Contraseña del archivo exportado
settings-backup-export-password-label = Contraseña del archivo exportado
settings-backup-export-repeat-placeholder = Repite la contraseña de exportación
settings-backup-export-repeat-label = Repetir contraseña del archivo exportado
settings-backup-export-error-label = Error al exportar
settings-backup-export-cancel-tooltip = Cancelar exportación
settings-backup-export-pick-tooltip = Elegir carpeta y exportar
settings-backup-export-pick = Elegir carpeta y exportar…
settings-backup-restore-protected = { $file } tiene contraseña
settings-backup-restore-password-label = Contraseña del archivo
settings-backup-restore-error-label = Error al restaurar
settings-backup-restore-cancel-tooltip = Cancelar restauración
settings-backup-restore-cancel-label = Cancelar la restauración
settings-backup-restore-selected-tooltip = Abrir el archivo y añadir sus elementos
settings-backup-auto = Copias automáticas
settings-backup-auto-desc = Con la caja fuerte desbloqueada: un archivo JSON de Bitwarden con contraseña y un zip con los adjuntos, en la carpeta que elijas
settings-backup-folder = Carpeta
settings-backup-none-chosen = Sin elegir
settings-backup-folder-label = Carpeta de copias
settings-backup-choose-tooltip = Elegir carpeta de copias
settings-backup-choose = Elegir…
settings-backup-choose-label = Elegir la carpeta de copias
settings-backup-frequency = Frecuencia
settings-backup-daily = Diaria
settings-backup-weekly = Semanal
settings-backup-keep = Copias a conservar
settings-backup-password-set = Contraseña de copia creada
settings-backup-change-tooltip = Cambiar contraseña de copia
settings-backup-encrypt-tooltip = Cifrar copias
settings-backup-change = Cambiar
settings-backup-change-label = Cambiar la contraseña de copia
settings-backup-set-password = Crear contraseña
settings-backup-set-label = Crear la contraseña de copia
settings-backup-password-note = Bitwarden y { -server-name } piden esta contraseña al importar una copia. Nadie puede recuperarla: si la olvidas, las copias no se pueden abrir.
settings-backup-status-label = Estado de las copias
settings-backup-run-now-tooltip = Hacer una copia ahora
settings-backup-run-now = Hacer copia
settings-backup-export-once = Exportar una vez
settings-backup-export-tooltip = Exportar la caja fuerte a un archivo
settings-backup-export-button = Exportar…
settings-backup-restore-row = Restaurar o importar
settings-backup-restore-button = Elegir archivo…
settings-backup-restore-choose-label = Elegir un archivo para restaurar o importar
settings-backup-restore-note = Añade lo que falta en esta caja fuerte: desde una exportación de Bitwarden (.json o .zip), una copia de { -app-name } (.json, con el zip de adjuntos al lado), una base de datos de KeePass (.kdbx) con contraseña o una exportación CSV de un navegador u otro gestor de contraseñas. Los elementos ya presentes no cambian. Borra después el archivo CSV: sus contraseñas no están cifradas.

## Settings — SSH & CLI
settings-ssh-header = AGENTE SSH
settings-ssh-agent = Agente SSH
settings-ssh-error-label = Error del agente SSH
settings-ssh-pipe = Pipe
settings-ssh-socket = Socket
settings-ssh-copy-socket = Copiar ruta del socket
settings-ssh-config-hint = Para usarlo, añade a ~/.ssh/config:
settings-ssh-config-lines-label = Líneas de configuración SSH
settings-ssh-copy-config-tooltip = Copiar configuración SSH
settings-ssh-copy-config-label = Copiar líneas de configuración SSH
settings-ssh-approval = SSH requiere aprobación
settings-ssh-approval-always = Siempre
settings-ssh-approval-remember = Permitir recordar
settings-ssh-approval-remember-desc = Cada aviso ofrece «No volver a preguntar por esta clave» durante unos minutos o hasta el bloqueo. Los permisos recordados acaban al bloquear la caja fuerte y duran 1 hora como máximo si nunca se bloquea sola. Una clave aprobada para solicitudes locales sigue preguntando en las reenviadas.
settings-ssh-approval-always-desc = Cada solicitud de firma pide aprobación.
settings-ssh-approval-label = Aprobación SSH
settings-ssh-remembered-header = CLAVES RECORDADAS
settings-ssh-forget-all-tooltip = Volver a preguntar por todas las claves
settings-ssh-forget-all = Olvidar todo
settings-ssh-forget-all-label = Olvidar todos los permisos SSH recordados
settings-ssh-none-remembered = No hay claves recordadas. Elige una duración en el aviso SSH para no repetir aprobaciones.
settings-ssh-remembered-label = { $name }: recordada
settings-ssh-forget-key-tooltip = Volver a preguntar por esta clave
settings-ssh-forget-key-label = Olvidar el permiso de { $name }
settings-ssh-require-biometric = SSH requiere { $biometric }
settings-ssh-exceptions-biometric = Las claves SSH marcadas «Usar sin aprobación» en su formulario firman sin preguntar y sin { $biometric }.
settings-ssh-exceptions-plain = Las claves SSH marcadas «Usar sin aprobación» en su formulario firman sin preguntar.
settings-ssh-exceptions-label = Excepciones de aprobación SSH
settings-cli-header = ACCESO CLI
settings-cli-enable = Activar acceso CLI
settings-cli-enable-desc = Si se activa, los comandos CLI pueden leer los accesos marcados «Permitir acceso CLI». { -app-name } te pide desbloquear la caja fuerte cuando hace falta.
settings-cli-sends = Permitir que la CLI cree un Send
settings-cli-sends-desc = vaultkeeper send --send-immediately crea un Send y copia su enlace sin ventana. Cualquier programa de tu usuario podrá publicar texto con tu cuenta.
settings-cli-note = Salvo para crear un Send, el acceso CLI es de solo lectura. Los programas pueden conservar las credenciales que leen. Gestiona el acceso en { -app-name }.
settings-cli-setup-label = Comando de configuración CLI
settings-cli-copy-setup-tooltip = Copiar comando de configuración
settings-cli-copy-setup-label = Copiar comando de configuración CLI

## Common status & editing
common-edit = Editar
common-save = Guardar
common-saving = Guardando…
common-uploading = Subiendo…
common-status = Estado
common-offline-changes-hint = Sin conexión · los cambios requieren el servidor; están desactivados hasta que responda
common-edit-error-label = Error de edición
common-discard-changes = Descartar cambios
common-reveal = Revelar
common-warning = Aviso
common-hidden = oculto

## Manager window
manager-new-item = Nuevo elemento
manager-kind-login = Acceso
manager-kind-note = Nota segura
manager-kind-card = Tarjeta
manager-kind-identity = Identidad
manager-kind-ssh = Clave SSH
manager-kind-bank = Cuenta bancaria
manager-kind-license = Permiso de conducir
manager-kind-passport = Pasaporte
manager-kind-send = Send
manager-clipboard-label = Portapapeles
manager-clipboard-clears-in = { $label } · se borra en { $seconds } s
manager-no-items = Sin elementos
manager-lock-vault = Bloquear caja fuerte
manager-empty-title = Aún no hay elementos
manager-empty-body = Añade tu primer acceso
manager-empty-action = + Nuevo
manager-no-results-title = Sin resultados para «{ $query }»
manager-no-results-body = Revisa la ortografía o busca en todo
manager-clear-filters = Quitar filtros
manager-show-all-items = Mostrar todo
manager-no-sends-title = Aún no hay ningún Send
manager-no-sends-body = Comparte texto con un enlace cifrado que se borra solo
manager-new-send-action = + Nuevo Send
manager-select-item-title = Elige un elemento
manager-selecting-count = { $count ->
    [one] { $count } elemento seleccionado
   *[other] { $count } elementos seleccionados
}
manager-selecting-hint = Haz clic para marcar · { $mod }A todo · Esc cancela
manager-select-item-hint = ↑↓ mover · Intro copia la contraseña · { $mod }E editar
manager-select-send-title = Elige un Send
manager-select-send-hint = ↑↓ mover · Intro copia el enlace · { $mod }E editar
manager-batch-progress-label = Acción en lote en curso

## Sidebar
sidebar-new-subfolder = Nueva subcarpeta
sidebar-rename = Renombrar
sidebar-new-folder = Nueva carpeta
sidebar-folder-name-label = Nombre de carpeta
sidebar-folder-actions = Acciones de carpeta
sidebar-folder-actions-for = Acciones de la carpeta { $path }
sidebar-delete-folder-subfolders = ¿Eliminar carpeta? Los elementos pasan a Sin carpeta; las subcarpetas suben un nivel
sidebar-delete-folder = ¿Eliminar carpeta? Los elementos pasan a Sin carpeta
sidebar-show-sidebar = Mostrar barra lateral
sidebar-hide-sidebar = Ocultar barra lateral
sidebar-creating-folder = Creando carpeta…

## Item detail & edit form
detail-totp-code-label = Código TOTP
detail-open-in-browser = Abrir en el navegador
detail-open-field = Abrir { $label }
detail-copy-field = Copiar { $label }
detail-reprompt-hint = Este elemento pide tu contraseña maestra antes de mostrar o copiar secretos.
detail-reprompt-master-label = Contraseña maestra para confirmar
detail-cancel-reprompt = Cancelar confirmación
detail-reprompt-error-label = Error de confirmación
detail-organization = Organización
detail-no-collections = No hay colecciones donde puedas añadir
detail-save-collections = Guardar colecciones
detail-move-to-org = Mover a organización
detail-cancel-collections = Cancelar colecciones
detail-password-history-header = HISTORIAL DE CONTRASEÑAS
detail-close-history-tooltip = Cerrar historial
detail-close-history-label = Cerrar historial de contraseñas
detail-history-password-label = Contraseña usada hasta el { $date }
detail-history-hide-password = Ocultar contraseña usada hasta el { $date }
detail-history-reveal-password = Revelar contraseña usada hasta el { $date }
detail-history-copy-tooltip = Copiar contraseña antigua
detail-history-copy-label = Copiar contraseña usada hasta el { $date }
detail-history-make-current-tooltip = Usarla como contraseña actual
detail-history-restore-label = Restaurar contraseña usada hasta el { $date }
detail-history-make-current-question = ¿Usarla como contraseña actual?
detail-attachments-header = ADJUNTOS
detail-attach-file-tooltip = Adjuntar un archivo
detail-attach-file-label = Adjuntar archivo
detail-attachments-offline = Sin conexión · los adjuntos requieren el servidor
detail-no-attachments = Sin adjuntos
detail-save-file-tooltip = Guardar archivo
detail-save-attachment-label = Guardar { $name }
detail-delete-file-tooltip = Eliminar archivo
detail-delete-attachment-label = Eliminar { $name }
detail-delete-attachment-question = ¿Eliminar { $name }?
detail-item-name-label = Nombre del elemento
detail-unfavorite = Quitar favorito
detail-favorite = Favorito
detail-remove-favorite-label = Quitar de favoritos
detail-add-favorite-label = Añadir a favoritos
detail-breach-warning-label = Aviso de filtración
detail-collections = Colecciones
detail-change-collections = Cambiar colecciones
detail-change-ellipsis = Cambiar…
detail-move-to-org-ellipsis = Mover a organización…
detail-purpose-move-item = Crear carpeta y mover elemento
detail-edit-item = Editar elemento
detail-clone-item = Clonar elemento
detail-clone = Clonar
detail-share-tooltip = Compartir con enlace Send
detail-share = Compartir
detail-share-label = Compartir como enlace Send de un solo uso
detail-history-hide-tooltip = Ocultar historial de contraseñas
detail-history-show-tooltip = Mostrar historial de contraseñas
detail-history-button = Historial ({ $count })
detail-restore-from-trash = Restaurar de la papelera
detail-archive-item = Archivar elemento
detail-unarchive-item = Desarchivar elemento
detail-delete-forever-tooltip = Eliminar para siempre
detail-move-to-trash-tooltip = Mover a la papelera
detail-delete-forever-question = ¿Eliminar para siempre?
detail-unsaved-changes = Cambios sin guardar
detail-leave-save-tooltip = Guardar y cambiar
detail-leave-save-label = Guardar cambios y cambiar
detail-leave-discard-tooltip = Descartar y cambiar
detail-leave-discard = Descartar
detail-leave-discard-label = Descartar cambios y cambiar
detail-leave-cancel-tooltip = Seguir editando
detail-custom-field-name = Nombre del campo personalizado
detail-remove-field-tooltip = Quitar campo
detail-checked = Marcado
detail-generate-tooltip = Generar valor nuevo
detail-generate-field = Generar { $label }
detail-add-uri-tooltip = Añadir un sitio web
detail-add-uri = + Añadir URI
detail-match-rule-label = Regla de coincidencia de { $label }
detail-match-default = Por defecto
detail-match-domain = Dominio base
detail-match-host = Host
detail-match-starts-with = Empieza con
detail-match-exact = Exacta
detail-match-regex = Expresión regular
detail-match-never = Nunca
detail-match-regex-hint = { -app-name } ignora los patrones; otras apps de Bitwarden los usan
detail-match-domain-hint = Ajustes → Navegadores compara por host exacto, así que esta dirección también
detail-add-text-tooltip = Añadir campo de texto
detail-add-text = + Campo de texto
detail-add-hidden-tooltip = Añadir campo oculto
detail-add-hidden = + Campo oculto
detail-add-checkbox-tooltip = Añadir casilla
detail-add-checkbox = + Casilla
detail-add-linked-tooltip = Añadir campo vinculado
detail-add-linked = + Campo vinculado
detail-linked-target = Vinculado a
detail-passkey = Passkey
detail-passkey-created = Creada el { $date }
detail-passkey-saved = Guardada en este elemento
detail-passkey-remove-tooltip = Quitar passkey
detail-passkey-removed = Se eliminará al guardar
detail-passkey-keep = Conservar
detail-passkey-keep-tooltip = Conservar passkey
detail-ask-master-password = Pedir contraseña maestra
detail-allow-cli-access = Permitir acceso CLI
detail-skip-ssh-approval = Usar sin aprobación
detail-skip-ssh-forwarding = También con reenvío del agente
detail-ssh-skip-biometric-warning = «SSH requiere { $biometric }» está activado, pero esta clave omitirá { $biometric }.
detail-ssh-warning-label = Aviso de aprobación SSH
detail-save-changes-tooltip = Guardar cambios

## Send detail & edit form
send-name-label = Nombre del Send
send-status-label = Estado del Send
send-copy-link-tooltip = Copiar enlace del Send
send-copy-link = Copiar enlace
send-text = Texto
send-text-label = Texto del Send
send-hide-text-label = Ocultar texto
send-reveal-text-label = Revelar texto
send-copy-text = Copiar texto
send-file = Archivo
send-deletes = Se elimina
send-expires = Caduca
send-views = Vistas
send-required = Obligatoria
send-hidden-from-recipients = Oculto a destinatarios
send-private-note = Nota privada
send-edit-tooltip = Editar Send
send-remove-password-tooltip = Quitar contraseña del Send
send-remove-password = Quitar contraseña
send-delete-tooltip = Eliminar Send
send-delete-question = ¿Eliminar? El enlace dejará de funcionar
send-remove-password-question = ¿Quitar la contraseña? Cualquiera con el enlace podrá abrirlo
send-type-label = Tipo de Send
send-name = Nombre
send-name-placeholder = Qué compartes
send-text-to-share = Texto a compartir
send-hide-until-revealed = Ocultar el texto hasta que el destinatario lo revele
send-file-to-share = Archivo a compartir
send-pick-file-tooltip = Elegir un archivo
send-choose-file = Elegir archivo…
send-change-file = Cambiar archivo…
send-selected-file-label = Archivo elegido
send-max-file-size = El tamaño máximo es 100 MB.
send-deletion = Eliminación
send-deletion-date-label = Fecha de eliminación
send-deletion-hint = El Send y su enlace se eliminan para siempre en ese momento.
send-new-password = Contraseña nueva
send-password-label = Contraseña del Send
send-password-keep-placeholder = Déjala vacía para no cambiarla
send-password-optional-placeholder = Opcional
send-generate-password = Generar contraseña
send-password-hint = Los destinatarios la necesitan para abrir el enlace. Envíala por otra vía.
send-max-views = Máximo de vistas
send-no-limit = Sin límite
send-hide-email = Ocultar mi correo a los destinatarios
send-private-note-hint = Solo tú ves la nota; no se comparte.
send-save-tooltip = Guardar Send

## Emergency access
emergency-error-label = Error de acceso de emergencia
emergency-title = Acceso de emergencia
emergency-empty-body = Elige un contacto o invita a alguien de confianza para recuperar tu cuenta
emergency-row-accessible = { $name }, { $badge }
emergency-enter-invite-tooltip = Introducir invitación
emergency-accept-invitation-ellipsis = Aceptar invitación…
emergency-invite-tooltip = Invitar contacto de confianza
emergency-invite-button = + Invitar contacto
emergency-refresh = Actualizar
emergency-refresh-label = Actualizar acceso de emergencia
emergency-contact-name-label = Nombre del contacto
emergency-access-request-label = Solicitud de acceso
emergency-access = Acceso
emergency-wait-time = Espera
emergency-confirm-fingerprint-hint = Antes de confirmar, comprueba que coincide con lo que { $email } ve en su app { -app-name } o Bitwarden
emergency-confirm-contact-tooltip = Confirmar contacto
emergency-change-access = Cambiar acceso
emergency-access-type-label = Tipo de acceso
emergency-access-view = Ver
emergency-access-takeover = Tomar control
emergency-save-access-tooltip = Guardar ajustes de acceso
emergency-save-changes = Guardar cambios
emergency-grant-now-tooltip = Conceder acceso ya
emergency-reject-tooltip = Rechazar solicitud
emergency-resend-tooltip = Reenviar invitación
emergency-resend = Reenviar
emergency-confirm-this-contact-tooltip = Confirmar este contacto
emergency-confirm-ellipsis = Confirmar…
emergency-request-access-tooltip = Pedir acceso a la caja fuerte
emergency-request-access = Pedir acceso
emergency-view-vault-tooltip = Abrir caja fuerte compartida
emergency-view-vault = Ver caja fuerte
emergency-takeover-tooltip = Restablecer la contraseña del dueño
emergency-takeover-button = Tomar control…
emergency-remove-contact-tooltip = Quitar contacto
emergency-leave-question = ¿Renunciar? Pierdes el acceso de emergencia a esta cuenta
emergency-remove-question = ¿Quitar? { $name } pierde el acceso de emergencia
emergency-reject-question = ¿Rechazar? { $name } vuelve a la espera
emergency-invite-title = Invitar contacto de emergencia
emergency-contact-email-label = Correo del contacto
emergency-contact-email-placeholder = nombre@example.com
emergency-access-view-hint = Ver: puede leer tus elementos cuando se abra el acceso, sin cambiar nada.
emergency-access-takeover-hint = Tomar control: puede crear otra contraseña maestra y quedarse con tu cuenta.
emergency-wait-time-hint = Tiempo que tienes para rechazar una solicitud antes de que el acceso se abra solo.
emergency-send-invite-tooltip = Enviar invitación
emergency-send-invite = Enviar
emergency-accept-title = Aceptar invitación
emergency-accept-intro = Alguien te invitó como contacto de emergencia. Abre el correo y pega aquí el enlace de su botón.
emergency-accept-link-prompt = Pega el enlace de invitación del correo
emergency-accept-link-label = Enlace de invitación
emergency-accept-link-placeholder = https://…/#/accept-emergency?id=…&token=…
emergency-accept = Aceptar
emergency-takeover-title = Tomar control de { $email }
emergency-takeover-warning = No se puede deshacer. Esto cambia la contraseña maestra de { $email }. Perderá el acceso hasta que use la nueva.
emergency-new-master = Nueva contraseña maestra
emergency-repeat-new-master = Repetir nueva contraseña maestra
emergency-set-master-tooltip = Fijar nueva contraseña maestra
emergency-change-master = Cambiar contraseña maestra
emergency-cancel-takeover-tooltip = Cancelar toma de control
emergency-back-to-contact = Volver al contacto
emergency-vault-owner-label = Dueño de la caja fuerte
emergency-unreadable-items-label = Elementos ilegibles
emergency-no-readable-items = No hay elementos legibles

## Browser integration status (Settings — Browsers)
browser-status-off = Desactivada
browser-status-on = Activada
browser-status-signed-build = No puede iniciarse: requiere la app firmada
browser-status-unhardened = No puede iniciarse: falló el refuerzo del proceso

## Assign collections panel
assign-ownership-warning = La propiedad pasa a { $org }. El elemento no podrá volver a tu caja fuerte personal.

## Sidebar entries & reports
sidebar-all-items = Todo
sidebar-favorites = Favoritos
sidebar-types-header = Tipos
sidebar-folders-header = Carpetas
sidebar-no-folder = Sin carpeta
sidebar-reports-header = Informes
sidebar-send = Send
sidebar-emergency-access = Emergencia
sidebar-archive = Archivados
sidebar-trash = Papelera
sidebar-kind-logins = Accesos
sidebar-kind-cards = Tarjetas
sidebar-kind-identities = Identidades
sidebar-kind-notes = Notas seguras
sidebar-kind-ssh-keys = Claves SSH
sidebar-kind-bank-accounts = Cuentas bancarias
sidebar-kind-drivers-licenses = Permisos de conducir
sidebar-kind-passports = Pasaportes
report-exposed = Expuestas
report-breached = Filtrados
report-reused = Repetidas
report-weak = Débiles

## Item kinds & viewmodel copy labels
kind-login = Acceso
kind-note = Nota segura
kind-card = Tarjeta
kind-identity = Identidad
kind-ssh-key = Clave SSH
kind-bank-account = Cuenta bancaria
kind-drivers-license = Permiso de conducir
kind-passport = Pasaporte
kind-unsupported = Elemento no compatible
copy-button-label = Copiar { $label }
copy-label-username = usuario
copy-label-password = contraseña
copy-label-totp = TOTP
copy-label-uri = URI
copy-label-notes = notas
copy-label-card-number = número de tarjeta
copy-label-security-code = código de seguridad
copy-label-email = correo
copy-label-phone = teléfono
copy-label-public-key = clave pública
copy-label-private-key = clave privada
copy-label-field = campo

## Sync & footer status line
sync-not-yet = Sin sincronizar
sync-just-now = Sincronizado ahora
sync-minutes-ago = Sincronizado hace { $minutes } min
sync-hours-ago = Sincronizado hace { $hours } h
sync-days-ago = Sincronizado hace { $days } d
sync-failed = Error de sincronización: { $error }
status-offline-cached = Sin conexión — datos en caché
status-line = { $sync } · { $items } · { $ssh }
status-ssh-keys = { $count ->
    [one] Agente SSH: { $count } clave
   *[other] Agente SSH: { $count } claves
}
status-ssh-off = Agente SSH inactivo

## Account badges
account-badge-logged-out = sin sesión
account-badge-locked = bloqueada

## Server probe & errors
probe-reachable = Accesible
probe-reachable-software = Accesible · { $software }
server-software-unknown = Desconocido
error-locked = La caja fuerte está bloqueada
error-logged-out = Sin sesión iniciada
error-invalid-password = Contraseña maestra incorrecta
error-not-found = Elemento no encontrado
error-no-such-field = Nada que copiar
error-read-only = Este elemento es de solo lectura
error-decryption-failed = Error al descifrar
error-storage = Error de almacenamiento: { $error }
error-cache-damaged = La caché local está dañada; sincroniza de nuevo
error-logout-single = Sesión cerrada, pero falló un paso: { $error }
error-logout-multiple = Sesión cerrada, pero fallaron { $count } pasos
error-sandbox-file-refused = El sandbox de { -app-name } (VAULTKEEPER_LANDLOCK) no puede leer archivos fuera de sus carpetas: mueve el archivo a ~/.cache o reinicia sin el sandbox
error-cant-reach-server = No se puede conectar al servidor
error-not-compatible-server = No es un servidor compatible con Bitwarden
error-untrusted-host = Solicitud bloqueada a un host no fiable: { $host }
error-invalid-server-url = URL de servidor no válida
error-server-url-refused = URL de servidor rechazada: { $reason }
error-session-expired = Sesión caducada; inicia sesión de nuevo
error-tls-failed = Error de conexión segura: { $detail }
error-not-valid-url = URL no válida
error-wrong-credentials = Correo o contraseña maestra incorrectos
error-offline = Sin conexión: la caja fuerte es de solo lectura hasta que el servidor responda
error-conflict = Este elemento cambió en otro lugar desde que lo abriste; tus cambios no se guardaron
error-kdf-downgrade = El servidor pide un cifrado de la contraseña maestra más débil que el usado antes en esta cuenta, así que no se envió la contraseña. Si lo rebajaste tú, cierra la sesión de esta cuenta en vaultkeeper y vuelve a iniciarla
error-password-change-unconfirmed = El servidor no confirmó el cambio, así que ahora cualquiera de las dos contraseñas puede ser la correcta. Cierra la sesión e iníciala con la nueva; si el servidor la rechaza, usa la anterior
error-other-server = Esta cuenta ya está en este dispositivo con la dirección de servidor { $server }. Si tu servidor cambió de dirección, cierra primero la sesión de esa cuenta y luego inicia sesión aquí. Si no, no confíes en este servidor
error-unverified-address = «{ $login }» tiene una dirección web que no se puede verificar. Edita el inicio de sesión (restáuralo antes si está en la papelera), escribe la dirección en el campo vacío, guárdalo y vuelve a intentarlo
error-pin-unavailable = El desbloqueo con PIN está desactivado en esta cuenta. Desbloquea con tu contraseña maestra y crea un PIN en Ajustes
error-account-v2-unsupported = { -app-name } aún no puede abrir esta cuenta: usa el cifrado más nuevo de Bitwarden. Actualiza { -app-name } o usa por ahora las apps oficiales de Bitwarden
error-key-algorithm-unsupported = La clave de cifrado de esta cuenta usa un algoritmo que { -app-name } no admite ({ $alg })
error-account-keys-tampered = El servidor envió claves de cuenta con una firma no válida, así que la caja fuerte no se desbloqueó. Contacta con el administrador del servidor
error-account-keys-changed = Las claves de cifrado de tu cuenta cambiaron en otro dispositivo. Desbloquea de nuevo con tu contraseña maestra
error-item-date-invalid = Este elemento tiene una fecha que el nuevo formato no puede guardar, así que no se guardó. Edítalo en la app oficial de Bitwarden
error-security-version-newer = El nivel de seguridad de esta cuenta (versión { $version }) es más nuevo que el que admite { -app-name }, así que la caja fuerte es de solo lectura
error-item-newer-format = Este elemento se guardó en un formato más nuevo. Edítalo en la app oficial de Bitwarden
error-emergency-takeover-v2 = Aún no se puede tomar el control de una cuenta con el nuevo cifrado. Usa la app oficial de Bitwarden
error-upgrade-blocked = La cuenta no se migró al nuevo cifrado: { $reason }
error-upgrade-syncing = La migración al nuevo cifrado está terminando, así que aún no se pueden guardar cambios. Se podrá cuando la caja fuerte se sincronice, lo que ocurre solo en cuanto el servidor responda
error-upgrade-unfinished = La migración al nuevo cifrado no terminó, así que aún no se pueden guardar cambios. Abre Ajustes › General y pulsa Migrar para terminarla
upgrade-blocked-old-attachments = un elemento tiene un adjunto en un formato antiguo; ábrelo en la app oficial de Bitwarden y guarda el adjunto de nuevo
upgrade-blocked-private-key = no se puede abrir la clave privada de la cuenta
upgrade-blocked-items-unreadable = algunos elementos no se pueden descifrar
upgrade-blocked-no-master-password = la cuenta no tiene contraseña maestra
upgrade-blocked-account-recovery = la cuenta está inscrita en la recuperación de cuentas de una organización
upgrade-blocked-emergency-access = la cuenta da acceso de emergencia a alguien
upgrade-blocked-item-not-convertible = un elemento tiene datos que el nuevo formato no puede guardar, como una fecha con forma inusual
item-newer-format = Elemento guardado con una versión más nueva de Bitwarden

## Scheduled backups status & tray warnings
backup-tray-not-set-up = Copias sin configurar — abre Ajustes
backup-tray-failed = Error de copia: { $error }
backup-tray-no-backup-yet = Aún sin copia — desbloquea para hacerla
backup-tray-days-ago = Última copia hace { $days } días
backup-tray-skipped = La última copia omitió { $count } elementos, direcciones web o archivos ilegibles
backup-password-mismatch = Las contraseñas no coinciden
backup-password-too-short = Usa al menos 8 caracteres
backup-status-failed = Falló la última copia: { $error }
backup-status-set-password = Crea una contraseña de copia para empezar
backup-status-none-yet = Aún no hay copias
backup-status-today = Última copia hoy, { $time }
backup-status-at = Última copia: { $time }
sidebar-collections-header = Colecciones
sidebar-kind-other = Otros

## Settings timeout labels
settings-minutes = { $count ->
    [one] { $count } minuto
   *[other] { $count } minutos
}
settings-after-seconds = Tras { $seconds } s
settings-never = Nunca

## Send views & forms
send-preset-1h = 1 hora
send-preset-1d = 1 día
send-preset-2d = 2 días
send-preset-3d = 3 días
send-preset-7d = 7 días
send-preset-14d = 14 días
send-preset-30d = 30 días
send-span-under-minute = menos de un minuto
send-span-minutes = { $count } min
send-span-hours = { $count } h
send-span-days = { $count ->
    [one] { $count } día
   *[other] { $count } días
}
send-unavailable-disabled = Desactivado
send-unavailable-pending-deletion = Eliminación pendiente
send-unavailable-expired = Caducado
send-unavailable-view-limit = Límite de vistas alcanzado
send-views-of = { $count } de { $max }
send-views-count = { $count ->
    [one] { $count } vista
   *[other] { $count } vistas
}
send-subtitle-deletes-in = Se elimina en { $span }
send-subtitle-views = { $count }/{ $max } vistas
send-subtitle-password = contraseña
send-kind-text = Send de texto
send-kind-file = Send de archivo
send-kind-other = Send
send-status-link-works = El enlace funciona
send-deletion-in = { $date } (en { $span })
send-deletion-keep = Mantener · { $date }
send-err-name-required = Pon un nombre al Send
send-err-text-required = Escribe el texto a compartir
send-err-max-views = El máximo de vistas debe ser un número entero de 1 o más

## Emergency access views
emergency-not-invitation = No es un enlace de invitación de acceso de emergencia
emergency-empty-invitation = Pega el enlace de invitación del correo
emergency-days = { $count ->
    [one] { $count } día
   *[other] { $count } días
}
emergency-status-invited = Invitado
emergency-status-accepted = Aceptado
emergency-status-confirmed = Confirmado
emergency-status-recovery-initiated = Recuperación pedida
emergency-status-recovery-approved = Recuperación aprobada
emergency-remove-label-remove = Quitar
emergency-remove-label-leave = Renunciar
emergency-notice-asked = { $name } pidió acceso
emergency-info-waiting-accept = Esperando a que { $name } acepte la invitación del correo
emergency-info-waiting-confirm = Esperando a que { $name } confirme
emergency-info-waiting-recovery = En espera: el acceso se abre tras { $wait } salvo aprobación previa
emergency-info-approved = { $name } aprobó tu solicitud
emergency-group-trusted = Contactos de confianza
emergency-empty-trusted = Nadie puede recuperar tu cuenta aún
emergency-group-granted = Confían en ti
emergency-empty-granted = Nadie ha confiado en ti aún
emergency-err-invite-empty = Escribe el correo del contacto
emergency-err-invite-invalid = No parece una dirección de correo
emergency-err-password-empty = Escribe la nueva contraseña maestra
emergency-err-password-mismatch = Las contraseñas no coinciden
emergency-err-password-short = La contraseña maestra debe tener al menos 12 caracteres

## Refusal notification
refusal-summary = Vaultkeeper no se ha iniciado

## Item fields & edit errors
field-name = Nombre
field-title = Título
field-first-name = Nombre
field-middle-name = Segundo nombre
field-full-name = Nombre completo
field-last-name = Apellidos
field-company = Empresa
field-email = Correo
field-phone = Teléfono
field-address = Dirección
field-address-1 = Dirección 1
field-address-2 = Dirección 2
field-address-3 = Dirección 3
field-city = Ciudad
field-state = Estado/Provincia
field-postal-code = Código postal
field-country = País
field-username = Usuario
field-password = Contraseña
field-totp = TOTP
field-totp-key = Clave de autenticador (TOTP)
field-uri = URI
field-uri-numbered = URI { $number }
field-url = URL
field-ssn = N.º seg. social
field-passport = Pasaporte
field-passport-number = N.º de pasaporte
field-license = Permiso
field-license-number = N.º de permiso
field-cardholder = Titular
field-cardholder-name = Nombre del titular
field-brand = Marca
field-number = Número
field-expires = Caduca
field-exp-month = Mes de caducidad
field-exp-year = Año de caducidad
field-security-code = Cód. seguridad
field-public-key = Clave pública
field-private-key = Clave privada
field-fingerprint = Huella
field-notes = Notas
field-custom-field = Campo personalizado
field-ssh-approval = Aprobación SSH
detail-ssh-approval-forwarded = No se pide, tampoco con reenvío del agente
detail-ssh-approval-only = No se pide (con reenvío del agente, sí)
detail-checkbox-checked = Marcado
detail-checkbox-unchecked = Sin marcar
detail-linked = Vinculado: { $field }
detail-linked-unknown = Vinculado a un campo desconocido
edit-err-name-required = El nombre es obligatorio
edit-err-custom-name-required = El campo necesita un nombre
edit-err-reserved-custom-name = Este nombre de campo está reservado para las opciones de abajo
edit-err-unsupported = Los elementos no compatibles no se pueden editar

## Password breach notice
report-breach-with-date = Filtración de { $title } el { $date } · contraseña cambiada por última vez: { $set }. Cámbiala.
report-breach-unknown-date = Filtración de { $title } el { $date } · la caja fuerte no sabe cuándo se creó esta contraseña. Cámbiala si no lo hiciste tras la filtración.

## Server URL validation
server-url-http-warning = http sin cifrar: úsalo solo en una red local de confianza o para pruebas.
server-url-err-empty = Escribe la URL del servidor
server-url-err-invalid = URL no válida
server-url-err-insecure-public = Usa https:// — http solo se permite en localhost y redes privadas
server-url-err-unsupported-scheme = Solo se admiten URL https://

## Shortcut recorder notices
hotkey-unavailable-macos = Otra app usa este atajo o macOS lo reserva. Elige otro.
hotkey-unavailable-windows = Otra app usa este atajo o Windows lo reserva. Elige otro.
hotkey-unavailable-other = Otra app usa este atajo o tu escritorio lo reserva. Elige otro.
hotkey-altgr-warning = Ctrl+Alt actúa como AltGr en algunos teclados y puede impedir escribir caracteres como @. Considera añadir Mayús.
hotkey-err-needs-modifier = Añade { $modifiers } al atajo
hotkey-err-unsupported-key = Esta tecla no puede ser un atajo global

## Auth & Login controllers
auth-provider-authenticator = Autenticador
auth-provider-email = Correo
auth-provider-recovery-code = Código de recuperación
auth-provider-yubikey = YubiKey OTP
auth-provider-duo = Duo
auth-provider-duo-org = Duo (organización)
auth-hint-yubikey = Haz clic en el campo, conecta tu YubiKey y tócala: escribe el código.
auth-hint-duo = Aprueba el acceso en Duo, copia la dirección de la página final del navegador y pégala aquí. Si el navegador ofrece abrir Bitwarden, recházalo.
auth-wrong-pin = { $count ->
    [one] PIN incorrecto · { $count } intento más antes de desactivar el PIN
   *[other] PIN incorrecto · { $count } intentos más antes de desactivar el PIN
}
auth-wrong-password-attempt = Contraseña maestra incorrecta (intento { $attempts }) · revisa Bloq Mayús y reintenta
auth-biometric-failed = Error de { $biometric }: { $error } · usa tu contraseña maestra
auth-enter-credentials = Escribe tu correo y contraseña maestra
auth-hint-enter-email = Escribe primero tu correo
auth-hint-sent = Si esta cuenta tiene una pista de contraseña, el servidor la envía por correo a { $email }
auth-hint-shown = Pista de contraseña de { $email }: { $hint }
auth-enter-code = Escribe el código
auth-paste-duo-url = Pega la dirección completa de la página a la que Duo envió tu navegador
auth-unsupported-2fa = Esta cuenta requiere un método de dos pasos que Vaultkeeper aún no admite
auth-enter-email = Escribe tu correo
auth-duo-no-prompt = El servidor no envió una solicitud de Duo utilizable
auth-duo-no-browser = No se pudo abrir el navegador

## Auto-type toasts
autotype-accessibility-needed = Permite Vaultkeeper en Ajustes del Sistema → Privacidad y seguridad → Accesibilidad y reinténtalo
autotype-no-target = No hay app donde escribir: abre Quick Panel desde esa app
autotype-keys-held = Suelta las teclas del atajo y reinténtalo
autotype-no-password = Este acceso no tiene contraseña que escribir
autotype-locked-while-typing = Autoescritura detenida: se bloqueó la caja fuerte
autotype-control-characters = El campo «{ $field }» de este inicio de sesión tiene caracteres de control (como un salto de línea) y no se ha escrito, para no enviar pulsaciones inesperadas
autotype-field-username = usuario
autotype-field-password = contraseña

## Browser prompts
browser-another-site = otro sitio
browser-confirm-other-site = { $item } está guardado para { $savedHost }, no { $pageHost }. ¿Rellenar aquí igualmente?
browser-wrong-password = Contraseña maestra incorrecta · reinténtalo
browser-password-check-failed = No se pudo comprobar la contraseña · reinténtalo
browser-new-login-choice = Nuevo acceso

## Clipboard & copy feedback
copy-waiting-permission = Esperando el permiso del portapapeles: en el diálogo del sistema activa «Permitir la interacción remota» y pulsa «Compartir»
copy-waiting-clipboard = Esperando el portapapeles…
copy-nothing = Nada que copiar
copy-copied = Copiado: { $label }
copy-failed = Error al copiar: { $error }
copy-label-generated-password = contraseña generada

## Generated passwords list
generated-saved-login = Guardada como acceso. Añade su usuario en la caja fuerte.
generated-password-copied = Contraseña copiada
generated-copy-failed = No se pudo copiar: { $error }
generated-save-failed = No se pudo guardar: { $error }
generated-remove-failed = No se pudo quitar: { $error }
generated-age-just-now = Ahora mismo
generated-age-minutes = hace { $count } min
generated-age-hours = hace { $count } h

## Login requests
login-request-confirmed = Acceso confirmado
login-request-denied = Acceso denegado

## Reprompt
reprompt-confirm-in-manager-mac = Abre la ventana principal (⌘O) para confirmar tu contraseña maestra
reprompt-confirm-in-manager-other = Abre la ventana principal (Ctrl+O) para confirmar tu contraseña maestra

## App-wide toasts
toast-offline = Sin conexión — se muestran datos en caché
toast-synced = Caja fuerte sincronizada
toast-settings-reset = No se pudieron leer los ajustes y se restablecieron; el archivo anterior queda como settings.json.broken

## Manager list, empty states & actions
manager-empty-checking = Comprobando contraseñas…
manager-empty-exposed-unchecked = Sin comprobar en filtraciones conocidas
manager-empty-breached-unavailable = La lista de sitios filtrados no está disponible
manager-empty-nothing-found = Nada encontrado
manager-empty-trash = Papelera vacía
manager-empty-archive = No hay archivados
manager-empty-ssh = Sin claves SSH
manager-collections-saved = Colecciones guardadas
manager-moved-to-org = Movido a la organización

## Manager batch actions
batch-moving-to = { $count ->
    [one] Moviendo { $count } elemento a { $folder }…
   *[other] Moviendo { $count } elementos a { $folder }…
}
batch-removing-from-folders = { $count ->
    [one] Sacando { $count } elemento de su carpeta…
   *[other] Sacando { $count } elementos de sus carpetas…
}
batch-trashing = { $count ->
    [one] Moviendo { $count } elemento a la papelera…
   *[other] Moviendo { $count } elementos a la papelera…
}
batch-restoring = { $count ->
    [one] Restaurando { $count } elemento…
   *[other] Restaurando { $count } elementos…
}
batch-archiving = { $count ->
    [one] Archivando { $count } elemento…
   *[other] Archivando { $count } elementos…
}
batch-unarchiving = { $count ->
    [one] Desarchivando { $count } elemento…
   *[other] Desarchivando { $count } elementos…
}
batch-deleting = { $count ->
    [one] Eliminando { $count } elemento para siempre…
   *[other] Eliminando { $count } elementos para siempre…
}
batch-done-moved = { $count ->
    [one] { $count } elemento movido
   *[other] { $count } elementos movidos
}
batch-done-partial-moved = { $count ->
    [one] { $count } elemento movido; { $left } ya cambiados o hechos
   *[other] { $count } elementos movidos; { $left } ya cambiados o hechos
}
batch-done-trashed = { $count ->
    [one] A la papelera: { $count } elemento
   *[other] A la papelera: { $count } elementos
}
batch-done-partial-trashed = { $count ->
    [one] A la papelera: { $count } elemento; { $left } ya cambiados o hechos
   *[other] A la papelera: { $count } elementos; { $left } ya cambiados o hechos
}
batch-done-restored = { $count ->
    [one] { $count } elemento restaurado
   *[other] { $count } elementos restaurados
}
batch-done-partial-restored = { $count ->
    [one] { $count } elemento restaurado; { $left } ya cambiados o hechos
   *[other] { $count } elementos restaurados; { $left } ya cambiados o hechos
}
batch-done-archived = { $count ->
    [one] { $count } elemento archivado
   *[other] { $count } elementos archivados
}
batch-done-partial-archived = { $count ->
    [one] { $count } elemento archivado; { $left } ya cambiados o hechos
   *[other] { $count } elementos archivados; { $left } ya cambiados o hechos
}
batch-done-unarchived = { $count ->
    [one] { $count } elemento desarchivado
   *[other] { $count } elementos desarchivados
}
batch-done-partial-unarchived = { $count ->
    [one] { $count } elemento desarchivado; { $left } ya cambiados o hechos
   *[other] { $count } elementos desarchivados; { $left } ya cambiados o hechos
}
batch-done-deleted = { $count ->
    [one] Eliminado para siempre: { $count } elemento
   *[other] Eliminados para siempre: { $count } elementos
}
batch-done-partial-deleted = { $count ->
    [one] Eliminado para siempre: { $count } elemento; { $left } ya cambiados o hechos
   *[other] Eliminados para siempre: { $count } elementos; { $left } ya cambiados o hechos
}

## Manager detail & edit
detail-offline-changes = Sin conexión: los cambios requieren el servidor
detail-attachments-need-server = Los adjuntos requieren el servidor
detail-saving-file = Guardando { $name }…
detail-deleting-file = Eliminando { $name }…
detail-uploading-file = Subiendo { $name }…
edit-offline-save = Sin conexión: guardar requiere el servidor
edit-conflict-hint = { $message } · Cancela para cargar la última versión
edit-clone-name = { $name } - copia
edit-clone-notice-passkey = La passkey no se copia
edit-clone-notice-both = Los adjuntos y la passkey no se copian
edit-clone-notice-attachments = Los adjuntos no se copian
edit-title-new-login = Nuevo acceso
edit-title-edit-login = Editar acceso
edit-title-new-note = Nueva nota segura
edit-title-edit-note = Editar nota segura
edit-title-new-card = Nueva tarjeta
edit-title-edit-card = Editar tarjeta
edit-title-new-identity = Nueva identidad
edit-title-edit-identity = Editar identidad
edit-title-new-ssh-key = Nueva clave SSH
edit-title-edit-ssh-key = Editar clave SSH
edit-title-new-bank-account = Nueva cuenta bancaria
edit-title-edit-bank-account = Editar cuenta bancaria
edit-title-new-drivers-license = Nuevo permiso de conducir
edit-title-edit-drivers-license = Editar permiso de conducir
edit-title-new-passport = Nuevo pasaporte
edit-title-edit-passport = Editar pasaporte
edit-title-new-unsupported = Nuevo elemento no compatible
edit-title-edit-unsupported = Editar elemento no compatible

## Manager emergency access toasts
emergency-offline-write = El acceso de emergencia no se puede cambiar sin conexión
emergency-role-trusted = Puede recuperar tu cuenta
emergency-role-granted = Puedes recuperar su cuenta
emergency-invite-resent = Invitación reenviada
emergency-access-approved = Acceso aprobado
emergency-request-rejected = Solicitud rechazada
emergency-access-requested = Acceso solicitado
emergency-left = Has renunciado
emergency-contact-removed = Contacto quitado
emergency-contact-confirmed = Contacto confirmado
emergency-changes-saved = Cambios guardados
emergency-invite-sent = Invitación enviada
emergency-invite-accepted = Invitación aceptada. Falta que el contacto confirme
emergency-master-changed = Contraseña maestra cambiada
emergency-vault-unreadable = { $count ->
    [one] { $count } elemento no se pudo descifrar
   *[other] { $count } elementos no se pudieron descifrar
}
emergency-vault-owner-title = Caja fuerte de { $owner }

## Manager history
history-copy-label-old-password = contraseña antigua
history-password-restored = Contraseña restaurada · la reemplazada está en el historial

## Manager new folder
folder-creating-and-moving = { $count ->
    [one] Creando { $name } y moviendo { $count } elemento…
   *[other] Creando { $name } y moviendo { $count } elementos…
}
folder-moved-to-new = Movido a la carpeta nueva { $folder }
folder-moved = { $count ->
    [one] { $count } elemento movido a { $folder }
   *[other] { $count } elementos movidos a { $folder }
}
folder-moved-new = { $count ->
    [one] { $count } elemento movido a la carpeta nueva { $folder }
   *[other] { $count } elementos movidos a la carpeta nueva { $folder }
}
folder-moved-partial = { $count ->
    [one] { $count } elemento movido a { $folder }; { $left } ya cambiados o hechos
   *[other] { $count } elementos movidos a { $folder }; { $left } ya cambiados o hechos
}
folder-moved-new-partial = { $count ->
    [one] { $count } elemento movido a la carpeta nueva { $folder }; { $left } ya cambiados o hechos
   *[other] { $count } elementos movidos a la carpeta nueva { $folder }; { $left } ya cambiados o hechos
}
folder-created-move-failed = { $folder } creada, pero falló el traslado: { $error }
folder-create-failed = No se pudo crear la carpeta: { $error }

## Manager report warnings
report-exposed-unchecked = No se pudieron comprobar las contraseñas en filtraciones conocidas
report-sites-unchecked = No se pudo cargar la lista de sitios filtrados
report-sites-stale = No se pudo actualizar la lista de sitios filtrados; se usa la del { $date }

## Manager Sends
send-save-or-cancel-first = Guarda o cancela antes el Send
send-copy-label-link = Enlace del Send
send-copy-label-text = Texto del Send
send-offline-write = Los Send no se pueden cambiar sin conexión
send-only-text-editable = Aquí solo se editan Send de texto
send-save-or-cancel-edit-first = Guarda o cancela antes la edición
send-form-already-open = Ya hay un formulario de Send abierto. Guárdalo o cancélalo y ejecuta vaultkeeper send de nuevo
send-edit-title = Editar Send
send-new-title = Nuevo Send
send-views-hint = Abierto hasta ahora: { $views }
send-choose-regular-file = Elige un archivo normal para compartir
send-file-too-large = Los Send de archivo se limitan a 100 MB
send-file-unreadable = No se pudo leer el archivo elegido
send-choose-file-error = Elige un archivo para compartir
send-created-copied = Send creado · enlace copiado

## Manager share & trash & sidebar
share-copy-label-link = Enlace
share-copied-toast = { $shown } se copió al portapapeles
trash-empty-none = Nada eliminado: lo que queda en la papelera es de solo lectura
trash-empty-done = { $count ->
    [one] { $count } elemento eliminado para siempre
   *[other] { $count } elementos eliminados para siempre
}
sidebar-offline-folders = Las carpetas no se pueden cambiar sin conexión

## Settings — Backup
settings-backup-unchanged = Sin cambios desde la última copia
settings-backup-saved-both = Guardados { $file } y { $attachments }
settings-backup-saved-one = Guardado { $file }
settings-backup-left-out = { $saved }. Omitidos por ilegibles o no verificables: { $items } elementos o direcciones web y { $attachments } adjuntos
settings-backup-restored = Añadidos: { $items } elementos, { $folders } carpetas y { $attachments } adjuntos
# Two sentences of one restore result.
settings-backup-sentences = { $first }. { $second }
settings-backup-already-present = Ya en la caja fuerte: { $count }
settings-backup-in-trash = En la papelera: { $count } (restáuralos desde allí)
settings-backup-restore-left-out = Omitidos: { $items } elementos y { $attachments } adjuntos ilegibles o sin correspondencia
settings-backup-attachments-missing = No se encontró el zip de adjuntos junto a la copia con su nombre original
settings-backup-restore-stopped = Proceso detenido: { $reason }; elige el archivo de nuevo para continuar. { $summary }
settings-backup-enter-master = Escribe tu contraseña maestra
settings-backup-failed = Error de copia: { $error }
settings-backup-enter-password = Escribe la contraseña del archivo
settings-backup-wrong-password = Contraseña incorrecta para este archivo
settings-backup-password-required = Escribe la contraseña con que se guardó este archivo
settings-backup-restore-failed = No se pudieron añadir los elementos: { $error }

## Settings — Browsers
settings-browser-idle-hint = Sin uso en 3 meses
settings-browser-last-used = Último uso: { $time }
settings-browser-never-used = Nunca usado
settings-browser-not-used-since-update = Sin uso desde la actualización
settings-browser-unverifiable = No se puede verificar en este sistema: solo se conecta si se permiten navegadores no verificados
settings-browser-safari-note = Activa también { -app-name } en Safari → Ajustes → Extensiones

## Settings — General, Appearance, SSH, CLI, Security
settings-tray-icon-label = Icono de la bandeja
settings-menu-bar-icon-label = Icono de la barra de menús
settings-cli-path-hint = Copia y pega este comando en tu terminal (sh, Bash o Zsh). Añade Vaultkeeper al PATH de esa shell (en fish, pasa la misma carpeta a fish_add_path). Para tenerlo en terminales nuevos, añade el comando al archivo de inicio de tu shell. Ejecútalo también en la shell del agente si usa otra. Luego ejecuta vaultkeeper --help.
settings-cli-path-hint-configured = { $file } ya pone vaultkeeper en el PATH, así que los terminales nuevos de esa shell lo encuentran. Para otra shell, o la de un agente que no lea ese archivo, añade este comando a su archivo de inicio. Luego ejecuta vaultkeeper --help.
settings-checking = Comprobando…
settings-auto-update-linux = Busca a diario una versión nueva y enlaza a su página cuando sale
settings-copy-ssh-config = líneas de configuración SSH
settings-copy-socket-path = ruta del socket
settings-copy-cli-command = comando de configuración CLI
settings-biometric-unlock-to-enroll = Desbloquea la caja fuerte para activar { $biometric }
settings-pin-mismatch = Los PIN no coinciden
settings-pin-too-short = Usa al menos 4 caracteres
settings-pin-too-long = Usa 64 caracteres como máximo
settings-pin-saved = PIN guardado
settings-pin-removed = PIN quitado
settings-windows-ssh-hint = OpenSSH de Windows (ssh.exe) usa esta pipe por sí solo; antes detén y desactiva el servicio «OpenSSH Authentication Agent». Git para Windows necesita core.sshCommand = C:/Windows/System32/OpenSSH/ssh.exe, y WSL un puente como npiperelay.
settings-updates-managed = Gestionado por { $manager } — ejecuta { $command }

## Settings — Shortcuts
settings-hotkey-slot-quick = Quick Panel
settings-hotkey-slot-generator = Generador de contraseñas
settings-hotkey-slot-send = Nuevo Send
settings-hotkey-hyprland-not-bound = Aún sin asignar. Añade la línea de abajo a tu configuración de Hyprland.
settings-hotkey-hyprland-lua-hint = Añade a ~/.config/hypr/bindings.lua y ejecuta hyprctl reload (Hyprland no tiene diálogo de atajos para apps):
settings-hotkey-hyprland-global-hint = Añade a tu configuración de Hyprland y ejecuta hyprctl reload (Hyprland no tiene diálogo de atajos para apps):
settings-hotkey-pending = Esperando que confirmes el atajo en el diálogo del escritorio (puede estar detrás de otras ventanas).
settings-hotkey-unassigned = Tu escritorio aún no lo ha asignado. Usa «Cambiar en los ajustes del sistema…».
settings-hotkey-assigned = Tu escritorio usa: { $trigger }
settings-hotkey-manual-sway = Este escritorio no puede registrar atajos globales para apps. Añade a tu configuración de Sway:
settings-hotkey-manual-hyprland = Este escritorio no puede registrar atajos globales para apps. Añade a tu configuración de Hyprland:
settings-hotkey-manual-omarchy = Este escritorio no puede registrar atajos globales para apps. Añade a ~/.config/hypr/bindings.lua:
settings-hotkey-manual-other = Este escritorio no puede registrar atajos globales para apps. Asigna `vaultkeeper search` (y `vaultkeeper generator` o `vaultkeeper send`) a teclas en los ajustes de teclado de tu escritorio.
settings-hotkey-copy-lines = líneas de atajos
settings-hotkey-quick-required = Quick Panel necesita un atajo
settings-hotkey-already-used = Ya es el atajo de { $slot }

## SSH approval prompt & remembered keys
ssh-remember-ask = Preguntar siempre
ssh-remember-5m = Durante 5 minutos
ssh-remember-5m-short = 5 min
ssh-remember-15m = Durante 15 minutos
ssh-remember-15m-short = 15 min
ssh-remember-30m = Durante 30 minutos
ssh-remember-30m-short = 30 min
ssh-remember-1h = Durante 1 hora
ssh-remember-1h-short = 1 hora
ssh-remember-until-lock = Hasta el bloqueo
ssh-remember-until-lock-short = hasta el bloqueo
ssh-process-pid = { $process } (pid { $pid })
ssh-until-today = hasta las { $time }
ssh-until-tomorrow = hasta mañana { $time }
ssh-until-date = hasta { $date } { $time }
ssh-until-forwarding = { $when } · reenvío

## Security key (WebAuthn 2FA)
security-key-label = Llave de seguridad
security-key-prompt-windows = Sigue el aviso de Windows
security-key-prompt-other = Conecta tu llave de seguridad y tócala, o acércala al lector NFC
security-key-prompt-bluetooth = Enciende tu llave Bluetooth y pulsa su botón. Vincúlala antes en los ajustes de Bluetooth del sistema.
security-key-enter-pin = Escribe el PIN de la llave de seguridad
security-key-checking-pin = Comprobando el PIN…
security-key-no-challenge = El servidor no envió un desafío utilizable para la llave
security-key-touch = Toca tu llave de seguridad
security-key-choose-key = Hay varias llaves conectadas: toca la que quieras usar
security-key-enter-your-pin = Escribe el PIN de tu llave de seguridad
security-key-wrong-pin-left = PIN incorrecto, quedan { $left } intentos
security-key-wrong-pin-retry = PIN incorrecto, reinténtalo
security-key-unavailable-mac = No se pueden usar llaves de seguridad en este Mac
security-key-unavailable-pc = No se pueden usar llaves de seguridad en este PC
security-key-unavailable-computer = No se pueden usar llaves de seguridad en este equipo

## Security / Protection catalog & controller
security-status-updated = Estado de protección actualizado
security-copy-command = ese comando
security-copy-install-command = el comando de instalación
security-copy-label-details = detalles de protección
security-enroll-no-binary = No se encuentra esta compilación: { $error }
security-enroll-waiting = Esperando la contraseña de administrador…
security-enroll-done = Esta compilación está registrada
security-enroll-failed = No registrada: { $error }
security-group-memory = MEMORIA
security-group-stored-secrets = SECRETOS GUARDADOS
security-group-isolation = AISLAMIENTO
security-group-session = SESIÓN
security-group-desktop = INTEGRACIÓN CON EL ESCRITORIO · no se cuenta arriba
security-level-active = Activa
security-level-limited = Limitada
security-level-off = Inactiva
security-level-missing = Falta
security-action-enroll = Registrar…
security-action-install = Instalar…
security-accessible-row = { $title }, { $level }. { $detail }
security-summary-all-one = 1 protección activa
security-summary-all = Las { $total } protecciones activas
security-summary-some = { $total ->
    [one] { $active } de { $total } protección activa
   *[other] { $active } de { $total } protecciones activas
}
security-summary-limited = · { $count } limitadas
security-summary-off = · { $count } inactivas
security-summary-missing = · { $count } faltan
security-section-attention = REQUIERE ATENCIÓN

## Protection catalog rows
prot-key-memory-title = Claves de cifrado en memoria
prot-key-memory-protects = Mantiene tus claves lejos de otros programas, el swap y los volcados de fallos mientras la caja fuerte está desbloqueada.
prot-key-memory-none = No se pudo obtener memoria protegida.
prot-key-memory-memfd = Las claves están en memoria que ni las herramientas del kernel pueden leer.
prot-key-memory-keyctl = Las claves están en el llavero del kernel: a salvo del swap, pero menos aisladas que en memoria secreta.
prot-key-memory-mlock = Las claves están fijadas en memoria normal: solo a salvo del swap.

prot-memory-read-title = Lectura de memoria por otros programas
prot-memory-read-protects = Impide que otros programas de tu usuario lean la memoria de Vaultkeeper o conecten un depurador.
prot-memory-read-active = Vaultkeeper está cerrado a depuradores y volcados de memoria.
prot-not-in-effect = Sin efecto:
prot-not-available = No disponible:

prot-bpf-title = Protección frente a otros programas
prot-bpf-protects = Impide que los programas que ejecutas, incluso con tu usuario, lean los archivos de Vaultkeeper, hablen con sus sockets o lean su memoria.
prot-bpf-active = Activa. Solo esta compilación de Vaultkeeper puede abrir su carpeta, usar sus sockets o conectarse a él.
prot-bpf-not-installed = Inactiva. Es opcional y requiere una instalación única como administrador.
prot-bpf-not-enrolled = Instalada, pero esta compilación de Vaultkeeper aún no está registrada, como tras una actualización.
prot-bpf-not-registered = Instalada, pero tus carpetas aún no están protegidas: Vaultkeeper las registra al iniciarse.

prot-secret-files-title = Datos de sesión en disco
prot-secret-files-protects = Mantiene ilegibles los tokens de sesión guardados si alguien copia tus archivos o tu disco.
prot-secret-files-tpm = Cifrados, y la clave está ligada al chip de seguridad (TPM) de este equipo.
prot-secret-files-host = Cifrados, con la clave ligada a esta instalación del sistema, no a un chip de seguridad. Una copia de todo el disco aún contiene la clave.
prot-secret-files-unknown = Cifrados y ligados a este equipo, pero no se pudo leer el tipo de clave.
prot-secret-files-unreachable = El servicio de credenciales del sistema (systemd-creds) se reinició; Vaultkeeper podrá usarlo de nuevo cuando se reinicie.
prot-secret-files-unreachable-manual = El servicio de credenciales del sistema (systemd-creds) se reinició; Vaultkeeper podrá usarlo de nuevo cuando lo reinicies.
prot-secret-files-failing = Ahora no se pueden leer ni guardar los tokens de sesión.
prot-secret-files-no-creds = Cifrados, pero no ligados a este equipo: systemd-creds no se puede usar.

prot-sandbox-title = Sandbox de la app
prot-sandbox-protects = Limita los archivos y programas que Vaultkeeper puede tocar, para que un fallo suyo no sirva para llegar a tus claves SSH o al perfil del navegador.
prot-sandbox-full = Activo. Vaultkeeper solo accede a sus archivos y al sistema.
prot-sandbox-partial = Activo, pero este kernel aplica solo parte de las reglas (Landlock ABI { $abi }).
prot-sandbox-not-requested = Inactivo. Es opcional por ahora porque también impide abrir archivos fuera de las carpetas de Vaultkeeper.
prot-sandbox-no-landlock = Lo pediste, pero este kernel no tiene Landlock.
prot-sandbox-failed-prefix = Lo pediste, pero no se pudo aplicar:

prot-kernel-title = Quién se conecta
prot-kernel-protects = Comprueba qué programa hay al otro lado de cada conexión (navegador, línea de comandos, SSH), para que nada se haga pasar por Vaultkeeper.
prot-kernel-none = Este kernel no puede identificar los programas que se conectan.
prot-kernel-peer-pidfd = Los programas se identifican con una comprobación más antigua (kernel anterior a 6.13).
prot-kernel-pidfd-get-info = El kernel identifica directamente cada programa que se conecta.

prot-runtime-dir-title = Carpeta privada para conexiones
prot-runtime-dir-protects = Guarda las conexiones internas de Vaultkeeper en una carpeta que solo tu cuenta puede abrir y que se borra al cerrar sesión.
prot-runtime-dir-active = Se usa la carpeta privada de tu sesión.
prot-runtime-dir-off = Sin carpeta privada de sesión.

prot-wayland-title = Aislamiento de pantalla y teclado
prot-wayland-protects = Otras apps no pueden registrar tus pulsaciones ni leer las ventanas de Vaultkeeper, algo que el antiguo sistema X11 permitía.
prot-wayland-active = En una sesión Wayland.
prot-wayland-off = No es una sesión Wayland.

prot-clipboard-title = Contraseñas copiadas
prot-clipboard-protects = Mantiene las contraseñas copiadas fuera del historial del portapapeles y las borra pasado el tiempo que fijes.
prot-clipboard-off = No se puede copiar.
prot-clipboard-secret = Las copias se marcan como secretas y los gestores de portapapeles las omiten.
prot-clipboard-portal = Las copias usan el permiso de portapapeles del escritorio.
prot-clipboard-plain = Las copias usan el portapapeles normal: una app de historial puede registrarlas. Se borran a tiempo igualmente.

prot-lock-sleep-title = Bloqueo con tu equipo
prot-lock-sleep-protects = Bloquea la caja fuerte cuando el equipo se suspende, se apaga o bloquea la pantalla, para que nunca quede abierta.
prot-lock-sleep-off = Vaultkeeper no recibe avisos de bloqueo ni suspensión. El temporizador «Bloquear tras» sigue funcionando.
prot-lock-sleep-screensaver = Vaultkeeper solo detecta el bloqueo de pantalla, no la suspensión ni el apagado.
prot-lock-sleep-logind = Vaultkeeper detecta suspensión, apagado y bloqueo de pantalla.

prot-tray-title = Icono de la bandeja
prot-tray-protects = Acceso rápido desde el panel.
prot-tray-active = Visible en la bandeja del panel.
prot-tray-off = Este escritorio no tiene bandeja. Usa el atajo o el lanzador de apps.

prot-portal-title = Portal de escritorio
prot-portal-protects = Abre enlaces y diálogos de archivos y registra atajos a través del escritorio.
prot-portal-active = Conectado.
prot-portal-off = No está en marcha: enlaces, atajos y diálogos de archivos pueden fallar.

prot-notifications-title = Notificaciones
prot-notifications-protects = Te avisa cuando Vaultkeeper rechaza una solicitud.
prot-notifications-active = Se muestran como notificaciones del escritorio.
prot-notifications-off = Sin servicio de notificaciones: los rechazos solo se ven en la ventana y el registro.

prot-hotkey-title = Atajos globales
prot-hotkey-protects = Abre Vaultkeeper desde cualquier app.
prot-hotkey-compositor = Definidos por ti en la configuración del compositor (ver Atajos arriba).
prot-hotkey-portal = Registrados en el escritorio.

prot-unknown-active = En uso.

## Protection catalog remedies
remedy-title-enable = Cómo activarlo
remedy-title-fix = Cómo arreglarlo
remedy-title-nothing = Nada que hacer
remedy-title-tray = Cómo tener un icono en la bandeja
remedy-title-sandbox = Activa el sandbox
remedy-title-kernel = Actualiza el kernel
remedy-title-tpm = Lígalo a un chip de seguridad

remedy-bpf-enroll-1 = Pulsa Registrar… y escribe la contraseña de administrador.
remedy-bpf-enroll-2 = O ejecuta en un terminal: vaultkeeper security enroll
remedy-bpf-install-1 = Copia el comando y ejecútalo en un terminal; te pedirá la contraseña.
remedy-bpf-install-2 = Reinicia Vaultkeeper.
remedy-bpf-install-note = Requiere Linux 6.12 o posterior con bpf en la lista LSM del kernel.
remedy-bpf-not-registered = Reinicia Vaultkeeper. Si sigue igual, el registro indica por qué falló.
remedy-run-in-terminal = Ejecuta en un terminal: { $command }
remedy-restart = Reinicia Vaultkeeper.
remedy-memory-read = Cierra el depurador o programa indicado arriba y reinicia Vaultkeeper.
remedy-runtime-dir = Entra por tu pantalla de inicio normal o define XDG_RUNTIME_DIR=/run/user/$(id -u) antes de iniciar Vaultkeeper.
remedy-lock-sleep-screensaver = Nada que hacer en este escritorio; «Bloquear tras» cubre la suspensión.
remedy-lock-sleep-1 = En Sway o Hyprland, haz que la herramienta de inactividad bloquee a través del sistema: loginctl lock-session
remedy-lock-sleep-2 = Consulta «Lock on Linux» en la guía (en inglés).
remedy-clipboard = Usa un escritorio cuyo portapapeles reconozca secretos (KDE, Sway, Hyprland) o, en GNOME, acepta el permiso de portapapeles la próxima vez que copies.
remedy-portal-1 = Instala xdg-desktop-portal y el backend de tu escritorio (-gnome, -kde, -hyprland o -wlr).
remedy-portal-2 = Cierra la sesión y vuelve a entrar.
remedy-notifications-omarchy = Reinicia la shell de Omarchy, que aloja el servicio de notificaciones.
remedy-notifications-other = Ejecuta un servicio de notificaciones (mako o dunst en Sway y Hyprland).
remedy-sandbox-1 = Crea el archivo ~/.config/environment.d/vaultkeeper.conf con una línea: VAULTKEEPER_LANDLOCK=1
remedy-sandbox-2 = Cierra la sesión y vuelve a entrar.
remedy-sandbox-3 = Abre esta lista de nuevo: Sandbox de la app debe decir Activa.
remedy-sandbox-note-1 = Para probarlo antes una vez, cierra Vaultkeeper y ejecuta: VAULTKEEPER_LANDLOCK=1 vaultkeeper
remedy-sandbox-note-2 = Con el sandbox activo, adjunta archivos desde ~/.cache o las carpetas de Vaultkeeper.
remedy-sandbox-note-3 = En Sway, añade también «export VAULTKEEPER_LANDLOCK=1» a ~/.profile.
remedy-sandbox-partial = Actualiza a un kernel más nuevo para tener el sandbox completo. Nada más que hacer: se aplican las reglas que este kernel conoce.
remedy-sandbox-no-landlock-1 = Comprueba: cat /sys/kernel/security/lsm (la lista debe contener «landlock»)
remedy-sandbox-no-landlock-2 = Si falta, añade lsm=landlock,<la lista actual> a la línea de comandos del kernel o usa el kernel estándar de tu distribución.
remedy-sandbox-no-landlock-3 = Reinicia el equipo.
remedy-sandbox-failed = No hay nada que cambiar en el sistema. Reinicia Vaultkeeper; si se repite, envía el registro.
remedy-sandbox-failed-why = No hay nada que cambiar en el sistema. Reinicia Vaultkeeper; si se repite, envía el registro. { $why }
remedy-creds-unreachable = Vaultkeeper se reinicia solo unos minutos después de bloquear la caja fuerte y cerrar sus ventanas; o ciérralo y ábrelo de nuevo.
remedy-creds-unreachable-manual = Cierra Vaultkeeper y ábrelo de nuevo.
remedy-tpm-1 = Comprueba si hay chip: systemd-creds has-tpm2
remedy-tpm-2 = Si dice que el firmware tiene uno pero está apagado, activa «TPM 2.0» (también fTPM o PTT) en la configuración UEFI. En una máquina virtual, añade un TPM virtual.
remedy-tpm-3 = Reinicia Vaultkeeper: solo busca el chip al iniciarse. Los datos ya guardados conservan su clave antigua hasta guardarse de nuevo; cierra sesión y entra para ligarlos ahora.
remedy-tpm-note = Sin chip: nada que hacer. Tus datos siguen cifrados; el cifrado de disco completo cubre lo que aportaría un chip.
remedy-key-memory = La memoria secreta no está disponible en este kernel. Quita secretmem.enable=0 de la línea de comandos del kernel, o usa un kernel compilado con CONFIG_SECRETMEM, y reinicia.
remedy-key-memory-omarchy = La memoria secreta no está disponible en este kernel. Quita secretmem.enable=0 de la línea de comandos del kernel, o usa un kernel compilado con CONFIG_SECRETMEM, y reinicia. En Omarchy: edita KERNEL_CMDLINE en /etc/default/limine y ejecuta sudo omarchy-refresh-limine.
remedy-kernel-omarchy = Actualiza al kernel 6.13 o posterior: arranca linux-omarchy, linux o linux-lts con sudo omarchy kernel set linux-omarchy
remedy-kernel-distro = Actualiza al kernel 6.13 o posterior: arranca el kernel estándar de la distribución.
remedy-kernel-other = Actualiza al kernel 6.13 o posterior.

## Daemon & OS user-facing copy
daemon-hotkey-waiting = esperando que confirmes los atajos en el diálogo del escritorio
daemon-hotkey-quick-panel = Abrir Quick Panel de Vaultkeeper
daemon-hotkey-generator = Abrir el generador de contraseñas de Vaultkeeper
daemon-hotkey-new-send = Crear un Send de Vaultkeeper
daemon-ssh-purpose-git = firma de un commit de git
daemon-ssh-purpose-file = firma de un archivo
daemon-ssh-purpose-generic = firma
daemon-ssh-purpose-forwarded = { $signing } con reenvío del agente
daemon-ssh-purpose-agent-forwarding = reenvío del agente
daemon-ssh-start-failed = No se pudo iniciar el agente SSH: { $error }
daemon-browser-start-failed = No se pudo iniciar la integración con navegadores: { $error }
daemon-safari-socket-taken = Es posible que otro programa esté interfiriendo en la conexión con Safari. Si este aviso vuelve a aparecer, desactiva Safari en los ajustes de navegadores.
daemon-browser-unverified = un navegador no verificado
daemon-browser-reason-fill-card = rellenar una tarjeta en { $browser }
daemon-browser-reason-passkey = usar una passkey en { $browser }
daemon-browser-reason-fill-login = rellenar un acceso en { $browser }
daemon-browser-save-locked = la caja fuerte está bloqueada
daemon-browser-save-logged-out = no has iniciado sesión
daemon-browser-save-read-only = el elemento es de solo lectura
daemon-browser-save-rejected = el servidor no aceptó el cambio

os-biometrics-invalidated-windows = Windows Hello se restableció desde que lo activaste · desbloquea con tu contraseña maestra y actívalo de nuevo
os-biometrics-invalidated-other = las huellas cambiaron desde que lo activaste · desbloquea con tu contraseña maestra y actívalo de nuevo
os-biometrics-not-set-up-windows = Windows Hello no está configurado. Abre Configuración > Cuentas > Opciones de inicio de sesión, crea un PIN (Windows Hello) y reinténtalo.
os-biometrics-not-set-up-other = Touch ID no está configurado. Añade una huella en Ajustes del Sistema y reinténtalo.
os-biometrics-unlock-reason = desbloquear tu caja fuerte
os-settings-not-read = Ajustes no leídos: { $error }
os-settings-not-saved = Ajustes no guardados: { $error }
os-startup-cannot-start = Vaultkeeper no puede iniciarse
os-startup-refusal-windows = La carpeta de datos de Vaultkeeper no es segura, así que Vaultkeeper no se iniciará.

    { $refusal }

    Quita la entrada de sus permisos o restaura la carpeta desde una copia de confianza y abre Vaultkeeper de nuevo.

os-startup-refusal-linux = La carpeta de datos de Vaultkeeper no es segura, así que Vaultkeeper no se iniciará.

    { $refusal }
    Quita el enlace o corrige el propietario de la carpeta, o restáurala desde una copia de confianza, y abre Vaultkeeper de nuevo.

os-tray-way-omarchy = reinicia la shell de Omarchy, que aloja la bandeja
os-tray-way-ubuntu = activa la extensión Ubuntu AppIndicators en Extensiones
os-tray-way-fedora = instala gnome-shell-extension-appindicator y actívala en Extensiones
os-tray-way-gnome = instala y activa la extensión AppIndicator
os-tray-way-kde = añade el elemento gráfico Bandeja del sistema al panel de Plasma; la bandeja viene incluida
os-tray-way-sway = añade un módulo de bandeja a tu barra (`tray` en Waybar o `tray_output` en swaybar)
os-tray-way-hyprland = añade un módulo de bandeja a tu barra (`tray` en Waybar o la bandeja de tu shell)
os-tray-way-other = ejecuta un host StatusNotifierItem (un módulo de bandeja del panel o la extensión AppIndicator en GNOME)

os-security-key-timeout = Ninguna llave de seguridad registrada respondió a tiempo
os-security-key-not-registered = Esta llave de seguridad no está registrada en esta cuenta
os-security-key-failed = No se pudo usar la llave de seguridad
os-security-key-no-pin = Esta llave no puede comprobar un PIN, y el servidor lo pide
os-security-key-short-answer = La llave de seguridad envió una respuesta incompleta
os-security-key-connection-lost = Se perdió la conexión con la llave de seguridad
os-security-key-challenge-too-large = El desafío de la llave de seguridad es demasiado grande
os-security-key-cred-id-too-large = Un id de credencial es demasiado grande
os-security-key-no-answer = La llave de seguridad no devolvió respuesta
os-security-key-no-key-named = La llave de seguridad no indicó su clave
os-security-key-ble-off = Bluetooth está apagado: enciéndelo para usar una llave Bluetooth
os-security-key-ble-no-paired = No hay llaves Bluetooth vinculadas: vincula una antes en los ajustes de Bluetooth del sistema
os-security-key-ble-no-fido = La llave Bluetooth no ofrece un servicio FIDO utilizable
os-security-key-ble-no-fido-service = La llave Bluetooth no ofrece servicio FIDO
os-security-key-ble-bluetooth-unauth = No se puede usar Bluetooth en este equipo
os-security-key-ble-bluetooth-mac-unauth = Permite a Vaultkeeper usar Bluetooth en Ajustes del Sistema, Privacidad y seguridad, Bluetooth
os-security-key-ble-lost = Se perdió la conexión con la llave Bluetooth
os-security-key-ble-no-answer = La llave Bluetooth no respondió

## Record fields & bank account types
record-field-bank-name = Banco
record-field-name-on-account = Titular
record-field-account-type = Tipo de cuenta
record-field-account-number = N.º de cuenta
record-field-routing-number = Código bancario
record-field-branch-number = N.º de sucursal
record-field-pin = PIN
record-field-swift-code = Código SWIFT
record-field-iban = IBAN
record-field-bank-contact-phone = Teléfono del banco
record-field-date-of-birth = Nacimiento
record-field-issuing-country = País emisor
record-field-issuing-state = Provincia emisora
record-field-issuing-authority = Autoridad emisora
record-field-issue-date = Emisión
record-field-expiration-date = Caducidad
record-field-license-class = Clase de permiso
record-field-given-name = Nombre
record-field-surname = Apellidos
record-field-sex = Sexo
record-field-birth-place = Lugar de nacim.
record-field-nationality = Nacionalidad
record-field-passport-type = Tipo de pasaporte
record-field-national-id = N.º de identidad
record-account-type-checking = Corriente
record-account-type-savings = Ahorro
record-account-type-cd = Depósito a plazo
record-account-type-loc = Línea de crédito
record-account-type-investment = Inversión / valores
record-account-type-money-market = Mercado monetario
record-account-type-other = Otra

## Backup, login with device and emergency access problems
error-backup-already-running = Ya hay una copia o restauración en marcha
error-backup-no-password = Crea antes una contraseña de copia en Ajustes
error-backup-empty-password = La contraseña de copia no puede estar vacía
error-backup-unreadable-password = La contraseña de copia guardada ya no se puede leer (cambió la clave de la cuenta); créala de nuevo en Ajustes
error-backup-folder-unavailable = La carpeta de copias { $detail } no está disponible
error-backup-read-back-differs = La copia escrita no coincide al releerla
error-backup-not-password-protected = No es una exportación con contraseña
error-backup-not-afile = Elige un archivo
error-backup-not-an-export = Este archivo no es una copia de Bitwarden ni de { -app-name }, una base de datos de KeePass ni una exportación CSV
error-backup-too-large = Este archivo es demasiado grande
error-backup-own-zip = Este zip no es una exportación de Bitwarden. Para una copia de { -app-name } elige su archivo .json: el zip de adjuntos se busca al lado
error-backup-unreadable-file = { -app-name } no puede leer este archivo. Con el sandbox activo (Linux), elige un archivo de la carpeta de copias
error-backup-other-key = Esta cuenta no puede abrir esta exportación cifrada: la hizo otra cuenta u organización, o es anterior al cambio de clave de esta cuenta. Expórtala de nuevo protegida con contraseña
error-backup-zip-compression = El zip usa una compresión que { -app-name } no puede leer; usa el zip tal como lo creó Bitwarden o { -app-name }
error-backup-zip-unreadable = No se puede leer el zip: { $detail }
error-backup-csv-columns = { -app-name } no reconoce las columnas de este archivo CSV. La primera fila debe nombrarlas, al menos password y además name, username o url
error-backup-csv-quote = La fila { $row } de este archivo CSV tiene una comilla sin cerrar
error-backup-keepass-version = Solo se pueden importar bases de datos de KeePass 2 (.kdbx, versión 3 o 4); guárdala antes en ese formato
error-backup-keepass-unreadable = Esta base de datos de KeePass está dañada o usa una función que { -app-name } no conoce
error-backup-keepass-kdf = Desbloquear esta base de datos de KeePass requiere demasiado tiempo o memoria. Reduce en KeePass los ajustes de derivación de la clave y guárdala de nuevo
error-restore-stop-locked = se bloqueó la caja fuerte
error-restore-stop-offline = no se pudo acceder al servidor
error-restore-stop-session-ended = el servidor cerró la sesión
error-restore-stop-rate-limited = el servidor rechaza más solicitudes por ahora
error-device-login-unknown-device = El servidor no aceptó una solicitud de acceso desde este dispositivo. Solo la permite desde uno que ya haya entrado en esta cuenta: entra una vez con tu contraseña maestra y revisa el correo
error-device-login-denied = La solicitud de acceso se denegó o caducó. Inicia otra
error-device-login-expired = La solicitud de acceso caducó. Inicia otra
error-device-login-old-approver = La aprobó una app demasiado antigua para este acceso. Apruébala desde una app de Bitwarden actualizada o la caja fuerte web
error-device-login-unconfirmed = Este dispositivo inició sesión con otro dispositivo; los cambios esperan hasta confirmar la clave de la caja fuerte. Bloquéala y desbloquéala con tu contraseña maestra
error-device-login-key-mismatch = La clave recibida al iniciar sesión con otro dispositivo no es la que abre tu contraseña maestra. Quizá el servidor respondió a la solicitud por su cuenta, o las claves de la cuenta cambiaron después. Cierra la sesión e inicia sesión con tu contraseña maestra
error-device-login-wrong-key = La clave aprobada no abre ningún elemento del servidor, así que se rechazó el acceso. Inicia sesión con tu contraseña maestra
error-emergency-no-private-key = Esta cuenta no tiene par de claves de cifrado, así que no puede usar el acceso de emergencia
error-emergency-key-changed = La clave del contacto no es la que comparaste. No se envió nada; abre el contacto de nuevo
error-emergency-not-approved = La recuperación aún no se ha aprobado
error-emergency-view-only = Este contacto solo puede ver la caja fuerte, no tomar el control
error-emergency-takeover-only = Este contacto solo puede tomar el control de la cuenta, no ver la caja fuerte
error-emergency-no-key-from-server = El servidor no envió la clave de la caja fuerte
error-emergency-unreadable-public-key = El servidor envió una clave pública ilegible
error-emergency-no-email-from-server = El servidor no envió el correo de la cuenta

## Auto-type and system errors
autotype-layout-missing = a la distribución de teclado activa le faltan caracteres; cámbiala o copia
autotype-layout-switch = cambia el teclado a { $layout } para escribir este acceso, o cópialo
autotype-layout-unknown = no todas las distribuciones de teclado tienen todos los caracteres; copia en su lugar
autotype-layout-per-window = con distribuciones por ventana, todas deben tener todos los caracteres; copia
autotype-locked-modifier = un modificador fijado como Bloq Mayús cambiaría el texto; desactívalo
autotype-layout-unchecked = no se puede comprobar el teclado; copia en su lugar ({ $reason })
autotype-unavailable = Autoescritura no disponible: { $reason }
autotype-stopped = Autoescritura detenida: { $reason }
autotype-dialog-dismissed = Autoescritura detenida: se cerró el diálogo de permiso del teclado
autotype-already-running = La autoescritura ya está en marcha
autotype-untypable = Autoescritura detenida: el texto tiene un carácter que no se puede escribir
autotype-cannot-start = Autoescritura detenida: no se puede empezar a escribir
autotype-main-thread = La autoescritura debe iniciarse en el hilo principal
autotype-no-key-events = No se pueden crear eventos de teclado
autotype-app-quit = Autoescritura detenida: { $app } se cerró
autotype-stopped-no-key-events = Autoescritura detenida: no se pueden crear eventos de teclado
os-private-key-unusable = Clave privada no utilizable: { $error }
os-not-web-address = No es una dirección web: { $text }
os-link-scheme = Solo se abren enlaces http y https: { $scheme }
os-link-not-opened = No se puede abrir el enlace: { $error }
os-not-shortcut = No es un atajo: { $error }
os-link-portal-refused = El portal no acepta este enlace: { $error }
os-paired-browsers-not-saved = No se pueden actualizar los navegadores vinculados
copy-abandoned = se abandonó la copia
os-security-key-no-host = La dirección del servidor no tiene host
os-security-key-other-site = El servidor pidió a la llave entrar en otro sitio, no en { $host }
os-security-key-foreign-appid = El servidor envió un AppID de llave de seguridad que no pertenece a { $host }
hook-unavailable = No disponible: { $what }
hook-cancelled = cancelado
autotype-not-activated = Autoescritura detenida: { $app } no pasó al frente
autotype-front-changed = Autoescritura detenida: otra app pasó al frente
autotype-modifiers-held = Autoescritura detenida: había teclas modificadoras pulsadas
os-link-no-portal = no hay portal: abre { $url } a mano

## Why auto-type could not type; shown inside autotype-stopped and autotype-unavailable
autotype-why-portal-runtime = no se puede iniciar el entorno del portal ({ $error })
autotype-why-no-portal = no hay portal RemoteDesktop ({ $error })
autotype-why-portal-silent = el portal RemoteDesktop no respondió a tiempo
autotype-why-portal-no-keyboard = el portal RemoteDesktop no ofrece teclado
autotype-why-not-granted = no se concedió el permiso de teclado ({ $error })
autotype-why-no-keyboard-access = la sesión se inició sin acceso al teclado
autotype-why-keysym = un keysym está fuera de rango
autotype-why-no-answer = { $what } no respondió a tiempo
autotype-why-call-failed = { $what } falló ({ $error })
autotype-why-no-wayland = no hay conexión Wayland para escribir ({ $error })
autotype-why-registry = falló el registro de Wayland ({ $error })
autotype-why-no-seat = el compositor no ofrece ningún seat
autotype-why-keyboard-refused = el compositor rechazó el teclado virtual ({ $error })
autotype-why-compositor-silent = el compositor no respondió a tiempo
autotype-why-keymap-large = el mapa de teclas es demasiado grande
autotype-why-connection-broke = se cortó la conexión con el compositor ({ $error })
autotype-why-keymap-share = no se puede compartir el mapa de teclas ({ $what }: { $error })
autotype-why-no-virtual-keyboard = el compositor no tiene teclado virtual (zwp_virtual_keyboard_v1 lo ofrecen los basados en wlroots, como Sway y Hyprland)
autotype-why-both = { $first }; { $second }
autotype-why-thread = el hilo de escritura terminó de forma inesperada
autotype-why-no-data-dir = no hay carpeta de datos ({ $error })

## Record field names inside "… copied"
copy-label-record-bank-name = banco
copy-label-record-name-on-account = titular de la cuenta
copy-label-record-account-type = tipo de cuenta
copy-label-record-account-number = número de cuenta
copy-label-record-routing-number = código bancario
copy-label-record-branch-number = número de sucursal
copy-label-record-pin = PIN
copy-label-record-swift-code = código SWIFT
copy-label-record-iban = IBAN
copy-label-record-bank-contact-phone = teléfono del banco
copy-label-record-first-name = nombre
copy-label-record-middle-name = segundo nombre
copy-label-record-last-name = apellidos
copy-label-record-license-number = número de permiso
copy-label-record-date-of-birth = fecha de nacimiento
copy-label-record-issuing-country = país emisor
copy-label-record-issuing-state = provincia emisora
copy-label-record-issuing-authority = autoridad emisora
copy-label-record-issue-date = fecha de emisión
copy-label-record-expiration-date = fecha de caducidad
copy-label-record-license-class = clase de permiso
copy-label-record-given-name = nombre
copy-label-record-surname = apellidos
copy-label-record-sex = sexo
copy-label-record-birth-place = lugar de nacimiento
copy-label-record-nationality = nacionalidad
copy-label-record-passport-number = número de pasaporte
copy-label-record-passport-type = tipo de pasaporte
copy-label-record-national-id = número de identidad

## Dates. The month is the form used next to a day; { $year } and { $day } are plain digits
date-month-1 = ene
date-month-2 = feb
date-month-3 = mar
date-month-4 = abr
date-month-5 = may
date-month-6 = jun
date-month-7 = jul
date-month-8 = ago
date-month-9 = sept
date-month-10 = oct
date-month-11 = nov
date-month-12 = dic
date-day-month = { $day } { $month }
date-day-month-year = { $day } { $month } { $year }
date-with-time = { $date }, { $time }

## Notices from the daemon about browsers
daemon-browser-file-restored = El archivo de conexión de { $browser } se modificó y se ha restaurado
daemon-browser-save-failed = No se pudo guardar el acceso: { $error }
daemon-browser-never-save-failed = No se pudo recordar esta elección

## Refused PINs, generator options and TOTP keys
error-invalid-pin = PIN incorrecto (quedan { $left } intentos)
error-gen-length = La longitud debe estar entre 5 y 128
error-gen-minimums = Los mínimos deben estar entre 0 y 9
error-gen-no-set = Activa al menos un tipo de carácter
error-gen-too-short = Los mínimos suman más que la longitud de la contraseña
error-gen-words = Una frase de paso necesita entre 3 y 20 palabras
error-gen-totp-uri = La clave de autenticador debe ser una clave simple o una dirección otpauth://totp
error-gen-totp-no-secret = La dirección otpauth no tiene secreto
error-gen-totp-algorithm = La clave de autenticador usa un algoritmo no compatible
error-gen-totp-digits = El código del autenticador debe tener entre 1 y 10 dígitos
error-gen-totp-period = El período del autenticador debe ser un número positivo de segundos
error-gen-totp-empty = La clave de autenticador está vacía
error-gen-totp-base32 = La clave de autenticador tiene caracteres no válidos

## Names used when the system gives none
name-previous-window = la ventana anterior
name-ssh-key = clave SSH
name-unknown-process = un proceso desconocido
name-some-app = La app
autotype-windows-blocked = Windows bloqueó las pulsaciones; puede que la app se ejecute como administrador
autotype-needs-wayland = La autoescritura requiere una sesión Wayland; no funciona en X11

## Security key PIN errors
os-security-key-pin-blocked = El PIN de la llave está bloqueado: restablece la llave para volver a usarla
os-security-key-pin-replug = Demasiados PIN incorrectos: desconecta la llave y conéctala de nuevo
os-security-key-fingerprint-blocked = La huella está bloqueada en esta llave: usa su PIN
os-security-key-pin-short = Ese PIN es demasiado corto
os-security-key-pin-long = Ese PIN es demasiado largo
os-security-key-pin-refused = La llave de seguridad rechazó el PIN
os-open-link-failed = No se puede abrir el enlace ({ $error })

## Why a protection is not in effect; the English text is what the probe reports
prot-why-creds-stopped = systemd-creds dejó de funcionar desde que se inició Vaultkeeper: { $a }
prot-why-creds-not-installed = systemd-creds no está instalado
prot-why-creds-version-failed = falló systemd-creds --version: { $a }
prot-why-creds-too-old = systemd { $a } es demasiado antiguo para systemd-creds --user (requiere { $b })
prot-why-creds-encrypt = systemd-creds no puede cifrar: { $a }
prot-why-creds-decrypt = systemd-creds no puede descifrar: { $a }
prot-why-creds-round-trip = la ida y vuelta con systemd-creds devolvió datos distintos
prot-why-creds-null-key = systemd-creds usó la clave nula, que no protege nada
prot-why-creds-timeout = systemd-creds no terminó a tiempo
prot-why-creds-signal = falló systemd-creds (terminado por una señal)
prot-why-creds-exit-status = falló systemd-creds (estado de salida { $a })
prot-why-bpf-no-lsm = falta bpf en la lista LSM del kernel ({ $a })
prot-why-bpf-stopped = el servicio vaultkeeper-bpf está detenido
prot-why-bpf-abi = el auxiliar instalado usa ABI { $a } y esta compilación { $b }; ejecuta su actualización
prot-why-bpf-self-test = falló la autoprueba: { $a }
prot-why-bpf-not-tested = sin autoprueba desde que se inició Vaultkeeper; reinícialo
prot-why-bpf-status-file = archivo de estado ilegible: { $a }
prot-why-bpf-measure = no se puede medir esta compilación: { $a }
prot-why-bpf-cat-timeout = cat no terminó en un segundo
prot-why-dumpable = el proceso permite volcados de memoria
prot-why-traced = el proceso { $a } está rastreando Vaultkeeper
prot-why-unknown-paths = se desconoce la carpeta personal o la ruta del binario vaultkeeper
prot-why-not-applied = no se aplicó al iniciar
prot-why-apply-failed = no se pudo aplicar: { $a }
prot-why-no-portal-clipboard = la app no proporcionó el portapapeles del portal
prot-why-no-runtime-dir = XDG_RUNTIME_DIR no está definido
prot-why-no-wayland-display = WAYLAND_DISPLAY no está definido
prot-why-cannot-connect = no se puede conectar a { $a }: { $b }
prot-why-wrong-owner = { $a } pertenece al uid { $b }, no a { $c }
prot-why-wrong-mode = { $a } tiene modo { $b }, no 700
prot-why-not-tmpfs = { $a } no está en tmpfs
prot-why-not-directory = { $a } no es una carpeta

## Names inside "Copied …"
copy-label-name = nombre
copy-label-company = empresa
copy-label-address = dirección
copy-label-ssn = número de la seguridad social
copy-label-cardholder = nombre del titular
copy-label-brand = marca
copy-label-expires = fecha de caducidad
copy-label-fingerprint = huella

## SSH agent and keys
daemon-ssh-already-running = otro agente SSH ya atiende { $path }
daemon-ssh-not-a-socket = { $path } existe y no es un socket
daemon-ssh-cannot-prepare = no se puede preparar { $path }: { $error }
daemon-ssh-pipe-service = OpenSSH Authentication Agent de Windows ya está en marcha y ocupa la pipe del agente SSH. Para usar el agente de { -app-name }, ejecuta en PowerShell como administrador: { $commands } — y activa de nuevo el agente SSH.
daemon-ssh-pipe-other = Otro programa ya atiende la pipe del agente SSH de Windows ({ $pipe }). Ciérralo y activa de nuevo el agente SSH.
os-ssh-key-not-generated = No se pudo generar la clave SSH: { $error }
ssh-import-not-a-key = la entrada no es una clave privada
ssh-import-format = formato de clave no compatible: { $format }
ssh-import-algorithm = algoritmo de clave no compatible: { $algorithm }
ssh-import-passphrase = la clave está cifrada y requiere una frase de paso
ssh-import-wrong-passphrase = frase de paso incorrecta
ssh-import-encrypted-pem = no se admiten claves PEM y PKCS#8 cifradas; quita antes la frase de paso, por ejemplo con { $command }
ssh-import-malformed = clave privada { $kind } dañada o no compatible

## Biometrics and autostart
os-biometrics-account-changed = cambió la cuenta activa
os-biometrics-bad-account = id de cuenta inesperado { $id }
os-biometrics-no-data = esta cuenta aún no tiene datos locales; inicia sesión antes
os-biometrics-not-removed = No se pudo quitar { $biometric }: { $error }
os-autostart-failed = No se pudo cambiar el inicio automático: { $error }

## Reasons and fixes from the probes and the system
why-bpf-cat-failed = cat falló por otro motivo: { $a }
why-cannot-write = no se puede escribir { $a }: { $b }
why-bpf-cat-not-run = no se puede ejecutar /bin/cat: { $a }
why-traced-at-start = el proceso { $a } está rastreando Vaultkeeper y podría leer su memoria; cierra ese programa o depurador y abre Vaultkeeper de nuevo
why-memory-unconfirmed = Vaultkeeper no pudo confirmar que otros programas no pueden leer su memoria: { $a }
fix-kernel-omarchy = arranca linux-omarchy, linux o linux-lts (6.13 o posterior): sudo omarchy kernel set linux-omarchy
fix-kernel-stock = arranca el kernel estándar de la distribución (6.13 o posterior)
fix-kernel = arranca un kernel 6.13 o posterior
fix-runtime-dir = entra mediante un gestor de sesiones (logind) o ejecuta export XDG_RUNTIME_DIR=/run/user/$(id -u)
fix-wayland-ubuntu = entra en la sesión «Ubuntu» (Wayland)
fix-wayland-omarchy = inicia Hyprland con UWSM (lo normal en Omarchy)
fix-wayland = entra en una sesión Wayland; X11 no es compatible
fix-bpf-omarchy = Falta bpf en la lista LSM del kernel ({ $a }). Añádelo con un drop-in de Limine y reinicia el equipo:
fix-bpf-ubuntu = Falta bpf en la lista LSM del kernel ({ $a }). Añade lsm={ $b } a GRUB_CMDLINE_LINUX_DEFAULT en /etc/default/grub y luego:
fix-bpf-fedora = Falta bpf en la lista LSM del kernel ({ $a }). Añádelo y reinicia el equipo:
fix-bpf-other = Falta bpf en la lista LSM del kernel ({ $a }). Añade bpf a la lista lsm= de la línea de comandos del kernel en tu gestor de arranque (conserva las entradas que ya están: lsm={ $b },bpf), reinicia el equipo y repite la instalación.
fix-bpf-install-again = Después, repite la instalación.
fix-bpf-reboot-install-again = Reinicia el equipo y repite la instalación.
why-clipboard-portal-stopped = se detuvo el proceso del portal del portapapeles
why-clipboard-portal-silent = el portal del portapapeles no respondió
why-clipboard-owner-silent = el propietario del portapapeles no respondió
why-clipboard-refused-recently = el permiso del portal del portapapeles se rechazó hace poco
why-clipboard-dialog-dismissed = se cerró el diálogo de permiso del portapapeles
why-clipboard-no-portal = no hay portal RemoteDesktop: { $a }
why-clipboard-portal-old = la versión { $a } del portal RemoteDesktop no admite portapapeles
why-clipboard-not-granted = no se concedió el permiso: { $a }
why-clipboard-no-access = la sesión se inició sin acceso al portapapeles
why-path-not-text = la ruta del ejecutable no es UTF-8: { $a }
why-no-config-home = ni XDG_CONFIG_HOME ni HOME están definidos
why-no-executable = no se encuentra el ejecutable en marcha
why-enroll-not-installed = la protección BPF no está instalada; instálala con: sudo "$(command -v vaultkeeper)" security install
why-enroll-path = la ruta del binario no es texto
why-enroll-silent = sin respuesta a la solicitud de registro
why-enroll-not-authorized = sin autorización para { $a }
why-folder-reparse-point = { $a } es un punto de reanálisis
why-folder-owner = { $a } pertenece al uid { $b }, no a este usuario
why-folder-owner-windows = { $a } pertenece a { $b }, no al usuario ni a los administradores
why-folder-foreign-access = { $a } da acceso a { $b }
why-folder-symlink = { $a } es un enlace simbólico
why-folder-unchecked = no se puede comprobar { $a }: { $b }
why-no-answer-in-time = { $a } no respondió a tiempo
why-failed = { $a } falló: { $b }
why-secret-store = almacén de secretos: { $a }
why-keychain = error del llavero: { $a }
why-creds-not-started = no se puede iniciar systemd-creds: { $a }
why-creds-io = error de E/S de systemd-creds: { $a }
why-creds-too-large = los datos superan el límite de { $a } bytes de systemd-creds
why-creds-token-wrapped = el token está cifrado con systemd-creds, que no está disponible
why-secret-no-key = no hay clave cargada para esta cuenta
why-secret-undecryptable = no se puede descifrar el secreto guardado; inicia sesión de nuevo
why-random-failed = falló el generador de números aleatorios del sistema: { $a }

## A refused start
refusal-heading = { -app-name } no se iniciará: falta una protección obligatoria.
refusal-item = { $name }: { $seen } — { $fix }
refusal-item-no-fix = { $name }: { $seen }
refusal-not-available = no disponible
refusal-ways = Inicia igualmente una vez con { $skip }, o acepta estos problemas en cada inicio con { $accept }.
refusal-bpf-not-enrolled = Esta compilación de { -app-name } no está registrada en la protección BPF, que mantiene a programas desconocidos fuera de la carpeta de { -app-name }.
refusal-bpf-enroll-failed = No se pudo registrar: { $error }
refusal-bpf-enroll = Regístrala con:  { $command }
refusal-bpf-enroll-sudo = o, sin diálogo de contraseña:  { $command }
refusal-bpf-binary = <ruta de vaultkeeper>
refusal-bpf-traced = La protección BPF rechaza este { -app-name } aunque está registrado: se inició con un depurador, strace o un supervisor seccomp. Inícialo normalmente.
refusal-bpf-still-refused = la carpeta sigue denegada tras el registro
chain-name-kernel = Kernel
chain-name-runtime-dir = Carpeta de ejecución
chain-name-wayland = Sesión Wayland
chain-name-key-memory = Claves en memoria

## Feature names in "… is not available"
feature-auto-type = Autoescritura
feature-opening-links = Abrir enlaces
feature-security-key = Llave de seguridad
feature-security-key-access = Acceso a la llave de seguridad
feature-touch-id = Touch ID
feature-touch-id-enrolment = Activación de Touch ID
feature-windows-hello = Windows Hello

browser-unverified = Navegador no verificado
copy-no-clipboard = el portapapeles no está disponible
