## Desktop application strings (Portuguese)
## Strings are organized by feature area. Brand names use terms defined in tray.ftl (-app-name, -server-name).

## Common actions and labels
common-cancel = Cancelar
common-confirm = Confirmar
common-confirm-password = Confirmar senha
common-master-password = Senha principal
common-deny = Negar
common-approve = Aprovar
common-quit = Sair
common-copy = Copiar
common-esc = Esc
common-return = Enter
common-fingerprint = IMPRESSÃO DIGITAL
common-fingerprint-phrase = Frase biométrica
common-fingerprint-phrase-header = FRASE BIOMÉTRICA
common-request = Pedido

## Browser pair prompt
browser-pair-window-title = Conectar navegador
browser-pair-title = Conectar { $browser }?
browser-pair-body = A extensão { -app-name } em { $browser } quer se conectar. Confira se este código é igual ao da extensão:
browser-pair-deny-tooltip = Recusar conexão
browser-pair-approve-tooltip = Permitir este navegador
browser-pair-approve = Conectar

## Browser picker prompt
browser-picker-fill-card = Preencher cartão
browser-picker-fill-login = Preencher login
browser-picker-insecure-http = Sem criptografia (http)
browser-picker-cancel-tooltip = Não preencher
browser-picker-fill-anyway-tooltip = Preencher apesar do aviso
browser-picker-fill-anyway = Preencher mesmo assim
browser-picker-confirm-password-tooltip = Confirmar senha principal
browser-picker-search-cards = Buscar cartões
browser-picker-search-vault = Buscar no cofre
browser-picker-no-matches = Nada encontrado
browser-picker-no-cards = Nenhum cartão salvo
browser-picker-no-login-for-host = Nenhum login para { $host }
browser-picker-add-card-hint = Adicione um cartão no { -app-name }
browser-picker-type-to-search = Digite para buscar no cofre
browser-picker-other-site = outro site
browser-picker-return-biometric = Enter · depois { $biometric }
browser-picker-return-fill = Enter · preencher

## Browser save / passkey prompt
browser-save-window-title = Salvar login
browser-save-title-passkey-save = Salvar passkey?
browser-save-title-passkey-sign-in = Entrar com uma passkey?
browser-save-title-address = Adicionar este endereço?
browser-save-title-update = Atualizar senha?
browser-save-title-save-password = Salvar senha?
browser-save-title-new-login = Salvar novo login?
browser-save-title-login = Salvar login?
browser-save-password-step-hint = Digite sua senha principal para continuar.
browser-save-account-on-site = Conta no site
browser-save-username-from-page = Usuário da página
browser-save-no-username = Nenhum usuário na página
browser-save-updating = Atualizando
browser-save-generated = Senha gerada pelo { -app-name }
browser-save-add-host-to = Adicionar { $host } a
browser-save-so-it-matches = para combinar da próxima vez.
browser-save-label-save-in = Salvar em
browser-save-label-passkey = Passkey
browser-save-label-login-to-update = Login a atualizar
browser-save-click-to-answer = Clique para responder
browser-save-cancel-tooltip = Deixar com o navegador
browser-save-never-tooltip = Nunca oferecer neste site
browser-save-never = Nunca neste site
browser-save-not-now-tooltip = Pular desta vez
browser-save-not-now = Agora não
browser-save-sign-in-tooltip = Entrar com passkey
browser-save-add-tooltip = Adicionar ao cofre
browser-save-update-tooltip = Atualizar login salvo
browser-save-save-tooltip = Salvar no cofre
browser-save-sign-in = Entrar
browser-save-add = Adicionar
browser-save-update = Atualizar
browser-save-save = Salvar

## SSH sign prompt
ssh-window-title = Pedido de assinatura SSH
ssh-request-body = { $process } quer usar { $key }
ssh-request-body-purpose = { $process } quer usar { $key } ({ $purpose })
ssh-remember-label = Não perguntar de novo para esta chave
ssh-ask-every-time = Perguntar sempre
ssh-deny-tooltip = Recusar assinatura
ssh-approve-tooltip = Permitir assinatura
ssh-approve-with-biometric = Aprovar com { $biometric }
ssh-denies-in = Nega sozinho em { $seconds } s

## Login request prompt
login-request-window-title = Pedido de login
login-request-title = Você está tentando entrar?
login-request-body = { $device } pede para entrar em { $email }.
login-request-body-ip = { $device } pede para entrar em { $email } a partir de { $ip }.
login-request-body-created = { $device } pede para entrar em { $email } ({ $created }).
login-request-body-ip-created = { $device } pede para entrar em { $email } a partir de { $ip } ({ $created }).
login-request-confirm-hint = Confirme só se o dispositivo que pede mostrar a mesma frase. Confirmar dá a ele acesso ao seu cofre.
login-request-waiting = { $count ->
    [one] Mais { $count } pedido depois deste
   *[other] Mais { $count } pedidos depois deste
}
login-request-deny-tooltip = Negar login
login-request-deny-label = Negar login
login-request-approve-tooltip = Aprovar login
login-request-approve = Confirmar login

## Startup refusal window
refusal-window-title = O { -app-name } não iniciou
refusal-start-anyway-tooltip = Executar apesar do risco
refusal-start-anyway = Iniciar mesmo assim (não recomendado)
refusal-quit-tooltip = Sair do { -app-name }

## Shared UI controls & accessibility
common-show = Mostrar
common-hide = Ocultar
common-show-field = Mostrar { $label }
common-reveal-field = Revelar { $label }
common-hide-field = Ocultar { $label }
common-close = Fechar
common-yes = Sim
common-no = Não
common-delete = Excluir
common-delete-question = Excluir?
common-remove = Remover
common-reject = Rejeitar
common-restore = Restaurar
common-back = Voltar
common-none = Nenhuma
common-email = Email
common-pin = PIN
common-password = Senha
common-code = Código
common-settings = Ajustes
common-lock = Bloquear
common-unlock = Desbloquear
common-log-out = Sair
common-log-in = Entrar
common-accounts = Contas
common-empty-state = Estado vazio
common-copy-totp = Copiar TOTP
common-copy-totp-code = Copiar código TOTP
common-copy-value = Copiar: { $value }
shortcut-press-prompt = Pressione um atalho…
shortcut-hint-clearable = Clique e pressione um atalho; Delete remove
shortcut-hint = Clique e pressione um atalho

## Security issues badge
security-badge-label = Problemas de segurança ignorados
security-badge-accessible = Iniciado com problemas de segurança ignorados

## Account switcher
accounts-add = Adicionar conta
accounts-logout-question = Sair de { $email }? Os dados locais desta conta serão removidos.
accounts-logout-tooltip = Sair desta conta
accounts-logout-confirm = Confirmar saída
accounts-logout-cancel-tooltip = Continuar conectado
accounts-logout-cancel = Cancelar saída
accounts-email-at-host = { $email } @ { $host }

## Lock & login windows
auth-lock-window-title = { -app-name } — bloqueado
auth-vault-locked = Cofre bloqueado
auth-unlock-with-biometric = Desbloquear com { $biometric }
auth-waiting-for-biometric = Aguardando { $biometric }…
auth-or-enter-pin = ou digite seu PIN
auth-or-enter-master-password = ou digite sua senha principal
auth-use-master-password-instead = Usar a senha principal
auth-get-hint = Obter a dica da senha
auth-info-label = Mensagem
auth-unlock-with-pin = Desbloquear com PIN
auth-unlock-error = Erro ao desbloquear
auth-unlock-with-master-tooltip = Desbloquear com a senha principal
auth-unlocking = Desbloqueando…
auth-settings-shortcut = Ajustes  { $mod },
auth-login-window-title = { -app-name } — entrar
auth-step-two-step = Login em duas etapas
auth-step-login-with-device = Entrar com dispositivo
auth-step-verify-device = Verifique este dispositivo
auth-server-url = URL do servidor
auth-server-placeholder = https://vault.example.com
auth-saved-servers = Servidores salvos
auth-server-error = Erro do servidor
auth-server-warning = Aviso do servidor
auth-server-status = Estado do servidor
auth-email-placeholder = voce@example.com
auth-two-step-provider = Provedor de duas etapas
auth-two-step-hint = Dica de duas etapas
auth-open-duo = Abrir o Duo no navegador
auth-duo-placeholder = Endereço da página final do Duo
auth-duo-label = Endereço da página do Duo
auth-verification-code = Código de verificação
auth-security-key-status = Estado da chave de segurança
auth-security-key-pin = PIN da chave
auth-use-bluetooth-key = Usar chave Bluetooth
auth-send-email-code = Enviar código por email
auth-remember-device = Lembrar este dispositivo
auth-new-device-hint = Enviamos um código por email para confirmar este novo dispositivo.
auth-device-verification-code = Código de verificação do dispositivo
auth-device-login-hint = Aprove o pedido em um dispositivo onde você já entrou: o cofre web, um app móvel ou outro app de desktop. Aprove só se ele mostrar esta frase:
auth-waiting-approval = Aguardando aprovação…
auth-login-error = Erro de login
auth-continue = Continuar
auth-working = Processando…
auth-waiting-for-key = Aguardando a chave…
auth-use-security-key = Usar chave de segurança
auth-back-tooltip = Voltar
auth-cancel-signin-tooltip = Cancelar login

## Quick search panel
quick-window-title = Busca rápida do { -app-name }
quick-search-label = Busca rápida
quick-use-master-password = Usar senha principal
quick-use-pin = Usar PIN
quick-enter-pin-to-search = Digite seu PIN para buscar
quick-enter-master-to-search = Digite sua senha principal para buscar
quick-hint-user = usuário
quick-hint-username = usuário
quick-hint-password = senha
quick-hint-totp = TOTP
quick-hint-type = digitar
quick-hint-auto-type = autodigitar
quick-hint-open = abrir
quick-hint-edit = editar

## Auto-type row button
row-auto-type-label = Autodigitação
row-auto-type-desc = Digita o usuário, Tab e a senha no app de trás
row-auto-type-tooltip = Autodigitar login

## Password generator
generator-title = Gerador de senhas
generator-close-label = Fechar gerador
generator-type-label = Tipo de gerador
generator-type-password = Senha
generator-type-passphrase = Frase secreta
generator-value-label = Valor gerado
generator-copy-value-label = Copiar valor gerado
generator-regenerate = Gerar de novo
generator-use-tooltip = Preencher esta senha
generator-use-button = Usar esta senha
generator-length = Tamanho
generator-min-numbers = Mínimo de números
generator-min-special = Mínimo de símbolos
generator-num-words = Número de palavras
generator-separator = Separador
generator-capitalize = Iniciais maiúsculas
generator-include-number = Incluir número
generator-avoid-ambiguous = Evitar caracteres ambíguos
generator-unsaved-header = Senhas de sites não salvas
generator-copy-password-tooltip = Copiar senha
generator-copy-password-for = Copiar a senha de { $host }
generator-save-as-login-tooltip = Salvar como novo login
generator-save-as-login = Salvar login
generator-save-as-login-for = Salvar como login de { $host }
generator-remove-history-tooltip = Remover do histórico
generator-remove-password-for = Remover a senha de { $host }

## Folder namer
folder-namer-offline = Offline: alterações exigem o servidor
folder-namer-exists = A pasta existe: os itens vão para { $existing }
folder-namer-placeholder = Pasta, ou Principal/Secundária
folder-namer-label = Nome da nova pasta
folder-namer-status = Estado do nome da pasta
folder-namer-cancel-label = Cancelar nova pasta
folder-namer-move-tooltip = Mover para pasta
folder-namer-create-tooltip = Criar pasta e mover
folder-namer-move = Mover
folder-namer-create-and-move = Criar e mover
folder-namer-move-to = Mover para { $existing }

## Item list bar
list-bar-move-tooltip = Mover para pasta
list-bar-move = Mover
list-bar-move-selected-label = Mover os itens selecionados para uma pasta
list-bar-new-folder = Nova pasta…
list-bar-item-count = { $count ->
    [one] { $count } item
   *[other] { $count } itens
}
list-bar-trash-count = { $count ->
    [one] { $count } item na lixeira
   *[other] { $count } itens na lixeira
}
list-bar-select-tooltip = Selecionar vários itens
list-bar-select = Selecionar
list-bar-select-label = Selecionar itens
list-bar-empty-trash-tooltip = Excluir toda a lixeira para sempre
list-bar-empty-trash = Esvaziar lixeira
list-bar-confirm-empty-trash = { $count ->
    [one] Excluir { $count } item para sempre? Não dá para desfazer
   *[other] Excluir { $count } itens para sempre? Não dá para desfazer
}
list-bar-confirm-empty-trash-label = Confirmar esvaziar lixeira
list-bar-cancel-empty-trash-label = Cancelar esvaziar lixeira
list-bar-select-all = Selecionar tudo
list-bar-deselect-all = Limpar seleção
list-bar-selected = { $count } selecionados
list-bar-selected-hidden = { $count } selecionados ({ $hidden } ocultos)
list-bar-selection-label = Seleção
list-bar-leave-select-mode = Sair da seleção
list-bar-archive-tooltip = Arquivar seleção
list-bar-archive = Arquivar
list-bar-archive-label = Arquivar os itens selecionados
list-bar-unarchive-tooltip = Desarquivar seleção
list-bar-unarchive = Desarquivar
list-bar-unarchive-label = Desarquivar os itens selecionados
list-bar-trash-tooltip = Mover seleção para a lixeira
list-bar-trash-label = Mover os itens selecionados para a lixeira
list-bar-restore-tooltip = Restaurar seleção
list-bar-restore-label = Restaurar os itens selecionados
list-bar-delete-perm-tooltip = Excluir seleção para sempre
list-bar-delete-perm = Excluir para sempre
list-bar-delete-perm-label = Excluir para sempre os itens selecionados
list-bar-confirm-move-trash = Mover { $items } para a lixeira?
list-bar-confirm-delete-perm = Excluir { $items } para sempre? Não dá para desfazer
list-bar-confirm-move-trash-label = Confirmar mover para a lixeira
list-bar-cancel-move-trash-label = Cancelar mover para a lixeira
list-bar-confirm-delete-perm-label = Confirmar exclusão permanente
list-bar-cancel-delete-perm-label = Cancelar exclusão permanente
list-bar-purpose-move = Criar pasta e mover { $items }
list-bar-one-item-hidden = 1 item ({ $hidden } fora da lista)
list-bar-many-items-hidden = { $count } itens ({ $hidden } fora da lista)

## System protection (Settings — Security)
security-protection-intro = O que o { -app-name } usa neste computador para proteger seu cofre de outros programas.
security-protection-summary-label = Proteção do sistema: { $summary }
security-recheck-tooltip = Verificar de novo
security-checking = Verificando…
security-checking-label = Verificando
security-recheck = Verificar
security-copy-report-tooltip = Copiar relatório
security-copy-details = Copiar detalhes
security-open-help-tooltip = Abrir ajuda
security-learn-more = Saiba mais
security-accepted-issues-header = PROBLEMAS ACEITOS
security-accepted-next-start = Vale a partir do próximo início
security-forget-tooltip = Dispensar este problema
security-forget = Esquecer
security-forget-issue = Esquecer { $name }
security-row-action-label = { $action } { $title }

## Inline confirm accessible labels (used across panes)
confirm-delete-label = Confirmar exclusão
cancel-delete-label = Cancelar exclusão
confirm-delete-folder-label = Confirmar excluir pasta
cancel-delete-folder-label = Cancelar excluir pasta
confirm-delete-attachment-label = Confirmar excluir { $name }
cancel-delete-attachment-label = Cancelar excluir { $name }
confirm-restore-history-label = Confirmar restaurar a senha usada até { $date }
cancel-restore-history-label = Cancelar restaurar a senha usada até { $date }
confirm-delete-send-label = Confirmar excluir Send
cancel-delete-send-label = Cancelar excluir Send
confirm-remove-password-label = Confirmar remover senha
cancel-remove-password-label = Cancelar remover senha
confirm-removal-label = Confirmar remoção
cancel-removal-label = Cancelar remoção
confirm-rejection-label = Confirmar rejeição
cancel-rejection-label = Cancelar rejeição

## Settings window & Generator window
settings-window-title = { -app-name } — ajustes
settings-generator-window-title = { -app-name } — gerador de senhas
settings-sections-label = Seções dos ajustes
settings-tab-general = Geral
settings-tab-appearance = Aparência
settings-tab-security = Segurança
settings-tab-browsers = Navegadores
settings-tab-shortcuts = Atalhos
settings-tab-backup = Backup
settings-tab-ssh-cli = SSH e CLI
settings-error-label = Erro nos ajustes
settings-auto-update-default-desc = Consulta o GitHub todo dia e instala quando o cofre é bloqueado
settings-quick-unlock-pin = o PIN
settings-quick-unlock-biometric-or-pin = { $biometric } ou o PIN

## Settings — General
settings-general-account = CONTA
settings-general-server = Servidor
settings-general-server-software = Software do servidor
settings-general-encryption = Criptografia
settings-general-upgrade = Migrar
settings-general-upgrading = Migrando…
settings-general-upgrade-label = Migrar para a nova criptografia
settings-general-upgrade-tooltip = Passar esta conta para a nova criptografia do Bitwarden (V2)
settings-general-upgrade-explain = A conta passa para a nova criptografia do Bitwarden (V2), como nos apps oficiais. Seus itens, pastas, Sends e anexos ficam como estão, e o desbloqueio com PIN, Touch ID e Windows Hello continua funcionando. Depois, saia e entre novamente em todos os outros apps e extensões de navegador que usam esta conta: até lá, eles mostram erros de criptografia e não conseguem sincronizar. Digite sua senha principal para continuar.
settings-general-upgrade-error-label = Erro na migração
settings-general-upgraded = A conta agora usa a nova criptografia
settings-general-upgraded-relogin = A conta agora usa a nova criptografia. Saia e entre novamente em todos os outros apps e extensões de navegador que usam esta conta: até lá, eles mostram erros de criptografia e não conseguem sincronizar.
account-encryption-v1 = V1
account-encryption-v2 = V2
account-encryption-v2-security = V2 (versão de segurança { $version })
settings-general-startup = INÍCIO
settings-general-start-at-login = Iniciar com o sistema
settings-general-auto-update = Atualizar sozinho
settings-general-updates = Atualizações
settings-general-ask-unlock = Pedir desbloqueio ao iniciar
settings-general-about = SOBRE
settings-general-app-version = Versão do { -app-name }
settings-general-website = Site

## Settings — Appearance
settings-appearance-language = Idioma
settings-appearance-language-system = Sistema (padrão)
settings-appearance-language-machine = Este idioma foi traduzido automaticamente. Relate os erros no GitHub.
settings-appearance-language-report = Relatar um erro
settings-appearance-theme = Tema
settings-appearance-theme-system = Sistema
settings-appearance-theme-light = Claro
settings-appearance-theme-dark = Escuro
settings-appearance-tray-icon-default = Ícone da barra de menus
settings-appearance-tray-auto = Auto
settings-appearance-tray-white = Branco
settings-appearance-tray-black = Preto
settings-appearance-tray-blue = Azul
settings-appearance-text-size = Tamanho do texto
settings-appearance-size-default = Padrão
settings-appearance-size-large = Grande
settings-appearance-size-larger = Maior
settings-appearance-site-icons = Mostrar ícones de sites
settings-appearance-site-icons-desc = Carregados pelo seu servidor, que fica sabendo dos seus sites e pode repassá-los ao serviço de ícones dele
settings-appearance-shortcuts = Mostrar atalhos de teclado
settings-appearance-shortcuts-desc = Dicas ao lado de botões e em campos; os atalhos funcionam de qualquer forma

## Settings — Security
settings-security-locking = BLOQUEIO
settings-security-lock-after = Bloquear após
settings-security-logout-on-timeout = Sair em vez de bloquear
settings-security-logout-on-timeout-desc = Quando o tempo acabar, mesmo que o cofre já estivesse bloqueado, a conta é removida deste computador. Para voltar você precisa do servidor, da sua senha principal e do código de duas etapas, se houver.
settings-security-lock-on-sleep = Bloquear ao suspender ou bloquear a tela
settings-security-clear-clipboard = Limpar área de transferência
settings-security-hide-capture = Ocultar o { -app-name } em capturas e compartilhamento de tela
settings-security-hide-capture-desc = O Windows mostra as janelas em preto nas capturas e as deixa fora do Recall
settings-security-unlock = DESBLOQUEIO
settings-security-require-master = Exigir senha principal ao iniciar o app
settings-security-require-master-desc = Desligado: { $method } basta para desbloquear após reiniciar
settings-security-biometric-enrolled = { $biometric } está cadastrado
settings-security-biometric-unavailable = { $biometric } não está disponível
settings-security-enrol-tooltip = Configurar { $biometric }
settings-security-enrol = Ativar
settings-security-enrol-label = Ativar { $biometric }
settings-security-remove-biometric-tooltip = Desativar { $biometric }
settings-security-remove-biometric-label = Remover { $biometric }
settings-security-biometric-right-away = Desbloquear direto com { $biometric }
settings-security-biometric-right-away-desc = Pula a tela de bloqueio; ela abre se { $biometric } for cancelado
settings-security-biometric-enrol-hint = Ative { $biometric } para usar isto
settings-security-pin-on = Desbloqueio com PIN ligado
settings-security-pin-change-tooltip = Alterar PIN
settings-security-pin-set-tooltip = Desbloquear com um PIN
settings-security-pin-change = Alterar PIN
settings-security-pin-set = Definir PIN
settings-security-pin-remove-tooltip = Desativar desbloqueio com PIN
settings-security-pin-remove-label = Remover PIN
settings-security-new-pin-placeholder = Novo PIN (4 ou mais caracteres)
settings-security-new-pin-label = Novo PIN
settings-security-repeat-pin-placeholder = Repita o PIN
settings-security-repeat-pin-label = Repetir PIN
settings-security-pin-error-label = Erro de PIN
settings-security-save-pin = Salvar PIN
settings-security-pin-note = O PIN só desbloqueia este computador. Cinco PINs errados o desativam até você definir outro. Com “Exigir senha principal ao iniciar o app” ligado, o primeiro desbloqueio após iniciar ainda pede a senha principal.
password-change-tooltip = Alterar a senha com que você entra
password-change-explain = Seus outros dispositivos e extensões de navegador são desconectados e depois precisam da nova senha. O desbloqueio com PIN, Touch ID e Windows Hello continua funcionando neste computador. A dica substitui a do servidor; vazia, ela é removida. Ninguém pode recuperar uma senha principal esquecida.
password-change-current = Senha principal atual
password-change-hint = Dica da senha (opcional)
password-change-error-label = Erro da senha principal
password-change-changing = Alterando…
password-change-done = Senha principal alterada
password-change-log-in = A senha principal foi alterada. Termine de entrar com ela para continuar
password-change-same = A nova senha principal é igual à atual
password-change-hint-is-password = A dica não pode ser a própria senha
password-change-hint-too-long = A dica pode ter no máximo 50 caracteres
settings-security-breach-checks = VAZAMENTOS
settings-security-check-exposed = Verificar senhas em vazamentos conhecidos
settings-security-check-exposed-desc = O relatório Expostas envia os 5 primeiros caracteres do hash SHA-1 de cada senha a api.pwnedpasswords.com; nunca a senha em si
settings-security-check-sites = Verificar meus sites em vazamentos conhecidos
settings-security-check-sites-desc = O relatório Vazados baixa a lista pública de sites vazados de haveibeenpwned.com e compara neste computador; nada do cofre é enviado
settings-security-system-protection = PROTEÇÃO DO SISTEMA

## Settings — Shortcuts
settings-shortcuts-note-label = Nota de { $label }
settings-shortcuts-quick-panel = Quick Panel
settings-shortcuts-generator = Gerador de senhas
settings-shortcuts-new-send = Novo Send
settings-shortcuts-open-system-tooltip = Abrir atalhos do sistema
settings-shortcuts-change-system = Alterar nos ajustes do sistema…
settings-shortcuts-binding-lines-label = Linhas de atalhos
settings-shortcuts-copy-bindings-tooltip = Copiar atalhos
settings-shortcuts-copy-bindings-label = Copiar linhas de atalhos

## Settings — Browsers
settings-browsers-integration = Integração com navegadores
settings-browsers-detected-header = NAVEGADORES DETECTADOS
settings-browsers-extension-notice = Cada navegador também precisa da extensão { -app-name }: na Chrome Web Store (Chrome, Edge e outros navegadores Chromium), no Firefox Add-ons (Firefox e derivados como LibreWolf, Waterfox, Zen, Floorp e IceCat) ou na página de versões do GitHub (github.com/avbel/vaultkeeper/releases).
settings-browsers-extension-notice-label = Aviso da extensão
settings-browsers-none-found = Nenhum navegador compatível neste computador
settings-browsers-use-with = Usar com { $name }
settings-browsers-allow-unverified = Permitir navegadores não verificados
settings-browsers-allow-unverified-desc = Para navegadores Chromium cujo app o { -app-name } não consegue verificar, como os portáteis ou compilados por você. Deixe desligado se não precisar.
settings-browsers-unverified-warning = Segurança fraca: qualquer programa da sua conta pode se passar por navegador e pedir conexão. Aprove só um navegador que você mesmo acabou de configurar. Os não verificados sempre mostram o seletor e nunca preenchem sozinhos.
settings-browsers-warning-label = Aviso
settings-browsers-filling-header = PREENCHIMENTO
settings-browsers-require-biometric = Exigir { $biometric } para preencher
settings-browsers-save-prompts = Oferecer salvar logins
settings-browsers-copy-totp = Copiar código TOTP após preencher
settings-browsers-fill-single = Preencher na hora se só um login combinar
settings-browsers-fill-single-desc = Pula o seletor quando um único login salvo combina com um site onde você já escolheu um neste navegador. { $biometric } continua valendo.
settings-browsers-autofill = Preencher logins lembrados ao abrir uma página
settings-browsers-autofill-desc = Preenche um login já escolhido quando a página carrega, só com o cofre desbloqueado e { $biometric } desligado. Scripts da página podem lê-lo.
settings-browsers-passkeys = Salvar e usar passkeys
settings-browsers-passkeys-desc = Sites criam passkeys no cofre e entram com elas, após { $biometric } ou, sem ele, sua senha principal. Desligado: as passkeys do navegador respondem.
settings-browsers-match-by = Comparar sites por
settings-browsers-match-domain = Domínio
settings-browsers-match-exact = Host exato
settings-browsers-paired-header = NAVEGADORES PAREADOS
settings-browsers-none-paired = Nenhum navegador conectado ainda
settings-browsers-last-use-label = Último uso de { $name }
settings-browsers-fingerprint-label = Impressão digital de { $name }
settings-browsers-unpair-tooltip = Desparear este navegador
settings-browsers-remove-label = Remover { $name }

## Settings — Backup
settings-backup-password-error-label = Erro na senha do backup
settings-backup-password-placeholder = Senha do backup
settings-backup-repeat-placeholder = Repita a senha do backup
settings-backup-repeat-label = Repetir senha do backup
settings-backup-remove-password-tooltip = Remover senha do backup
settings-backup-remove-password = Remover senha
settings-backup-discard-tooltip = Descartar alterações
settings-backup-save-password-tooltip = Salvar senha do backup
settings-backup-save-password = Salvar senha
settings-backup-export-master-label = Senha principal para exportar
settings-backup-export-password-placeholder = Senha do arquivo exportado
settings-backup-export-password-label = Senha do arquivo exportado
settings-backup-export-repeat-placeholder = Repita a senha da exportação
settings-backup-export-repeat-label = Repetir senha do arquivo exportado
settings-backup-export-error-label = Erro ao exportar
settings-backup-export-cancel-tooltip = Cancelar exportação
settings-backup-export-pick-tooltip = Escolher pasta e exportar
settings-backup-export-pick = Escolher pasta e exportar…
settings-backup-restore-protected = { $file } está protegido por senha
settings-backup-restore-password-label = Senha do arquivo
settings-backup-restore-error-label = Erro ao restaurar
settings-backup-restore-cancel-tooltip = Cancelar restauração
settings-backup-restore-cancel-label = Cancelar a restauração
settings-backup-restore-selected-tooltip = Abrir o arquivo e adicionar os itens
settings-backup-auto = Backup automático
settings-backup-auto-desc = Com o cofre desbloqueado: um arquivo JSON do Bitwarden protegido por senha e um zip dos anexos, na pasta que você escolher
settings-backup-folder = Pasta
settings-backup-none-chosen = Nenhuma
settings-backup-folder-label = Pasta de backup
settings-backup-choose-tooltip = Escolher pasta de backup
settings-backup-choose = Escolher…
settings-backup-choose-label = Escolher a pasta de backup
settings-backup-frequency = Frequência
settings-backup-daily = Diário
settings-backup-weekly = Semanal
settings-backup-keep = Backups a manter
settings-backup-password-set = Senha do backup definida
settings-backup-change-tooltip = Alterar senha do backup
settings-backup-encrypt-tooltip = Criptografar backups
settings-backup-change = Alterar
settings-backup-change-label = Alterar a senha do backup
settings-backup-set-password = Definir senha
settings-backup-set-label = Definir a senha do backup
settings-backup-password-note = O Bitwarden e o { -server-name } pedem esta senha ao importar um backup. Ninguém pode recuperá-la: se você esquecer, os backups não poderão ser abertos.
settings-backup-status-label = Estado do backup
settings-backup-run-now-tooltip = Fazer um backup agora
settings-backup-run-now = Fazer backup
settings-backup-export-once = Exportar uma vez
settings-backup-export-tooltip = Exportar o cofre para um arquivo
settings-backup-export-button = Exportar…
settings-backup-restore-row = Restaurar ou importar
settings-backup-restore-button = Escolher arquivo…
settings-backup-restore-choose-label = Escolher um arquivo para restaurar ou importar
settings-backup-restore-note = Adiciona o que falta neste cofre: de uma exportação do Bitwarden (.json ou .zip), de um backup do { -app-name } (.json, com o zip dos anexos ao lado), de um banco de dados do KeePass (.kdbx) aberto com senha ou de uma exportação CSV de um navegador ou outro gerenciador de senhas. Itens já presentes no cofre não mudam. Apague o arquivo CSV depois: as senhas dele não são criptografadas.

## Settings — SSH & CLI
settings-ssh-header = AGENTE SSH
settings-ssh-agent = Agente SSH
settings-ssh-error-label = Erro do agente SSH
settings-ssh-pipe = Pipe
settings-ssh-socket = Socket
settings-ssh-copy-socket = Copiar caminho do socket
settings-ssh-config-hint = Para usar, adicione a ~/.ssh/config:
settings-ssh-config-lines-label = Linhas de configuração SSH
settings-ssh-copy-config-tooltip = Copiar configuração SSH
settings-ssh-copy-config-label = Copiar linhas de configuração SSH
settings-ssh-approval = SSH exige aprovação
settings-ssh-approval-always = Sempre
settings-ssh-approval-remember = Permitir lembrar
settings-ssh-approval-remember-desc = Cada aviso oferece “Não perguntar de novo para esta chave” por alguns minutos ou até o cofre bloquear. Aprovações lembradas acabam quando o cofre bloqueia e duram no máximo 1 hora se ele nunca bloquear sozinho. Uma chave aprovada para pedidos locais ainda pergunta nos encaminhados.
settings-ssh-approval-always-desc = Todo pedido de assinatura exige aprovação.
settings-ssh-approval-label = Aprovação SSH
settings-ssh-remembered-header = CHAVES LEMBRADAS
settings-ssh-forget-all-tooltip = Voltar a perguntar para todas as chaves
settings-ssh-forget-all = Esquecer tudo
settings-ssh-forget-all-label = Esquecer todas as aprovações SSH lembradas
settings-ssh-none-remembered = Nenhuma chave lembrada. Escolha uma duração no aviso SSH para evitar aprovações repetidas.
settings-ssh-remembered-label = { $name } lembrada
settings-ssh-forget-key-tooltip = Voltar a perguntar para esta chave
settings-ssh-forget-key-label = Esquecer a aprovação de { $name }
settings-ssh-require-biometric = SSH exige { $biometric }
settings-ssh-exceptions-biometric = Chaves SSH marcadas com “Usar sem aprovação” no formulário de edição assinam sem perguntar e sem { $biometric }.
settings-ssh-exceptions-plain = Chaves SSH marcadas com “Usar sem aprovação” no formulário de edição assinam sem perguntar.
settings-ssh-exceptions-label = Exceções de aprovação SSH
settings-cli-header = ACESSO CLI
settings-cli-enable = Ativar acesso CLI
settings-cli-enable-desc = Quando ativado, os comandos da CLI podem ler logins marcados com “Permitir acesso CLI”. O { -app-name } pede para desbloquear o cofre quando preciso.
settings-cli-sends = Permitir que a CLI crie Sends
settings-cli-sends-desc = vaultkeeper send --send-immediately cria um Send e copia o link sem janela. Qualquer programa rodando como você poderá publicar texto pela sua conta.
settings-cli-note = Exceto pela criação de Sends, o acesso CLI é somente leitura. Os programas podem guardar as credenciais que leem. Gerencie o acesso no { -app-name }.
settings-cli-setup-label = Comando de configuração da CLI
settings-cli-copy-setup-tooltip = Copiar comando de configuração
settings-cli-copy-setup-label = Copiar comando de configuração da CLI

## Common status & editing
common-edit = Editar
common-save = Salvar
common-saving = Salvando…
common-uploading = Enviando…
common-status = Estado
common-offline-changes-hint = Offline · alterações exigem o servidor; ficam desativadas até ele responder
common-edit-error-label = Erro de edição
common-discard-changes = Descartar alterações
common-reveal = Revelar
common-warning = Aviso
common-hidden = oculto

## Manager window
manager-new-item = Novo item
manager-kind-login = Login
manager-kind-note = Nota segura
manager-kind-card = Cartão
manager-kind-identity = Identidade
manager-kind-ssh = Chave SSH
manager-kind-bank = Conta bancária
manager-kind-license = Carteira de motorista
manager-kind-passport = Passaporte
manager-kind-send = Send
manager-clipboard-label = Área de transferência
manager-clipboard-clears-in = { $label } · limpa em { $seconds } s
manager-no-items = Nenhum item
manager-lock-vault = Bloquear cofre
manager-empty-title = Nenhum item ainda
manager-empty-body = Adicione seu primeiro login
manager-empty-action = + Novo
manager-no-results-title = Nenhum resultado para “{ $query }”
manager-no-results-body = Confira a grafia ou busque em todos os itens
manager-clear-filters = Limpar filtros
manager-show-all-items = Mostrar todos os itens
manager-no-sends-title = Nenhum Send ainda
manager-no-sends-body = Compartilhe texto por um link criptografado que se exclui sozinho
manager-new-send-action = + Novo Send
manager-select-item-title = Selecione um item
manager-selecting-count = { $count ->
    [one] { $count } item selecionado
   *[other] { $count } itens selecionados
}
manager-selecting-hint = Clique para marcar · { $mod }A tudo · Esc cancela
manager-select-item-hint = ↑↓ mover · Enter copia a senha · { $mod }E editar
manager-select-send-title = Selecione um Send
manager-select-send-hint = ↑↓ mover · Enter copia o link · { $mod }E editar
manager-batch-progress-label = Ação em lote em andamento

## Sidebar
sidebar-new-subfolder = Nova subpasta
sidebar-rename = Renomear
sidebar-new-folder = Nova pasta
sidebar-folder-name-label = Nome da pasta
sidebar-folder-actions = Ações da pasta
sidebar-folder-actions-for = Ações da pasta { $path }
sidebar-delete-folder-subfolders = Excluir pasta? Os itens vão para Sem pasta; as subpastas sobem um nível
sidebar-delete-folder = Excluir pasta? Os itens vão para Sem pasta
sidebar-show-sidebar = Mostrar barra lateral
sidebar-hide-sidebar = Ocultar barra lateral
sidebar-creating-folder = Criando pasta…

## Item detail & edit form
detail-totp-code-label = Código TOTP
detail-open-in-browser = Abrir no navegador
detail-open-field = Abrir { $label }
detail-copy-field = Copiar { $label }
detail-reprompt-hint = Este item pede sua senha principal antes de mostrar ou copiar segredos.
detail-reprompt-master-label = Senha principal para confirmar
detail-cancel-reprompt = Cancelar confirmação
detail-reprompt-error-label = Erro na confirmação
detail-organization = Organização
detail-no-collections = Nenhuma coleção em que você possa adicionar itens
detail-save-collections = Salvar coleções
detail-move-to-org = Mover para organização
detail-cancel-collections = Cancelar coleções
detail-password-history-header = HISTÓRICO DE SENHAS
detail-close-history-tooltip = Fechar histórico
detail-close-history-label = Fechar histórico de senhas
detail-history-password-label = Senha usada até { $date }
detail-history-hide-password = Ocultar senha usada até { $date }
detail-history-reveal-password = Revelar senha usada até { $date }
detail-history-copy-tooltip = Copiar senha antiga
detail-history-copy-label = Copiar senha usada até { $date }
detail-history-make-current-tooltip = Tornar esta a senha atual
detail-history-restore-label = Restaurar senha usada até { $date }
detail-history-make-current-question = Tornar esta a senha atual?
detail-attachments-header = ANEXOS
detail-attach-file-tooltip = Anexar um arquivo
detail-attach-file-label = Anexar arquivo
detail-attachments-offline = Offline · anexos exigem conexão com o servidor
detail-no-attachments = Nenhum anexo
detail-save-file-tooltip = Salvar arquivo
detail-save-attachment-label = Salvar { $name }
detail-delete-file-tooltip = Excluir arquivo
detail-delete-attachment-label = Excluir { $name }
detail-delete-attachment-question = Excluir { $name }?
detail-item-name-label = Nome do item
detail-unfavorite = Desfavoritar
detail-favorite = Favorito
detail-remove-favorite-label = Remover dos favoritos
detail-add-favorite-label = Adicionar aos favoritos
detail-breach-warning-label = Aviso de vazamento
detail-collections = Coleções
detail-change-collections = Alterar coleções
detail-change-ellipsis = Alterar…
detail-move-to-org-ellipsis = Mover para organização…
detail-purpose-move-item = Criar pasta e mover item
detail-edit-item = Editar item
detail-clone-item = Clonar item
detail-clone = Clonar
detail-share-tooltip = Compartilhar por link Send
detail-share = Compartilhar
detail-share-label = Compartilhar por link Send de uso único
detail-history-hide-tooltip = Ocultar histórico de senhas
detail-history-show-tooltip = Mostrar histórico de senhas
detail-history-button = Histórico ({ $count })
detail-restore-from-trash = Restaurar da lixeira
detail-archive-item = Arquivar item
detail-unarchive-item = Desarquivar item
detail-delete-forever-tooltip = Excluir para sempre
detail-move-to-trash-tooltip = Mover para a lixeira
detail-delete-forever-question = Excluir para sempre?
detail-unsaved-changes = Alterações não salvas
detail-leave-save-tooltip = Salvar e trocar
detail-leave-save-label = Salvar alterações e trocar
detail-leave-discard-tooltip = Descartar e trocar
detail-leave-discard = Descartar
detail-leave-discard-label = Descartar alterações e trocar
detail-leave-cancel-tooltip = Continuar editando
detail-custom-field-name = Nome do campo personalizado
detail-remove-field-tooltip = Remover campo
detail-checked = Marcado
detail-generate-tooltip = Gerar novo valor
detail-generate-field = Gerar { $label }
detail-add-uri-tooltip = Adicionar um site
detail-add-uri = + Adicionar URI
detail-match-rule-label = Regra de correspondência de { $label }
detail-match-default = Padrão
detail-match-domain = Domínio base
detail-match-host = Host
detail-match-starts-with = Começa com
detail-match-exact = Exata
detail-match-regex = Expressão regular
detail-match-never = Nunca
detail-match-regex-hint = O { -app-name } ignora expressões regulares; outros apps do Bitwarden as usam
detail-match-domain-hint = Ajustes → Navegadores compara por host exato, então este endereço também
detail-add-text-tooltip = Adicionar campo de texto
detail-add-text = + Campo de texto
detail-add-hidden-tooltip = Adicionar campo oculto
detail-add-hidden = + Campo oculto
detail-add-checkbox-tooltip = Adicionar caixa de seleção
detail-add-checkbox = + Caixa de seleção
detail-add-linked-tooltip = Adicionar campo vinculado
detail-add-linked = + Campo vinculado
detail-linked-target = Vinculado a
detail-passkey = Passkey
detail-passkey-created = Criada em { $date }
detail-passkey-saved = Salva neste login
detail-passkey-remove-tooltip = Remover passkey
detail-passkey-removed = Será excluída ao salvar
detail-passkey-keep = Manter
detail-passkey-keep-tooltip = Manter passkey
detail-ask-master-password = Pedir senha principal
detail-allow-cli-access = Permitir acesso CLI
detail-skip-ssh-approval = Usar sem aprovação
detail-skip-ssh-forwarding = Também no encaminhamento do agente
detail-ssh-skip-biometric-warning = “SSH exige { $biometric }” está ligado, mas { $biometric } será ignorado para esta chave.
detail-ssh-warning-label = Aviso de aprovação SSH
detail-save-changes-tooltip = Salvar alterações

## Send detail & edit form
send-name-label = Nome do Send
send-status-label = Estado do Send
send-copy-link-tooltip = Copiar link do Send
send-copy-link = Copiar link
send-text = Texto
send-text-label = Texto do Send
send-hide-text-label = Ocultar texto
send-reveal-text-label = Revelar texto
send-copy-text = Copiar texto
send-file = Arquivo
send-deletes = Exclusão
send-expires = Expira
send-views = Acessos
send-required = Exigida
send-hidden-from-recipients = Oculto dos destinatários
send-private-note = Nota privada
send-edit-tooltip = Editar Send
send-remove-password-tooltip = Remover senha do Send
send-remove-password = Remover senha
send-delete-tooltip = Excluir Send
send-delete-question = Excluir? O link deixa de funcionar
send-remove-password-question = Remover a senha? Qualquer pessoa com o link poderá abrir
send-type-label = Tipo de Send
send-name = Nome
send-name-placeholder = O que você está compartilhando
send-text-to-share = Texto a compartilhar
send-hide-until-revealed = Ocultar o texto até o destinatário revelar
send-file-to-share = Arquivo a compartilhar
send-pick-file-tooltip = Escolher um arquivo
send-choose-file = Escolher arquivo…
send-change-file = Trocar arquivo…
send-selected-file-label = Arquivo escolhido
send-max-file-size = O tamanho máximo é 100 MB.
send-deletion = Exclusão
send-deletion-date-label = Data de exclusão
send-deletion-hint = O Send e o link são excluídos para sempre nessa data.
send-new-password = Nova senha
send-password-label = Senha do Send
send-password-keep-placeholder = Deixe vazio para manter a atual
send-password-optional-placeholder = Opcional
send-generate-password = Gerar senha
send-password-hint = Os destinatários precisam dela para abrir o link. Envie-a por outro meio.
send-max-views = Máximo de acessos
send-no-limit = Sem limite
send-hide-email = Ocultar meu email dos destinatários
send-private-note-hint = Só você vê a nota; ela não é compartilhada.
send-save-tooltip = Salvar Send

## Emergency access
emergency-error-label = Erro no acesso de emergência
emergency-title = Acesso de emergência
emergency-empty-body = Escolha um contato ou convide alguém de confiança para recuperar sua conta
emergency-row-accessible = { $name }, { $badge }
emergency-enter-invite-tooltip = Inserir um convite
emergency-accept-invitation-ellipsis = Aceitar convite…
emergency-invite-tooltip = Convidar contato de confiança
emergency-invite-button = + Convidar contato
emergency-refresh = Atualizar
emergency-refresh-label = Atualizar acesso de emergência
emergency-contact-name-label = Nome do contato
emergency-access-request-label = Pedido de acesso
emergency-access = Acesso
emergency-wait-time = Espera
emergency-confirm-fingerprint-hint = Antes de confirmar, confira se isto é igual ao que { $email } vê no app { -app-name } ou Bitwarden
emergency-confirm-contact-tooltip = Confirmar contato
emergency-change-access = Alterar acesso
emergency-access-type-label = Tipo de acesso
emergency-access-view = Ver
emergency-access-takeover = Assumir
emergency-save-access-tooltip = Salvar ajustes de acesso
emergency-save-changes = Salvar alterações
emergency-grant-now-tooltip = Conceder acesso agora
emergency-reject-tooltip = Rejeitar pedido
emergency-resend-tooltip = Enviar convite de novo
emergency-resend = Reenviar convite
emergency-confirm-this-contact-tooltip = Confirmar este contato
emergency-confirm-ellipsis = Confirmar…
emergency-request-access-tooltip = Pedir acesso ao cofre
emergency-request-access = Pedir acesso
emergency-view-vault-tooltip = Abrir cofre compartilhado
emergency-view-vault = Ver cofre
emergency-takeover-tooltip = Redefinir a senha do dono
emergency-takeover-button = Assumir conta…
emergency-remove-contact-tooltip = Remover contato
emergency-leave-question = Sair? Você perde o acesso de emergência a esta conta
emergency-remove-question = Remover? { $name } perde o acesso de emergência
emergency-reject-question = Rejeitar? { $name } volta a esperar
emergency-invite-title = Convidar contato de emergência
emergency-contact-email-label = Email do contato
emergency-contact-email-placeholder = nome@example.com
emergency-access-view-hint = Ver: pode ler os itens do seu cofre quando o acesso abrir, sem alterar nada.
emergency-access-takeover-hint = Assumir: pode definir uma nova senha principal e tomar posse da sua conta.
emergency-wait-time-hint = Quanto tempo você tem para rejeitar um pedido antes que o acesso abra sozinho.
emergency-send-invite-tooltip = Enviar convite
emergency-send-invite = Enviar convite
emergency-accept-title = Aceitar convite
emergency-accept-intro = Alguém convidou você como contato de emergência. Abra o email e cole aqui o link do botão.
emergency-accept-link-prompt = Cole o link do convite do email
emergency-accept-link-label = Link do convite
emergency-accept-link-placeholder = https://…/#/accept-emergency?id=…&token=…
emergency-accept = Aceitar
emergency-takeover-title = Assumir { $email }
emergency-takeover-warning = Não dá para desfazer. Isto altera a senha principal de { $email }. Essa pessoa ficará sem acesso até usar a nova.
emergency-new-master = Nova senha principal
emergency-repeat-new-master = Repetir nova senha principal
emergency-set-master-tooltip = Definir nova senha principal
emergency-change-master = Alterar senha principal
emergency-cancel-takeover-tooltip = Cancelar
emergency-back-to-contact = Voltar ao contato
emergency-vault-owner-label = Dono do cofre
emergency-unreadable-items-label = Itens ilegíveis
emergency-no-readable-items = Nenhum item legível

## Browser integration status (Settings — Browsers)
browser-status-off = Desligada
browser-status-on = Ligada
browser-status-signed-build = Não inicia: precisa do app assinado
browser-status-unhardened = Não inicia: falha na proteção do processo

## Assign collections panel
assign-ownership-warning = A propriedade passa para { $org }. O item não poderá voltar ao seu cofre pessoal.

## Sidebar entries & reports
sidebar-all-items = Todos os itens
sidebar-favorites = Favoritos
sidebar-types-header = Tipos
sidebar-folders-header = Pastas
sidebar-no-folder = Sem pasta
sidebar-reports-header = Relatórios
sidebar-send = Send
sidebar-emergency-access = Emergência
sidebar-archive = Arquivados
sidebar-trash = Lixeira
sidebar-kind-logins = Logins
sidebar-kind-cards = Cartões
sidebar-kind-identities = Identidades
sidebar-kind-notes = Notas seguras
sidebar-kind-ssh-keys = Chaves SSH
sidebar-kind-bank-accounts = Contas bancárias
sidebar-kind-drivers-licenses = Carteiras de motorista
sidebar-kind-passports = Passaportes
report-exposed = Expostas
report-breached = Vazados
report-reused = Repetidas
report-weak = Fracas

## Item kinds & viewmodel copy labels
kind-login = Login
kind-note = Nota segura
kind-card = Cartão
kind-identity = Identidade
kind-ssh-key = Chave SSH
kind-bank-account = Conta bancária
kind-drivers-license = Carteira de motorista
kind-passport = Passaporte
kind-unsupported = Item não compatível
copy-button-label = Copiar { $label }
copy-label-username = usuário
copy-label-password = senha
copy-label-totp = TOTP
copy-label-uri = URI
copy-label-notes = notas
copy-label-card-number = número do cartão
copy-label-security-code = código de segurança
copy-label-email = email
copy-label-phone = telefone
copy-label-public-key = chave pública
copy-label-private-key = chave privada
copy-label-field = campo

## Sync & footer status line
sync-not-yet = Ainda não sincronizado
sync-just-now = Sincronizado agora
sync-minutes-ago = Sincronizado há { $minutes } min
sync-hours-ago = Sincronizado há { $hours } h
sync-days-ago = Sincronizado há { $days } d
sync-failed = Falha na sincronização: { $error }
status-offline-cached = Offline — cópia local
status-line = { $sync } · { $items } · { $ssh }
status-ssh-keys = { $count ->
    [one] Agente SSH: { $count } chave
   *[other] Agente SSH: { $count } chaves
}
status-ssh-off = Agente SSH desligado

## Account badges
account-badge-logged-out = desconectada
account-badge-locked = bloqueada

## Server probe & errors
probe-reachable = Acessível
probe-reachable-software = Acessível · { $software }
server-software-unknown = Desconhecido
error-locked = O cofre está bloqueado
error-logged-out = Você não entrou na conta
error-invalid-password = Senha principal incorreta
error-not-found = Item não encontrado
error-no-such-field = Nada para copiar
error-read-only = Este item é somente leitura
error-decryption-failed = Falha ao descriptografar
error-storage = Erro de armazenamento: { $error }
error-cache-damaged = O cache local está danificado; sincronize de novo
error-logout-single = Você saiu, mas uma etapa falhou: { $error }
error-logout-multiple = Você saiu, mas { $count } etapas falharam
error-sandbox-file-refused = O sandbox do { -app-name } (VAULTKEEPER_LANDLOCK) não pode ler arquivos fora das próprias pastas: mova o arquivo para ~/.cache ou reinicie sem o sandbox
error-cant-reach-server = Servidor inacessível
error-not-compatible-server = Não é um servidor compatível com o Bitwarden
error-untrusted-host = Solicitação bloqueada para o host não confiável { $host }
error-invalid-server-url = URL de servidor inválida
error-server-url-refused = URL de servidor recusada: { $reason }
error-session-expired = Sessão expirada; entre de novo
error-tls-failed = Falha na conexão segura: { $detail }
error-not-valid-url = URL inválida
error-wrong-credentials = Email ou senha principal incorretos
error-offline = Offline: o cofre é somente leitura até o servidor responder
error-conflict = Este item foi alterado em outro lugar depois que você o abriu; suas edições não foram salvas
error-kdf-downgrade = O servidor pede uma criptografia da senha principal mais fraca do que a usada antes nesta conta, então a senha não foi enviada. Se você mesmo a reduziu, saia desta conta no vaultkeeper e entre de novo
error-password-change-unconfirmed = O servidor não confirmou a alteração, então qualquer uma das duas senhas pode ser a correta agora. Saia e entre com a nova; se o servidor a recusar, use a antiga
error-other-server = Esta conta já está neste dispositivo com o endereço de servidor { $server }. Se o seu servidor mudou de endereço, saia primeiro dessa conta e depois entre aqui. Caso contrário, não confie neste servidor
error-unverified-address = “{ $login }” tem um endereço web que não pode ser verificado. Edite o login (restaure-o antes se estiver na lixeira), digite o endereço no campo vazio, salve e tente de novo
error-pin-unavailable = O desbloqueio com PIN está desligado nesta conta. Desbloqueie com sua senha principal e defina um PIN em Ajustes
error-account-v2-unsupported = O { -app-name } ainda não consegue abrir esta conta: ela usa a criptografia mais nova do Bitwarden. Atualize o { -app-name } ou use por enquanto os apps oficiais do Bitwarden
error-key-algorithm-unsupported = A chave de criptografia desta conta usa um algoritmo que o { -app-name } não aceita ({ $alg })
error-account-keys-tampered = O servidor enviou chaves da conta com assinatura inválida, então o cofre não foi desbloqueado. Fale com o administrador do servidor
error-account-keys-changed = As chaves de criptografia da sua conta mudaram em outro dispositivo. Desbloqueie de novo com sua senha principal
error-item-date-invalid = Este item tem uma data que o novo formato não consegue guardar, então não foi salvo. Edite-o no app oficial do Bitwarden
error-security-version-newer = O nível de segurança desta conta (versão { $version }) é mais novo do que o { -app-name } aceita, então o cofre é somente leitura
error-item-newer-format = Este item foi salvo em um formato mais novo. Edite-o no app oficial do Bitwarden
error-emergency-takeover-v2 = Ainda não é possível assumir uma conta com a nova criptografia. Use o app oficial do Bitwarden
error-upgrade-blocked = A conta não foi migrada para a nova criptografia: { $reason }
error-upgrade-syncing = A migração para a nova criptografia está terminando, então ainda não é possível salvar alterações. Será possível depois que o cofre sincronizar, o que acontece sozinho assim que o servidor responder
error-upgrade-unfinished = A migração para a nova criptografia não terminou, então ainda não é possível salvar alterações. Abra Ajustes › Geral e clique em Migrar para concluir
upgrade-blocked-old-attachments = um item tem um anexo em formato antigo; abra o item no app oficial do Bitwarden e salve o anexo de novo
upgrade-blocked-private-key = a chave privada da conta não pode ser aberta
upgrade-blocked-items-unreadable = alguns itens não podem ser descriptografados
upgrade-blocked-no-master-password = a conta não tem senha principal
upgrade-blocked-account-recovery = a conta está inscrita na recuperação de contas de uma organização
upgrade-blocked-emergency-access = a conta dá acesso de emergência a alguém
upgrade-blocked-item-not-convertible = um item tem dados que o novo formato não consegue guardar, como uma data em forma incomum
item-newer-format = Item salvo por uma versão mais nova do Bitwarden

## Scheduled backups status & tray warnings
backup-tray-not-set-up = Backup não configurado — abra Ajustes
backup-tray-failed = Falha no backup: { $error }
backup-tray-no-backup-yet = Nenhum backup ainda — desbloqueie para fazer
backup-tray-days-ago = Último backup há { $days } dias
backup-tray-skipped = O último backup deixou de fora { $count } itens, endereços web ou arquivos ilegíveis
backup-password-mismatch = As senhas são diferentes
backup-password-too-short = Use pelo menos 8 caracteres
backup-status-failed = Falha no último backup: { $error }
backup-status-set-password = Defina uma senha do backup para começar
backup-status-none-yet = Nenhum backup ainda
backup-status-today = Último backup hoje, { $time }
backup-status-at = Último backup: { $time }
sidebar-collections-header = Coleções
sidebar-kind-other = Outros

## Settings timeout labels
settings-minutes = { $count ->
    [one] { $count } minuto
   *[other] { $count } minutos
}
settings-after-seconds = Após { $seconds } s
settings-never = Nunca

## Send views & forms
send-preset-1h = 1 hora
send-preset-1d = 1 dia
send-preset-2d = 2 dias
send-preset-3d = 3 dias
send-preset-7d = 7 dias
send-preset-14d = 14 dias
send-preset-30d = 30 dias
send-span-under-minute = menos de um minuto
send-span-minutes = { $count } min
send-span-hours = { $count } h
send-span-days = { $count ->
    [one] { $count } dia
   *[other] { $count } dias
}
send-unavailable-disabled = Desativado
send-unavailable-pending-deletion = Exclusão pendente
send-unavailable-expired = Expirado
send-unavailable-view-limit = Limite de acessos atingido
send-views-of = { $count } de { $max }
send-views-count = { $count ->
    [one] { $count } acesso
   *[other] { $count } acessos
}
send-subtitle-deletes-in = Será excluído em { $span }
send-subtitle-views = { $count }/{ $max } acessos
send-subtitle-password = senha
send-kind-text = Send de texto
send-kind-file = Send de arquivo
send-kind-other = Send
send-status-link-works = O link funciona
send-deletion-in = { $date } (em { $span })
send-deletion-keep = Manter · { $date }
send-err-name-required = Dê um nome ao Send
send-err-text-required = Digite o texto a compartilhar
send-err-max-views = O máximo de acessos deve ser um número inteiro a partir de 1

## Emergency access views
emergency-not-invitation = Este não é um link de convite de acesso de emergência
emergency-empty-invitation = Cole o link do convite do email
emergency-days = { $count ->
    [one] { $count } dia
   *[other] { $count } dias
}
emergency-status-invited = Convidado
emergency-status-accepted = Aceito
emergency-status-confirmed = Confirmado
emergency-status-recovery-initiated = Recuperação pedida
emergency-status-recovery-approved = Recuperação aprovada
emergency-remove-label-remove = Remover
emergency-remove-label-leave = Sair
emergency-notice-asked = { $name } pediu acesso
emergency-info-waiting-accept = Aguardando { $name } aceitar o convite do email
emergency-info-waiting-confirm = Aguardando { $name } confirmar
emergency-info-waiting-recovery = Aguardando: o acesso abre após { $wait }, salvo aprovação antes
emergency-info-approved = { $name } aprovou seu pedido
emergency-group-trusted = Contatos de confiança
emergency-empty-trusted = Ninguém pode recuperar sua conta ainda
emergency-group-granted = Confiam em você
emergency-empty-granted = Ninguém confiou em você ainda
emergency-err-invite-empty = Digite o email do contato
emergency-err-invite-invalid = Isso não parece um endereço de email
emergency-err-password-empty = Digite a nova senha principal
emergency-err-password-mismatch = As senhas não coincidem
emergency-err-password-short = A senha principal deve ter pelo menos 12 caracteres

## Refusal notification
refusal-summary = O Vaultkeeper não iniciou

## Item fields & edit errors
field-name = Nome
field-title = Título
field-first-name = Nome
field-middle-name = Nome do meio
field-full-name = Nome completo
field-last-name = Sobrenome
field-company = Empresa
field-email = Email
field-phone = Telefone
field-address = Endereço
field-address-1 = Endereço 1
field-address-2 = Endereço 2
field-address-3 = Endereço 3
field-city = Cidade
field-state = Estado
field-postal-code = Código postal
field-country = País
field-username = Usuário
field-password = Senha
field-totp = TOTP
field-totp-key = Chave do autenticador (TOTP)
field-uri = URI
field-uri-numbered = URI { $number }
field-url = URL
field-ssn = CPF
field-passport = Passaporte
field-passport-number = N.º do passaporte
field-license = Carteira
field-license-number = N.º da carteira
field-cardholder = Titular
field-cardholder-name = Nome do titular
field-brand = Bandeira
field-number = Número
field-expires = Validade
field-exp-month = Mês de validade
field-exp-year = Ano de validade
field-security-code = Cód. segurança
field-public-key = Chave pública
field-private-key = Chave privada
field-fingerprint = Impr. digital
field-notes = Notas
field-custom-field = Campo personalizado
field-ssh-approval = Aprovação SSH
detail-ssh-approval-forwarded = Não pergunta, nem no encaminhamento do agente
detail-ssh-approval-only = Não pergunta (só no encaminhamento do agente)
detail-checkbox-checked = Marcado
detail-checkbox-unchecked = Desmarcado
detail-linked = Vinculado: { $field }
detail-linked-unknown = Vinculado a um campo desconhecido
edit-err-name-required = O nome é obrigatório
edit-err-custom-name-required = O campo precisa de um nome
edit-err-reserved-custom-name = Este nome de campo é reservado para as opções abaixo
edit-err-unsupported = Itens não compatíveis não podem ser editados

## Password breach notice
report-breach-with-date = Vazamento de { $title } em { $date } · senha definida por último: { $set }. Troque esta senha.
report-breach-unknown-date = Vazamento de { $title } em { $date } · o cofre não sabe quando esta senha foi definida. Troque-a se não fez isso depois do vazamento.

## Server URL validation
server-url-http-warning = http sem criptografia: use só em uma rede local confiável ou para testes.
server-url-err-empty = Digite a URL do servidor
server-url-err-invalid = URL inválida
server-url-err-insecure-public = Use https:// — http só é permitido para localhost e redes privadas
server-url-err-unsupported-scheme = Só são aceitas URLs https://

## Shortcut recorder notices
hotkey-unavailable-macos = Este atalho é usado por outro app ou reservado pelo macOS. Escolha outro.
hotkey-unavailable-windows = Este atalho é usado por outro app ou reservado pelo Windows. Escolha outro.
hotkey-unavailable-other = Este atalho é usado por outro app ou reservado pelo seu desktop. Escolha outro.
hotkey-altgr-warning = Ctrl+Alt funciona como AltGr em alguns teclados e pode impedir caracteres como @. Considere adicionar Shift.
hotkey-err-needs-modifier = Adicione { $modifiers } ao atalho
hotkey-err-unsupported-key = Esta tecla não pode ser um atalho global

## Auth & Login controllers
auth-provider-authenticator = Autenticador
auth-provider-email = Email
auth-provider-recovery-code = Código de recuperação
auth-provider-yubikey = YubiKey OTP
auth-provider-duo = Duo
auth-provider-duo-org = Duo (organização)
auth-hint-yubikey = Clique no campo, conecte sua YubiKey e toque nela: ela digita o código.
auth-hint-duo = Aprove o login no Duo, copie o endereço da página final do navegador e cole aqui. Se o navegador oferecer abrir o Bitwarden, recuse.
auth-wrong-pin = { $count ->
    [one] PIN incorreto · mais { $count } tentativa antes de o PIN ser desligado
   *[other] PIN incorreto · mais { $count } tentativas antes de o PIN ser desligado
}
auth-wrong-password-attempt = Senha principal incorreta (tentativa { $attempts }) · confira o Caps Lock e tente de novo
auth-biometric-failed = Falha em { $biometric }: { $error } · use sua senha principal
auth-enter-credentials = Digite seu email e sua senha principal
auth-hint-enter-email = Digite primeiro seu email
auth-hint-sent = Se esta conta tiver uma dica de senha, o servidor a envia por email para { $email }
auth-hint-shown = Dica de senha de { $email }: { $hint }
auth-enter-code = Digite o código
auth-paste-duo-url = Cole o endereço completo da página para onde o Duo levou seu navegador
auth-unsupported-2fa = Esta conta exige um método de duas etapas que o Vaultkeeper ainda não aceita
auth-enter-email = Digite seu email
auth-duo-no-prompt = O servidor não enviou um pedido do Duo utilizável
auth-duo-no-browser = Não foi possível abrir o navegador

## Auto-type toasts
autotype-accessibility-needed = Permita o Vaultkeeper em Ajustes do Sistema → Privacidade e Segurança → Acessibilidade e tente de novo
autotype-no-target = Nenhum app para digitar: abra o Quick Panel a partir dele
autotype-keys-held = Solte as teclas do atalho e tente de novo
autotype-no-password = Este login não tem senha para digitar
autotype-locked-while-typing = Autodigitação interrompida: o cofre foi bloqueado
autotype-control-characters = O campo "{ $field }" deste login tem caracteres de controle (como uma quebra de linha) e não foi digitado, para não enviar teclas inesperadas
autotype-field-username = usuário
autotype-field-password = senha

## Browser prompts
browser-another-site = outro site
browser-confirm-other-site = { $item } foi salvo para { $savedHost }, não { $pageHost }. Preencher aqui mesmo assim?
browser-wrong-password = Senha principal incorreta · tente de novo
browser-password-check-failed = Não foi possível verificar a senha · tente de novo
browser-new-login-choice = Novo login

## Clipboard & copy feedback
copy-waiting-permission = Aguardando permissão da área de transferência: na janela do sistema, ative “Permitir interação remota” e clique em “Compartilhar”
copy-waiting-clipboard = Aguardando a área de transferência…
copy-nothing = Nada para copiar
copy-copied = Copiado: { $label }
copy-failed = Falha ao copiar: { $error }
copy-label-generated-password = senha gerada

## Generated passwords list
generated-saved-login = Salva como login. Adicione o usuário no cofre.
generated-password-copied = Senha copiada
generated-copy-failed = Não foi possível copiar: { $error }
generated-save-failed = Não foi possível salvar: { $error }
generated-remove-failed = Não foi possível remover: { $error }
generated-age-just-now = Agora mesmo
generated-age-minutes = há { $count } min
generated-age-hours = há { $count } h

## Login requests
login-request-confirmed = Login confirmado
login-request-denied = Login negado

## Reprompt
reprompt-confirm-in-manager-mac = Abra a janela principal (⌘O) para confirmar sua senha principal
reprompt-confirm-in-manager-other = Abra a janela principal (Ctrl+O) para confirmar sua senha principal

## App-wide toasts
toast-offline = Offline — mostrando a cópia local
toast-synced = Cofre sincronizado
toast-settings-reset = Não foi possível ler os ajustes e eles foram redefinidos; o arquivo antigo ficou como settings.json.broken

## Manager list, empty states & actions
manager-empty-checking = Verificando senhas…
manager-empty-exposed-unchecked = Não verificadas em vazamentos conhecidos
manager-empty-breached-unavailable = A lista de sites vazados não está disponível
manager-empty-nothing-found = Nada encontrado
manager-empty-trash = A lixeira está vazia
manager-empty-archive = Nada arquivado
manager-empty-ssh = Nenhuma chave SSH
manager-collections-saved = Coleções salvas
manager-moved-to-org = Movido para a organização

## Manager batch actions
batch-moving-to = { $count ->
    [one] Movendo { $count } item para { $folder }…
   *[other] Movendo { $count } itens para { $folder }…
}
batch-removing-from-folders = { $count ->
    [one] Tirando { $count } item da pasta…
   *[other] Tirando { $count } itens das pastas…
}
batch-trashing = { $count ->
    [one] Movendo { $count } item para a lixeira…
   *[other] Movendo { $count } itens para a lixeira…
}
batch-restoring = { $count ->
    [one] Restaurando { $count } item…
   *[other] Restaurando { $count } itens…
}
batch-archiving = { $count ->
    [one] Arquivando { $count } item…
   *[other] Arquivando { $count } itens…
}
batch-unarchiving = { $count ->
    [one] Desarquivando { $count } item…
   *[other] Desarquivando { $count } itens…
}
batch-deleting = { $count ->
    [one] Excluindo { $count } item para sempre…
   *[other] Excluindo { $count } itens para sempre…
}
batch-done-moved = { $count ->
    [one] { $count } item movido
   *[other] { $count } itens movidos
}
batch-done-partial-moved = { $count ->
    [one] { $count } item movido; { $left } já alterados ou feitos
   *[other] { $count } itens movidos; { $left } já alterados ou feitos
}
batch-done-trashed = { $count ->
    [one] Para a lixeira: { $count } item
   *[other] Para a lixeira: { $count } itens
}
batch-done-partial-trashed = { $count ->
    [one] Para a lixeira: { $count } item; { $left } já alterados ou feitos
   *[other] Para a lixeira: { $count } itens; { $left } já alterados ou feitos
}
batch-done-restored = { $count ->
    [one] { $count } item restaurado
   *[other] { $count } itens restaurados
}
batch-done-partial-restored = { $count ->
    [one] { $count } item restaurado; { $left } já alterados ou feitos
   *[other] { $count } itens restaurados; { $left } já alterados ou feitos
}
batch-done-archived = { $count ->
    [one] { $count } item arquivado
   *[other] { $count } itens arquivados
}
batch-done-partial-archived = { $count ->
    [one] { $count } item arquivado; { $left } já alterados ou feitos
   *[other] { $count } itens arquivados; { $left } já alterados ou feitos
}
batch-done-unarchived = { $count ->
    [one] { $count } item desarquivado
   *[other] { $count } itens desarquivados
}
batch-done-partial-unarchived = { $count ->
    [one] { $count } item desarquivado; { $left } já alterados ou feitos
   *[other] { $count } itens desarquivados; { $left } já alterados ou feitos
}
batch-done-deleted = { $count ->
    [one] Excluído para sempre: { $count } item
   *[other] Excluídos para sempre: { $count } itens
}
batch-done-partial-deleted = { $count ->
    [one] Excluído para sempre: { $count } item; { $left } já alterados ou feitos
   *[other] Excluídos para sempre: { $count } itens; { $left } já alterados ou feitos
}

## Manager detail & edit
detail-offline-changes = Você está offline: alterações exigem o servidor
detail-attachments-need-server = Anexos exigem conexão com o servidor
detail-saving-file = Salvando { $name }…
detail-deleting-file = Excluindo { $name }…
detail-uploading-file = Enviando { $name }…
edit-offline-save = Você está offline: salvar exige o servidor
edit-conflict-hint = { $message } · Cancele para carregar a versão mais recente
edit-clone-name = { $name } - cópia
edit-clone-notice-passkey = A passkey não é copiada
edit-clone-notice-both = Anexos e passkey não são copiados
edit-clone-notice-attachments = Anexos não são copiados
edit-title-new-login = Novo login
edit-title-edit-login = Editar login
edit-title-new-note = Nova nota segura
edit-title-edit-note = Editar nota segura
edit-title-new-card = Novo cartão
edit-title-edit-card = Editar cartão
edit-title-new-identity = Nova identidade
edit-title-edit-identity = Editar identidade
edit-title-new-ssh-key = Nova chave SSH
edit-title-edit-ssh-key = Editar chave SSH
edit-title-new-bank-account = Nova conta bancária
edit-title-edit-bank-account = Editar conta bancária
edit-title-new-drivers-license = Nova carteira de motorista
edit-title-edit-drivers-license = Editar carteira de motorista
edit-title-new-passport = Novo passaporte
edit-title-edit-passport = Editar passaporte
edit-title-new-unsupported = Novo item não compatível
edit-title-edit-unsupported = Editar item não compatível

## Manager emergency access toasts
emergency-offline-write = O acesso de emergência não pode ser alterado offline
emergency-role-trusted = Pode recuperar sua conta
emergency-role-granted = Você pode recuperar esta conta
emergency-invite-resent = Convite reenviado
emergency-access-approved = Acesso aprovado
emergency-request-rejected = Pedido rejeitado
emergency-access-requested = Acesso pedido
emergency-left = Você saiu
emergency-contact-removed = Contato removido
emergency-contact-confirmed = Contato confirmado
emergency-changes-saved = Alterações salvas
emergency-invite-sent = Convite enviado
emergency-invite-accepted = Convite aceito. Aguardando o contato confirmar
emergency-master-changed = Senha principal alterada
emergency-vault-unreadable = { $count ->
    [one] { $count } item não pôde ser descriptografado
   *[other] { $count } itens não puderam ser descriptografados
}
emergency-vault-owner-title = Cofre de { $owner }

## Manager history
history-copy-label-old-password = senha antiga
history-password-restored = Senha restaurada · a substituída está no histórico

## Manager new folder
folder-creating-and-moving = { $count ->
    [one] Criando { $name } e movendo { $count } item…
   *[other] Criando { $name } e movendo { $count } itens…
}
folder-moved-to-new = Movido para a nova pasta { $folder }
folder-moved = { $count ->
    [one] { $count } item movido para { $folder }
   *[other] { $count } itens movidos para { $folder }
}
folder-moved-new = { $count ->
    [one] { $count } item movido para a nova pasta { $folder }
   *[other] { $count } itens movidos para a nova pasta { $folder }
}
folder-moved-partial = { $count ->
    [one] { $count } item movido para { $folder }; { $left } já alterados ou feitos
   *[other] { $count } itens movidos para { $folder }; { $left } já alterados ou feitos
}
folder-moved-new-partial = { $count ->
    [one] { $count } item movido para a nova pasta { $folder }; { $left } já alterados ou feitos
   *[other] { $count } itens movidos para a nova pasta { $folder }; { $left } já alterados ou feitos
}
folder-created-move-failed = { $folder } criada, mas não foi possível mover: { $error }
folder-create-failed = Não foi possível criar a pasta: { $error }

## Manager report warnings
report-exposed-unchecked = Não foi possível verificar as senhas em vazamentos conhecidos
report-sites-unchecked = Não foi possível carregar a lista de sites vazados
report-sites-stale = Não foi possível atualizar a lista de sites vazados; usando a de { $date }

## Manager Sends
send-save-or-cancel-first = Salve ou cancele o Send primeiro
send-copy-label-link = link do Send
send-copy-label-text = texto do Send
send-offline-write = Sends não podem ser alterados offline
send-only-text-editable = Aqui só dá para editar Sends de texto
send-save-or-cancel-edit-first = Salve ou cancele a edição primeiro
send-form-already-open = Um formulário de Send já está aberto. Salve ou cancele e execute vaultkeeper send de novo
send-edit-title = Editar Send
send-new-title = Novo Send
send-views-hint = Aberto até agora: { $views }
send-choose-regular-file = Escolha um arquivo comum para compartilhar
send-file-too-large = Sends de arquivo têm limite de 100 MB
send-file-unreadable = Não foi possível ler o arquivo escolhido
send-choose-file-error = Escolha um arquivo para compartilhar
send-created-copied = Send criado · link copiado

## Manager share & trash & sidebar
share-copy-label-link = Link
share-copied-toast = { $shown } foi copiado para a área de transferência
trash-empty-none = Nada excluído: os itens que restam na lixeira são somente leitura
trash-empty-done = { $count ->
    [one] { $count } item excluído para sempre
   *[other] { $count } itens excluídos para sempre
}
sidebar-offline-folders = Pastas não podem ser alteradas offline

## Settings — Backup
settings-backup-unchanged = Nada mudou desde o último backup
settings-backup-saved-both = { $file } e { $attachments } salvos
settings-backup-saved-one = { $file } salvo
settings-backup-left-out = { $saved }. Fora por estarem ilegíveis ou não verificáveis: { $items } itens ou endereços web e { $attachments } anexos
settings-backup-restored = Adicionados: { $items } itens, { $folders } pastas e { $attachments } anexos
# Two sentences of one restore result.
settings-backup-sentences = { $first }. { $second }
settings-backup-already-present = Já no cofre: { $count }
settings-backup-in-trash = Na lixeira: { $count } (restaure por lá)
settings-backup-restore-left-out = De fora: { $items } itens e { $attachments } anexos ilegíveis ou sem correspondência
settings-backup-attachments-missing = O zip dos anexos não foi encontrado ao lado do backup com o nome original
settings-backup-restore-stopped = Processo interrompido: { $reason }; escolha o arquivo de novo para continuar. { $summary }
settings-backup-enter-master = Digite sua senha principal
settings-backup-failed = Falha no backup: { $error }
settings-backup-enter-password = Digite a senha do arquivo
settings-backup-wrong-password = Senha incorreta para este arquivo
settings-backup-password-required = Digite a senha com que este arquivo foi salvo
settings-backup-restore-failed = Não foi possível adicionar os itens: { $error }

## Settings — Browsers
settings-browser-idle-hint = Sem uso há 3 meses
settings-browser-last-used = Último uso: { $time }
settings-browser-never-used = Nunca usado
settings-browser-not-used-since-update = Sem uso desde a atualização
settings-browser-unverifiable = Não pode ser verificado neste sistema: só conecta se navegadores não verificados forem permitidos
settings-browser-safari-note = Ative também o { -app-name } em Safari → Ajustes → Extensões

## Settings — General, Appearance, SSH, CLI, Security
settings-tray-icon-label = Ícone da bandeja
settings-menu-bar-icon-label = Ícone da barra de menus
settings-cli-path-hint = Copie e cole este comando no terminal (sh, Bash ou Zsh). Ele adiciona o Vaultkeeper ao PATH desse shell (no fish, passe a mesma pasta para fish_add_path). Para tê-lo em novos terminais, adicione o comando ao arquivo de inicialização do shell. Execute-o também no shell do agente se for outro. Depois execute vaultkeeper --help.
settings-cli-path-hint-configured = { $file } já põe o vaultkeeper no PATH, então novos terminais desse shell o encontram. Para outro shell, ou o de um agente que não leia esse arquivo, adicione este comando ao arquivo de inicialização dele. Depois execute vaultkeeper --help.
settings-checking = Verificando…
settings-auto-update-linux = Procura uma nova versão todo dia e leva à página dela quando sair
settings-copy-ssh-config = linhas de configuração SSH
settings-copy-socket-path = caminho do socket
settings-copy-cli-command = comando de configuração da CLI
settings-biometric-unlock-to-enroll = Desbloqueie o cofre para ativar { $biometric }
settings-pin-mismatch = Os PINs são diferentes
settings-pin-too-short = Use pelo menos 4 caracteres
settings-pin-too-long = Use no máximo 64 caracteres
settings-pin-saved = PIN salvo
settings-pin-removed = PIN removido
settings-windows-ssh-hint = O OpenSSH do Windows (ssh.exe) usa este pipe sozinho; antes, pare e desative o serviço “OpenSSH Authentication Agent”. O Git para Windows precisa de core.sshCommand = C:/Windows/System32/OpenSSH/ssh.exe, e o WSL precisa de um relay como o npiperelay.
settings-updates-managed = Gerenciado por { $manager } — execute { $command }

## Settings — Shortcuts
settings-hotkey-slot-quick = Quick Panel
settings-hotkey-slot-generator = Gerador de senhas
settings-hotkey-slot-send = Novo Send
settings-hotkey-hyprland-not-bound = Ainda não atribuído. Adicione a linha abaixo à sua configuração do Hyprland.
settings-hotkey-hyprland-lua-hint = Adicione a ~/.config/hypr/bindings.lua e execute hyprctl reload (o Hyprland não tem janela de atalhos para apps):
settings-hotkey-hyprland-global-hint = Adicione à sua configuração do Hyprland e execute hyprctl reload (o Hyprland não tem janela de atalhos para apps):
settings-hotkey-pending = Aguardando você confirmar o atalho na janela do desktop (pode estar atrás de outras janelas).
settings-hotkey-unassigned = Ainda não atribuído pelo seu desktop. Use “Alterar nos ajustes do sistema…”.
settings-hotkey-assigned = Seu desktop usa: { $trigger }
settings-hotkey-manual-sway = Este desktop não registra atalhos globais para apps. Adicione à sua configuração do Sway:
settings-hotkey-manual-hyprland = Este desktop não registra atalhos globais para apps. Adicione à sua configuração do Hyprland:
settings-hotkey-manual-omarchy = Este desktop não registra atalhos globais para apps. Adicione a ~/.config/hypr/bindings.lua:
settings-hotkey-manual-other = Este desktop não registra atalhos globais para apps. Associe `vaultkeeper search` (e `vaultkeeper generator` ou `vaultkeeper send`) a teclas nos ajustes de teclado do seu desktop.
settings-hotkey-copy-lines = linhas de atalhos
settings-hotkey-quick-required = O Quick Panel precisa de um atalho
settings-hotkey-already-used = Já é o atalho de { $slot }

## SSH approval prompt & remembered keys
ssh-remember-ask = Perguntar sempre
ssh-remember-5m = Por 5 minutos
ssh-remember-5m-short = 5 min
ssh-remember-15m = Por 15 minutos
ssh-remember-15m-short = 15 min
ssh-remember-30m = Por 30 minutos
ssh-remember-30m-short = 30 min
ssh-remember-1h = Por 1 hora
ssh-remember-1h-short = 1 hora
ssh-remember-until-lock = Até bloquear
ssh-remember-until-lock-short = até bloquear
ssh-process-pid = { $process } (pid { $pid })
ssh-until-today = até { $time }
ssh-until-tomorrow = até amanhã { $time }
ssh-until-date = até { $date } { $time }
ssh-until-forwarding = { $when } · encaminhamento

## Security key (WebAuthn 2FA)
security-key-label = Chave de segurança
security-key-prompt-windows = Siga o aviso do Windows
security-key-prompt-other = Conecte sua chave de segurança e toque nela, ou aproxime-a do leitor NFC
security-key-prompt-bluetooth = Ligue sua chave Bluetooth e aperte o botão dela. Antes, pareie-a nos ajustes de Bluetooth do sistema.
security-key-enter-pin = Digite o PIN da chave de segurança
security-key-checking-pin = Verificando o PIN…
security-key-no-challenge = O servidor não enviou um desafio utilizável para a chave
security-key-touch = Toque na sua chave de segurança
security-key-choose-key = Há várias chaves conectadas: toque na que deseja usar
security-key-enter-your-pin = Digite o PIN da sua chave de segurança
security-key-wrong-pin-left = PIN incorreto, restam { $left } tentativas
security-key-wrong-pin-retry = PIN incorreto, tente de novo
security-key-unavailable-mac = Chaves de segurança não podem ser usadas neste Mac
security-key-unavailable-pc = Chaves de segurança não podem ser usadas neste PC
security-key-unavailable-computer = Chaves de segurança não podem ser usadas neste computador

## Security / Protection catalog & controller
security-status-updated = Estado da proteção atualizado
security-copy-command = esse comando
security-copy-install-command = o comando de instalação
security-copy-label-details = detalhes da proteção
security-enroll-no-binary = Compilação não encontrada: { $error }
security-enroll-waiting = Aguardando a senha de administrador…
security-enroll-done = Esta compilação está registrada
security-enroll-failed = Não registrada: { $error }
security-group-memory = MEMÓRIA
security-group-stored-secrets = SEGREDOS SALVOS
security-group-isolation = ISOLAMENTO
security-group-session = SESSÃO
security-group-desktop = INTEGRAÇÃO COM O DESKTOP · não conta acima
security-level-active = Ativa
security-level-limited = Limitada
security-level-off = Desligada
security-level-missing = Ausente
security-action-enroll = Registrar…
security-action-install = Instalar…
security-accessible-row = { $title }, { $level }. { $detail }
security-summary-all-one = 1 proteção ativa
security-summary-all = Todas as { $total } proteções ativas
security-summary-some = { $total ->
    [one] { $active } de { $total } proteção ativa
   *[other] { $active } de { $total } proteções ativas
}
security-summary-limited = · { $count } limitadas
security-summary-off = · { $count } desligadas
security-summary-missing = · { $count } ausentes
security-section-attention = REQUER ATENÇÃO

## Protection catalog rows
prot-key-memory-title = Chaves de criptografia na memória
prot-key-memory-protects = Mantém as chaves do cofre longe de outros programas, do swap e de despejos de falhas enquanto ele está desbloqueado.
prot-key-memory-none = Não foi possível obter memória protegida.
prot-key-memory-memfd = As chaves ficam em memória que nem as ferramentas do kernel conseguem ler.
prot-key-memory-keyctl = As chaves ficam no chaveiro do kernel: a salvo do swap, mas menos isoladas que na memória secreta.
prot-key-memory-mlock = As chaves ficam fixas na memória normal: só a salvo do swap.

prot-memory-read-title = Leitura da memória por outros programas
prot-memory-read-protects = Impede que outros programas da sua conta leiam a memória do Vaultkeeper ou anexem um depurador.
prot-memory-read-active = O Vaultkeeper está fechado a depuradores e despejos de memória.
prot-not-in-effect = Sem efeito:
prot-not-available = Indisponível:

prot-bpf-title = Proteção contra outros programas
prot-bpf-protects = Impede que programas que você executa, mesmo na sua conta, leiam os arquivos do Vaultkeeper, falem com os sockets ou leiam a memória dele.
prot-bpf-active = Ligada. Só esta compilação do Vaultkeeper pode abrir a pasta, usar os sockets ou se anexar a ele.
prot-bpf-not-installed = Desligada. É opcional e exige uma única instalação como administrador.
prot-bpf-not-enrolled = Instalada, mas esta compilação do Vaultkeeper ainda não está registrada, como após uma atualização.
prot-bpf-not-registered = Instalada, mas suas pastas ainda não estão protegidas: o Vaultkeeper as registra ao iniciar.

prot-secret-files-title = Dados de login no disco
prot-secret-files-protects = Mantém os tokens de login ilegíveis se alguém copiar seus arquivos ou seu disco.
prot-secret-files-tpm = Criptografados, e a chave está presa ao chip de segurança (TPM) deste computador.
prot-secret-files-host = Criptografados, com a chave ligada a esta instalação do sistema, não a um chip de segurança. Uma cópia do disco inteiro ainda contém a chave.
prot-secret-files-unknown = Criptografados e ligados a este computador, mas não foi possível ler o tipo de chave.
prot-secret-files-unreachable = O serviço de credenciais do sistema (systemd-creds) reiniciou; o Vaultkeeper voltará a acessá-lo quando também reiniciar.
prot-secret-files-unreachable-manual = O serviço de credenciais do sistema (systemd-creds) reiniciou; o Vaultkeeper voltará a acessá-lo quando você o reiniciar.
prot-secret-files-failing = No momento, os tokens de login não podem ser lidos nem salvos.
prot-secret-files-no-creds = Criptografados, mas não ligados a este computador: systemd-creds não pode ser usado.

prot-sandbox-title = Sandbox do app
prot-sandbox-protects = Limita os arquivos e programas que o próprio Vaultkeeper pode acessar, para que uma falha nele não alcance suas chaves SSH ou o perfil do navegador.
prot-sandbox-full = Ligado. O Vaultkeeper só acessa os próprios arquivos e o sistema.
prot-sandbox-partial = Ligado, mas este kernel aplica só parte das regras (Landlock ABI { $abi }).
prot-sandbox-not-requested = Desligado. É opcional por enquanto porque também impede abrir arquivos fora das pastas do Vaultkeeper.
prot-sandbox-no-landlock = Você pediu, mas este kernel não tem Landlock.
prot-sandbox-failed-prefix = Você pediu, mas não foi possível aplicar:

prot-kernel-title = Quem está se conectando
prot-kernel-protects = Verifica qual programa está do outro lado de cada conexão (navegador, linha de comando, SSH), para que nada se passe por parte do Vaultkeeper.
prot-kernel-none = Este kernel não consegue identificar os programas que se conectam.
prot-kernel-peer-pidfd = Os programas são identificados por uma verificação mais antiga (kernel anterior ao 6.13).
prot-kernel-pidfd-get-info = Cada programa que se conecta é identificado direto pelo kernel.

prot-runtime-dir-title = Pasta privada para conexões
prot-runtime-dir-protects = Mantém as conexões internas do Vaultkeeper em uma pasta que só sua conta pode abrir, apagada ao sair.
prot-runtime-dir-active = Usando a pasta privada da sua sessão.
prot-runtime-dir-off = Nenhuma pasta privada de sessão.

prot-wayland-title = Isolamento de tela e teclado
prot-wayland-protects = Outros apps não podem gravar o que você digita nem ler as janelas do Vaultkeeper, o que o antigo sistema X11 permitia.
prot-wayland-active = Rodando em uma sessão Wayland.
prot-wayland-off = Não é uma sessão Wayland.

prot-clipboard-title = Senhas copiadas
prot-clipboard-protects = Mantém as senhas copiadas fora do histórico da área de transferência e as limpa após o tempo definido.
prot-clipboard-off = Não é possível copiar.
prot-clipboard-secret = As cópias são marcadas como secretas, e os gerenciadores de área de transferência as ignoram.
prot-clipboard-portal = As cópias passam pela permissão de área de transferência do desktop.
prot-clipboard-plain = As cópias usam a área de transferência normal: um app de histórico pode gravá-las. Ainda assim são limpas no tempo certo.

prot-lock-sleep-title = Bloqueio junto com o computador
prot-lock-sleep-protects = Bloqueia o cofre quando o computador suspende, desliga ou bloqueia a tela, para que nunca fique aberto.
prot-lock-sleep-off = O Vaultkeeper não recebe sinais de bloqueio nem de suspensão. O timer “Bloquear após” continua funcionando.
prot-lock-sleep-screensaver = O Vaultkeeper só percebe o bloqueio de tela, não a suspensão nem o desligamento.
prot-lock-sleep-logind = O Vaultkeeper percebe suspensão, desligamento e bloqueio de tela.

prot-tray-title = Ícone da bandeja
prot-tray-protects = Acesso rápido pelo painel.
prot-tray-active = Visível na bandeja do painel.
prot-tray-off = Este desktop não tem bandeja. Use o atalho ou o lançador de apps.

prot-portal-title = Portal do desktop
prot-portal-protects = Abre links e janelas de arquivos e registra atalhos pelo desktop.
prot-portal-active = Conectado.
prot-portal-off = Parado: links, atalhos e janelas de arquivos podem não funcionar.

prot-notifications-title = Notificações
prot-notifications-protects = Avisa quando o Vaultkeeper recusa um pedido.
prot-notifications-active = Mostradas como notificações do desktop.
prot-notifications-off = Sem serviço de notificações: as recusas só aparecem na janela e no log.

prot-hotkey-title = Atalhos globais
prot-hotkey-protects = Abre o Vaultkeeper de qualquer app.
prot-hotkey-compositor = Definidos por você na configuração do compositor (veja Atalhos acima).
prot-hotkey-portal = Registrados no desktop.

prot-unknown-active = Em uso.

## Protection catalog remedies
remedy-title-enable = Como ligar
remedy-title-fix = Como corrigir
remedy-title-nothing = Nada a fazer
remedy-title-tray = Como ter um ícone na bandeja
remedy-title-sandbox = Ligar o sandbox
remedy-title-kernel = Atualizar o kernel
remedy-title-tpm = Prender a um chip de segurança

remedy-bpf-enroll-1 = Clique em Registrar… e digite a senha de administrador.
remedy-bpf-enroll-2 = Ou execute em um terminal: vaultkeeper security enroll
remedy-bpf-install-1 = Copie o comando e execute-o em um terminal; ele pede sua senha.
remedy-bpf-install-2 = Reinicie o Vaultkeeper.
remedy-bpf-install-note = Exige Linux 6.12 ou mais novo com bpf na lista LSM do kernel.
remedy-bpf-not-registered = Reinicie o Vaultkeeper. Se continuar assim, o log diz por que o registro falhou.
remedy-run-in-terminal = Execute em um terminal: { $command }
remedy-restart = Reinicie o Vaultkeeper.
remedy-memory-read = Feche o depurador ou programa citado acima e reinicie o Vaultkeeper.
remedy-runtime-dir = Entre pela sua tela de login normal ou defina XDG_RUNTIME_DIR=/run/user/$(id -u) antes de iniciar o Vaultkeeper.
remedy-lock-sleep-screensaver = Nada a fazer neste desktop; “Bloquear após” cobre a suspensão.
remedy-lock-sleep-1 = No Sway ou Hyprland, faça a ferramenta de ociosidade bloquear pelo sistema: loginctl lock-session
remedy-lock-sleep-2 = Veja “Lock on Linux” no guia (em inglês).
remedy-clipboard = Use um desktop cuja área de transferência reconheça segredos (KDE, Sway, Hyprland) ou, no GNOME, aceite a permissão da área de transferência na próxima cópia.
remedy-portal-1 = Instale xdg-desktop-portal e o backend do seu desktop (-gnome, -kde, -hyprland ou -wlr).
remedy-portal-2 = Saia da sessão e entre de novo.
remedy-notifications-omarchy = Reinicie o shell do Omarchy, que hospeda o serviço de notificações.
remedy-notifications-other = Execute um serviço de notificações (mako ou dunst no Sway e Hyprland).
remedy-sandbox-1 = Crie o arquivo ~/.config/environment.d/vaultkeeper.conf com uma linha: VAULTKEEPER_LANDLOCK=1
remedy-sandbox-2 = Saia da sessão e entre de novo.
remedy-sandbox-3 = Abra esta lista de novo: Sandbox do app deve mostrar Ativa.
remedy-sandbox-note-1 = Para testar uma vez antes, feche o Vaultkeeper e execute: VAULTKEEPER_LANDLOCK=1 vaultkeeper
remedy-sandbox-note-2 = Com o sandbox ligado, anexe arquivos de ~/.cache ou das pastas do Vaultkeeper.
remedy-sandbox-note-3 = No Sway, adicione também “export VAULTKEEPER_LANDLOCK=1” a ~/.profile.
remedy-sandbox-partial = Atualize para um kernel mais novo para ter o sandbox completo. Nada mais a fazer: as regras que este kernel conhece são aplicadas.
remedy-sandbox-no-landlock-1 = Verifique: cat /sys/kernel/security/lsm (a lista deve conter “landlock”)
remedy-sandbox-no-landlock-2 = Se faltar, adicione lsm=landlock,<a lista atual> à linha de comando do kernel ou use o kernel padrão da sua distribuição.
remedy-sandbox-no-landlock-3 = Reinicie o computador.
remedy-sandbox-failed = Nada a mudar no sistema. Reinicie o Vaultkeeper; se repetir, envie o log.
remedy-sandbox-failed-why = Nada a mudar no sistema. Reinicie o Vaultkeeper; se repetir, envie o log. { $why }
remedy-creds-unreachable = O Vaultkeeper reinicia sozinho alguns minutos depois que você bloqueia o cofre e fecha as janelas; ou feche-o e abra de novo.
remedy-creds-unreachable-manual = Feche o Vaultkeeper e abra de novo.
remedy-tpm-1 = Verifique se há um chip: systemd-creds has-tpm2
remedy-tpm-2 = Se disser que o firmware tem um, mas está desligado, ative “TPM 2.0” (também chamado fTPM ou PTT) na configuração UEFI. Em uma máquina virtual, adicione um TPM virtual.
remedy-tpm-3 = Reinicie o Vaultkeeper: ele só procura o chip ao iniciar. Os dados já no disco mantêm a chave antiga até serem salvos de novo; saia e entre na conta para prendê-los agora.
remedy-tpm-note = Sem chip: nada a fazer. Seus dados continuam criptografados; a criptografia do disco inteiro cobre o que um chip traria.
remedy-key-memory = A memória secreta não está disponível neste kernel. Remova secretmem.enable=0 da linha de comando do kernel, ou use um kernel compilado com CONFIG_SECRETMEM, e reinicie.
remedy-key-memory-omarchy = A memória secreta não está disponível neste kernel. Remova secretmem.enable=0 da linha de comando do kernel, ou use um kernel compilado com CONFIG_SECRETMEM, e reinicie. No Omarchy: edite KERNEL_CMDLINE em /etc/default/limine e execute sudo omarchy-refresh-limine.
remedy-kernel-omarchy = Atualize para o kernel 6.13 ou mais novo: inicie linux-omarchy, linux ou linux-lts com sudo omarchy kernel set linux-omarchy
remedy-kernel-distro = Atualize para o kernel 6.13 ou mais novo: inicie o kernel padrão da distribuição.
remedy-kernel-other = Atualize para o kernel 6.13 ou mais novo.

## Daemon & OS user-facing copy
daemon-hotkey-waiting = aguardando você confirmar os atalhos na janela do desktop
daemon-hotkey-quick-panel = Abrir o Quick Panel do Vaultkeeper
daemon-hotkey-generator = Abrir o gerador de senhas do Vaultkeeper
daemon-hotkey-new-send = Criar um Send do Vaultkeeper
daemon-ssh-purpose-git = assinatura de commit do git
daemon-ssh-purpose-file = assinatura de arquivo
daemon-ssh-purpose-generic = assinatura
daemon-ssh-purpose-forwarded = { $signing } por encaminhamento do agente
daemon-ssh-purpose-agent-forwarding = encaminhamento do agente
daemon-ssh-start-failed = O agente SSH não pôde iniciar: { $error }
daemon-browser-start-failed = A integração com navegadores não pôde iniciar: { $error }
daemon-safari-socket-taken = Outro programa pode estar interferindo na conexão com o Safari. Se este aviso aparecer de novo, desative o Safari nas configurações de navegadores.
daemon-browser-unverified = um navegador não verificado
daemon-browser-reason-fill-card = preencher um cartão em { $browser }
daemon-browser-reason-passkey = usar uma passkey em { $browser }
daemon-browser-reason-fill-login = preencher um login em { $browser }
daemon-browser-save-locked = o cofre está bloqueado
daemon-browser-save-logged-out = você não entrou na conta
daemon-browser-save-read-only = o item é somente leitura
daemon-browser-save-rejected = o servidor não aceitou a alteração

os-biometrics-invalidated-windows = O Windows Hello foi redefinido desde a ativação · desbloqueie com sua senha principal e ative de novo
os-biometrics-invalidated-other = as digitais mudaram desde a ativação · desbloqueie com sua senha principal e ative de novo
os-biometrics-not-set-up-windows = O Windows Hello não está configurado. Abra Configurações > Contas > Opções de entrada, crie um PIN (Windows Hello) e tente de novo.
os-biometrics-not-set-up-other = O Touch ID não está configurado. Adicione uma digital em Ajustes do Sistema e tente de novo.
os-biometrics-unlock-reason = desbloquear seu cofre
os-settings-not-read = Ajustes não lidos: { $error }
os-settings-not-saved = Ajustes não salvos: { $error }
os-startup-cannot-start = O Vaultkeeper não pode iniciar
os-startup-refusal-windows = A pasta de dados do Vaultkeeper não é segura, então o Vaultkeeper não vai iniciar.

    { $refusal }

    Remova a entrada das permissões ou restaure a pasta de um backup confiável e inicie o Vaultkeeper de novo.

os-startup-refusal-linux = A pasta de dados do Vaultkeeper não é segura, então o Vaultkeeper não vai iniciar.

    { $refusal }
    Remova o link ou corrija o dono da pasta, ou restaure-a de um backup confiável, e inicie o Vaultkeeper de novo.

os-tray-way-omarchy = reinicie o shell do Omarchy, que hospeda a bandeja
os-tray-way-ubuntu = ative a extensão Ubuntu AppIndicators em Extensões
os-tray-way-fedora = instale gnome-shell-extension-appindicator e ative-a em Extensões
os-tray-way-gnome = instale e ative a extensão AppIndicator
os-tray-way-kde = adicione o widget Área de notificação ao painel do Plasma; a bandeja já vem incluída
os-tray-way-sway = adicione um módulo de bandeja à sua barra (`tray` no Waybar ou `tray_output` no swaybar)
os-tray-way-hyprland = adicione um módulo de bandeja à sua barra (`tray` no Waybar ou a bandeja do seu shell)
os-tray-way-other = execute um host StatusNotifierItem (um módulo de bandeja do painel ou a extensão AppIndicator no GNOME)

os-security-key-timeout = Nenhuma chave de segurança registrada respondeu a tempo
os-security-key-not-registered = Esta chave de segurança não está registrada nesta conta
os-security-key-failed = Não foi possível usar a chave de segurança
os-security-key-no-pin = Esta chave não consegue verificar um PIN, e o servidor exige isso
os-security-key-short-answer = A chave de segurança enviou uma resposta incompleta
os-security-key-connection-lost = A conexão com a chave de segurança foi perdida
os-security-key-challenge-too-large = O desafio da chave de segurança é grande demais
os-security-key-cred-id-too-large = Um id de credencial é grande demais
os-security-key-no-answer = A chave de segurança não deu resposta
os-security-key-no-key-named = A chave de segurança não informou a chave dela
os-security-key-ble-off = O Bluetooth está desligado: ligue-o para usar uma chave Bluetooth
os-security-key-ble-no-paired = Nenhuma chave Bluetooth pareada: pareie-a antes nos ajustes de Bluetooth do sistema
os-security-key-ble-no-fido = A chave Bluetooth não oferece um serviço FIDO utilizável
os-security-key-ble-no-fido-service = A chave Bluetooth não oferece serviço FIDO
os-security-key-ble-bluetooth-unauth = O Bluetooth não pode ser usado neste computador
os-security-key-ble-bluetooth-mac-unauth = Permita que o Vaultkeeper use Bluetooth em Ajustes do Sistema, Privacidade e Segurança, Bluetooth
os-security-key-ble-lost = A conexão com a chave Bluetooth foi perdida
os-security-key-ble-no-answer = A chave Bluetooth não respondeu

## Record fields & bank account types
record-field-bank-name = Banco
record-field-name-on-account = Titular
record-field-account-type = Tipo de conta
record-field-account-number = N.º da conta
record-field-routing-number = Código do banco
record-field-branch-number = Agência
record-field-pin = PIN
record-field-swift-code = Código SWIFT
record-field-iban = IBAN
record-field-bank-contact-phone = Telefone do banco
record-field-date-of-birth = Nascimento
record-field-issuing-country = País emissor
record-field-issuing-state = Estado emissor
record-field-issuing-authority = Órgão emissor
record-field-issue-date = Emissão
record-field-expiration-date = Validade
record-field-license-class = Categoria
record-field-given-name = Nome
record-field-surname = Sobrenome
record-field-sex = Sexo
record-field-birth-place = Local de nasc.
record-field-nationality = Nacionalidade
record-field-passport-type = Tipo de passaporte
record-field-national-id = N.º de identidade
record-account-type-checking = Corrente
record-account-type-savings = Poupança
record-account-type-cd = CDB
record-account-type-loc = Linha de crédito
record-account-type-investment = Investimento / corretora
record-account-type-money-market = Mercado monetário
record-account-type-other = Outra

## Backup, login with device and emergency access problems
error-backup-already-running = Já há um backup ou uma restauração em andamento
error-backup-no-password = Defina antes uma senha do backup em Ajustes
error-backup-empty-password = A senha do backup não pode ficar vazia
error-backup-unreadable-password = A senha do backup salva não pode mais ser lida (a chave da conta mudou); defina-a de novo em Ajustes
error-backup-folder-unavailable = A pasta de backup { $detail } não está disponível
error-backup-read-back-differs = O backup gravado não ficou igual ao ser relido
error-backup-not-password-protected = Esta não é uma exportação protegida por senha
error-backup-not-afile = Escolha um arquivo
error-backup-not-an-export = Este arquivo não é um backup do Bitwarden nem do { -app-name }, um banco de dados do KeePass nem uma exportação CSV
error-backup-too-large = Este arquivo é grande demais
error-backup-own-zip = Este zip não é uma exportação do Bitwarden. Para um backup do { -app-name }, escolha o arquivo .json: o zip dos anexos é procurado ao lado
error-backup-unreadable-file = O { -app-name } não consegue ler este arquivo. Com o sandbox ligado (Linux), escolha um arquivo da pasta de backup
error-backup-other-key = Esta conta não pode abrir esta exportação criptografada: ela foi feita por outra conta ou organização, ou antes de a chave desta conta mudar. Exporte de novo com proteção por senha
error-backup-zip-compression = O zip usa uma compressão que o { -app-name } não consegue ler; use o zip como o Bitwarden ou o { -app-name } o gravou
error-backup-zip-unreadable = O zip não pode ser lido: { $detail }
error-backup-csv-columns = O { -app-name } não reconhece as colunas deste arquivo CSV. A primeira linha deve nomeá-las, com pelo menos password e name, username ou url
error-backup-csv-quote = A linha { $row } deste arquivo CSV tem uma aspa que nunca é fechada
error-backup-keepass-version = Só é possível importar bancos de dados do KeePass 2 (.kdbx, versão 3 ou 4); salve-o antes nesse formato
error-backup-keepass-unreadable = Este banco de dados do KeePass está danificado ou usa um recurso que o { -app-name } não conhece
error-backup-keepass-kdf = Desbloquear este banco de dados do KeePass exige tempo ou memória demais. Reduza no KeePass as configurações de derivação da chave e salve-o de novo
error-restore-stop-locked = o cofre foi bloqueado
error-restore-stop-offline = o servidor não respondeu
error-restore-stop-session-ended = o servidor encerrou a sessão
error-restore-stop-rate-limited = o servidor está recusando mais pedidos por enquanto
error-device-login-unknown-device = O servidor não aceitou um pedido de login deste dispositivo. Ele só aceita de um que já tenha entrado nesta conta: entre uma vez com sua senha principal e confira o email
error-device-login-denied = O pedido de login foi negado ou expirou. Inicie outro
error-device-login-expired = O pedido de login expirou. Inicie outro
error-device-login-old-approver = O pedido foi aprovado por um app antigo demais para este login. Aprove em um app do Bitwarden atualizado ou no cofre web
error-device-login-unconfirmed = Este dispositivo entrou por meio de outro dispositivo; as alterações esperam até a chave do cofre ser confirmada. Bloqueie o cofre e desbloqueie com sua senha mestra
error-device-login-key-mismatch = A chave do cofre recebida ao entrar com dispositivo não é a que sua senha mestra abre. O servidor pode ter respondido ao pedido por conta própria, ou as chaves da conta mudaram desde então. Saia e entre com sua senha mestra
error-device-login-wrong-key = A chave aprovada não abre nenhum item do servidor, por isso o login foi recusado. Entre com sua senha mestra
error-emergency-no-private-key = Esta conta não tem par de chaves de criptografia, então não pode usar o acesso de emergência
error-emergency-key-changed = A chave do contato não é a que você comparou. Nada foi enviado; abra o contato de novo
error-emergency-not-approved = A recuperação ainda não foi aprovada
error-emergency-view-only = Este contato só pode ver o cofre, não assumi-lo
error-emergency-takeover-only = Este contato só pode assumir a conta, não ver o cofre
error-emergency-no-key-from-server = O servidor não enviou a chave do cofre
error-emergency-unreadable-public-key = O servidor enviou uma chave pública ilegível
error-emergency-no-email-from-server = O servidor não enviou o email da conta

## Auto-type and system errors
autotype-layout-missing = faltam caracteres no layout de teclado ativo; troque-o ou copie
autotype-layout-switch = troque o teclado para { $layout } para digitar este login, ou copie-o
autotype-layout-unknown = nem todo layout de teclado tem todos os caracteres; copie em vez disso
autotype-layout-per-window = com layouts por janela, todos precisam ter todos os caracteres; copie
autotype-locked-modifier = um modificador travado como o Caps Lock mudaria o texto; desligue-o
autotype-layout-unchecked = não é possível verificar o layout do teclado; copie em vez disso ({ $reason })
autotype-unavailable = Autodigitação indisponível: { $reason }
autotype-stopped = Autodigitação interrompida: { $reason }
autotype-dialog-dismissed = Autodigitação interrompida: a janela de permissão do teclado foi dispensada
autotype-already-running = A autodigitação já está em andamento
autotype-untypable = Autodigitação interrompida: o texto tem um caractere que não pode ser digitado
autotype-cannot-start = Autodigitação interrompida: não é possível começar a digitar
autotype-main-thread = A autodigitação deve iniciar na thread principal
autotype-no-key-events = Não é possível criar eventos de tecla
autotype-app-quit = Autodigitação interrompida: { $app } foi fechado
autotype-stopped-no-key-events = Autodigitação interrompida: não é possível criar eventos de tecla
os-private-key-unusable = Chave privada inutilizável: { $error }
os-not-web-address = Não é um endereço web: { $text }
os-link-scheme = Só links http e https são abertos: { $scheme }
os-link-not-opened = Não foi possível abrir o link: { $error }
os-not-shortcut = Não é um atalho: { $error }
os-link-portal-refused = O portal não aceita este link: { $error }
os-paired-browsers-not-saved = Não foi possível atualizar os navegadores pareados
copy-abandoned = a cópia foi abandonada
os-security-key-no-host = O endereço do servidor não tem host
os-security-key-other-site = O servidor pediu que a chave entrasse em outro site, não em { $host }
os-security-key-foreign-appid = O servidor enviou um AppID de chave de segurança que não pertence a { $host }
hook-unavailable = Indisponível: { $what }
hook-cancelled = cancelado
autotype-not-activated = Autodigitação interrompida: { $app } não veio para a frente
autotype-front-changed = Autodigitação interrompida: outro app veio para a frente
autotype-modifiers-held = Autodigitação interrompida: havia teclas modificadoras pressionadas
os-link-no-portal = sem portal: abra { $url } você mesmo

## Why auto-type could not type; shown inside autotype-stopped and autotype-unavailable
autotype-why-portal-runtime = não é possível iniciar o ambiente do portal ({ $error })
autotype-why-no-portal = sem portal RemoteDesktop ({ $error })
autotype-why-portal-silent = o portal RemoteDesktop não respondeu a tempo
autotype-why-portal-no-keyboard = o portal RemoteDesktop não oferece teclado
autotype-why-not-granted = a permissão do teclado não foi concedida ({ $error })
autotype-why-no-keyboard-access = a sessão começou sem acesso ao teclado
autotype-why-keysym = um keysym está fora do intervalo
autotype-why-no-answer = { $what } não respondeu a tempo
autotype-why-call-failed = { $what } falhou ({ $error })
autotype-why-no-wayland = sem conexão Wayland para digitar ({ $error })
autotype-why-registry = o registro do Wayland falhou ({ $error })
autotype-why-no-seat = o compositor não oferece nenhum seat
autotype-why-keyboard-refused = o compositor recusou o teclado virtual ({ $error })
autotype-why-compositor-silent = o compositor não respondeu a tempo
autotype-why-keymap-large = o mapa de teclas é grande demais
autotype-why-connection-broke = a conexão com o compositor caiu ({ $error })
autotype-why-keymap-share = não é possível compartilhar o mapa de teclas ({ $what }: { $error })
autotype-why-no-virtual-keyboard = o compositor não tem teclado virtual (zwp_virtual_keyboard_v1 é oferecido pelos baseados em wlroots, como Sway e Hyprland)
autotype-why-both = { $first }; { $second }
autotype-why-thread = a thread de digitação terminou de forma inesperada
autotype-why-no-data-dir = sem pasta de dados ({ $error })

## Record field names inside "… copied"
copy-label-record-bank-name = banco
copy-label-record-name-on-account = titular da conta
copy-label-record-account-type = tipo de conta
copy-label-record-account-number = número da conta
copy-label-record-routing-number = código do banco
copy-label-record-branch-number = agência
copy-label-record-pin = PIN
copy-label-record-swift-code = código SWIFT
copy-label-record-iban = IBAN
copy-label-record-bank-contact-phone = telefone do banco
copy-label-record-first-name = nome
copy-label-record-middle-name = nome do meio
copy-label-record-last-name = sobrenome
copy-label-record-license-number = número da carteira
copy-label-record-date-of-birth = data de nascimento
copy-label-record-issuing-country = país emissor
copy-label-record-issuing-state = estado emissor
copy-label-record-issuing-authority = órgão emissor
copy-label-record-issue-date = data de emissão
copy-label-record-expiration-date = data de validade
copy-label-record-license-class = categoria da carteira
copy-label-record-given-name = nome
copy-label-record-surname = sobrenome
copy-label-record-sex = sexo
copy-label-record-birth-place = local de nascimento
copy-label-record-nationality = nacionalidade
copy-label-record-passport-number = número do passaporte
copy-label-record-passport-type = tipo de passaporte
copy-label-record-national-id = número de identidade

## Dates. The month is the form used next to a day; { $year } and { $day } are plain digits
date-month-1 = jan.
date-month-2 = fev.
date-month-3 = mar.
date-month-4 = abr.
date-month-5 = mai.
date-month-6 = jun.
date-month-7 = jul.
date-month-8 = ago.
date-month-9 = set.
date-month-10 = out.
date-month-11 = nov.
date-month-12 = dez.
date-day-month = { $day } de { $month }
date-day-month-year = { $day } de { $month } de { $year }
date-with-time = { $date }, { $time }

## Notices from the daemon about browsers
daemon-browser-file-restored = O arquivo de conexão do { $browser } foi alterado e restaurado
daemon-browser-save-failed = Não foi possível salvar o login: { $error }
daemon-browser-never-save-failed = Não foi possível lembrar esta escolha

## Refused PINs, generator options and TOTP keys
error-invalid-pin = PIN incorreto (restam { $left } tentativas)
error-gen-length = O tamanho da senha deve ficar entre 5 e 128
error-gen-minimums = Os mínimos devem ficar entre 0 e 9
error-gen-no-set = Ative pelo menos um tipo de caractere
error-gen-too-short = Os mínimos somam mais que o tamanho da senha
error-gen-words = Uma frase secreta precisa de 3 a 20 palavras
error-gen-totp-uri = A chave do autenticador deve ser uma chave simples ou um endereço otpauth://totp
error-gen-totp-no-secret = O endereço otpauth não tem segredo
error-gen-totp-algorithm = A chave do autenticador usa um algoritmo não aceito
error-gen-totp-digits = O código do autenticador deve ter de 1 a 10 dígitos
error-gen-totp-period = O período do autenticador deve ser um número positivo de segundos
error-gen-totp-empty = A chave do autenticador está vazia
error-gen-totp-base32 = A chave do autenticador tem caracteres inválidos

## Names used when the system gives none
name-previous-window = a janela anterior
name-ssh-key = chave SSH
name-unknown-process = um processo desconhecido
name-some-app = O app
autotype-windows-blocked = O Windows bloqueou as teclas; o app pode estar rodando como administrador
autotype-needs-wayland = A autodigitação exige uma sessão Wayland; não funciona no X11

## Security key PIN errors
os-security-key-pin-blocked = O PIN da chave está bloqueado: redefina a chave para voltar a usá-la
os-security-key-pin-replug = PINs errados demais: desconecte a chave e conecte de novo
os-security-key-fingerprint-blocked = A digital está bloqueada nesta chave: use o PIN dela
os-security-key-pin-short = Este PIN é curto demais
os-security-key-pin-long = Este PIN é longo demais
os-security-key-pin-refused = A chave de segurança recusou o PIN
os-open-link-failed = Não foi possível abrir o link ({ $error })

## Why a protection is not in effect; the English text is what the probe reports
prot-why-creds-stopped = systemd-creds parou de funcionar desde que o Vaultkeeper iniciou: { $a }
prot-why-creds-not-installed = systemd-creds não está instalado
prot-why-creds-version-failed = systemd-creds --version falhou: { $a }
prot-why-creds-too-old = systemd { $a } é antigo demais para systemd-creds --user (exige { $b })
prot-why-creds-encrypt = systemd-creds não consegue criptografar: { $a }
prot-why-creds-decrypt = systemd-creds não consegue descriptografar: { $a }
prot-why-creds-round-trip = a ida e volta pelo systemd-creds retornou dados diferentes
prot-why-creds-null-key = systemd-creds usou a chave nula, que não protege nada
prot-why-creds-timeout = systemd-creds não terminou a tempo
prot-why-creds-signal = systemd-creds falhou (encerrado por um sinal)
prot-why-creds-exit-status = systemd-creds falhou (código de saída { $a })
prot-why-bpf-no-lsm = falta bpf na lista LSM do kernel ({ $a })
prot-why-bpf-stopped = o serviço vaultkeeper-bpf está parado
prot-why-bpf-abi = o auxiliar instalado usa ABI { $a }, e esta compilação, { $b }; execute a atualização dele
prot-why-bpf-self-test = o autoteste falhou: { $a }
prot-why-bpf-not-tested = sem autoteste desde que o Vaultkeeper iniciou; reinicie-o
prot-why-bpf-status-file = arquivo de estado ilegível: { $a }
prot-why-bpf-measure = não é possível medir esta compilação: { $a }
prot-why-bpf-cat-timeout = cat não terminou em um segundo
prot-why-dumpable = o processo permite despejos de memória
prot-why-traced = o processo { $a } está rastreando o Vaultkeeper
prot-why-unknown-paths = a pasta pessoal ou o caminho do binário vaultkeeper é desconhecido
prot-why-not-applied = não aplicado ao iniciar
prot-why-apply-failed = falha ao aplicar: { $a }
prot-why-no-portal-clipboard = o app não forneceu a área de transferência do portal
prot-why-no-runtime-dir = XDG_RUNTIME_DIR não está definido
prot-why-no-wayland-display = WAYLAND_DISPLAY não está definido
prot-why-cannot-connect = não é possível conectar a { $a }: { $b }
prot-why-wrong-owner = { $a } pertence ao uid { $b }, não a { $c }
prot-why-wrong-mode = { $a } tem modo { $b }, não 700
prot-why-not-tmpfs = { $a } não está em tmpfs
prot-why-not-directory = { $a } não é uma pasta

## Names inside "Copied …"
copy-label-name = nome
copy-label-company = empresa
copy-label-address = endereço
copy-label-ssn = CPF
copy-label-cardholder = nome do titular
copy-label-brand = bandeira
copy-label-expires = data de validade
copy-label-fingerprint = impressão digital

## SSH agent and keys
daemon-ssh-already-running = outro agente SSH já atende { $path }
daemon-ssh-not-a-socket = { $path } existe e não é um socket
daemon-ssh-cannot-prepare = não é possível preparar { $path }: { $error }
daemon-ssh-pipe-service = O OpenSSH Authentication Agent do Windows já está rodando e ocupa o pipe do agente SSH. Para usar o agente do { -app-name }, execute no PowerShell como administrador: { $commands } — e ligue o agente SSH de novo.
daemon-ssh-pipe-other = Outro programa já atende o pipe do agente SSH do Windows ({ $pipe }). Feche-o e ligue o agente SSH de novo.
os-ssh-key-not-generated = Não foi possível gerar a chave SSH: { $error }
ssh-import-not-a-key = a entrada não é uma chave privada
ssh-import-format = formato de chave não aceito: { $format }
ssh-import-algorithm = algoritmo de chave não aceito: { $algorithm }
ssh-import-passphrase = a chave está criptografada e exige uma frase secreta
ssh-import-wrong-passphrase = frase secreta incorreta
ssh-import-encrypted-pem = chaves PEM e PKCS#8 criptografadas não são aceitas; remova antes a frase secreta, por exemplo com { $command }
ssh-import-malformed = chave privada { $kind } danificada ou não aceita

## Biometrics and autostart
os-biometrics-account-changed = a conta ativa mudou
os-biometrics-bad-account = id de conta inesperado { $id }
os-biometrics-no-data = esta conta ainda não tem dados locais; entre primeiro
os-biometrics-not-removed = Não foi possível remover { $biometric }: { $error }
os-autostart-failed = Não foi possível alterar o início automático: { $error }

## Reasons and fixes from the probes and the system
why-bpf-cat-failed = cat falhou por outro motivo: { $a }
why-cannot-write = não é possível gravar { $a }: { $b }
why-bpf-cat-not-run = não é possível executar /bin/cat: { $a }
why-traced-at-start = o processo { $a } está rastreando o Vaultkeeper e poderia ler a memória dele; feche esse programa ou depurador e inicie o Vaultkeeper de novo
why-memory-unconfirmed = O Vaultkeeper não conseguiu confirmar que outros programas não podem ler a memória dele: { $a }
fix-kernel-omarchy = inicie linux-omarchy, linux ou linux-lts (6.13 ou mais novo): sudo omarchy kernel set linux-omarchy
fix-kernel-stock = inicie o kernel padrão da distribuição (6.13 ou mais novo)
fix-kernel = inicie um kernel 6.13 ou mais novo
fix-runtime-dir = entre por um gerenciador de sessão (logind) ou execute export XDG_RUNTIME_DIR=/run/user/$(id -u)
fix-wayland-ubuntu = entre na sessão “Ubuntu” (Wayland)
fix-wayland-omarchy = inicie o Hyprland pelo UWSM (padrão no Omarchy)
fix-wayland = entre em uma sessão Wayland; o X11 não é aceito
fix-bpf-omarchy = Falta bpf na lista LSM do kernel ({ $a }). Adicione-o com um drop-in do Limine e reinicie o computador:
fix-bpf-ubuntu = Falta bpf na lista LSM do kernel ({ $a }). Adicione lsm={ $b } a GRUB_CMDLINE_LINUX_DEFAULT em /etc/default/grub e depois:
fix-bpf-fedora = Falta bpf na lista LSM do kernel ({ $a }). Adicione-o e reinicie o computador:
fix-bpf-other = Falta bpf na lista LSM do kernel ({ $a }). Adicione bpf à lista lsm= da linha de comando do kernel no seu carregador de boot (mantenha as entradas já existentes: lsm={ $b },bpf), reinicie o computador e execute a instalação de novo.
fix-bpf-install-again = Depois, execute a instalação de novo.
fix-bpf-reboot-install-again = Reinicie o computador e execute a instalação de novo.
why-clipboard-portal-stopped = o processo do portal da área de transferência parou
why-clipboard-portal-silent = o portal da área de transferência não respondeu
why-clipboard-owner-silent = o dono da área de transferência não respondeu
why-clipboard-refused-recently = a permissão do portal da área de transferência foi recusada há pouco
why-clipboard-dialog-dismissed = a janela de permissão da área de transferência foi dispensada
why-clipboard-no-portal = sem portal RemoteDesktop: { $a }
why-clipboard-portal-old = a versão { $a } do portal RemoteDesktop não tem suporte à área de transferência
why-clipboard-not-granted = a permissão não foi concedida: { $a }
why-clipboard-no-access = a sessão começou sem acesso à área de transferência
why-path-not-text = o caminho do executável não é UTF-8: { $a }
why-no-config-home = nem XDG_CONFIG_HOME nem HOME está definido
why-no-executable = não foi possível localizar o executável em uso
why-enroll-not-installed = a proteção BPF não está instalada; instale com: sudo "$(command -v vaultkeeper)" security install
why-enroll-path = o caminho do binário não é texto
why-enroll-silent = sem resposta ao pedido de registro
why-enroll-not-authorized = sem autorização para { $a }
why-folder-reparse-point = { $a } é um ponto de nova análise
why-folder-owner = { $a } pertence ao uid { $b }, não a este usuário
why-folder-owner-windows = { $a } pertence a { $b }, não ao usuário nem aos administradores
why-folder-foreign-access = { $a } dá acesso a { $b }
why-folder-symlink = { $a } é um link simbólico
why-folder-unchecked = não é possível verificar { $a }: { $b }
why-no-answer-in-time = { $a } não respondeu a tempo
why-failed = { $a } falhou: { $b }
why-secret-store = armazenamento de segredos: { $a }
why-keychain = erro do chaveiro: { $a }
why-creds-not-started = não é possível iniciar systemd-creds: { $a }
why-creds-io = erro de E/S do systemd-creds: { $a }
why-creds-too-large = os dados passam do limite de { $a } bytes do systemd-creds
why-creds-token-wrapped = o token está criptografado pelo systemd-creds, que não está disponível
why-secret-no-key = nenhuma chave carregada para esta conta
why-secret-undecryptable = o segredo salvo não pode ser descriptografado; entre de novo
why-random-failed = o gerador de números aleatórios do sistema falhou: { $a }

## A refused start
refusal-heading = O { -app-name } não vai iniciar: falta uma proteção obrigatória.
refusal-item = { $name }: { $seen } — { $fix }
refusal-item-no-fix = { $name }: { $seen }
refusal-not-available = indisponível
refusal-ways = Inicie mesmo assim uma vez com { $skip }, ou aceite estes problemas em todo início com { $accept }.
refusal-bpf-not-enrolled = Esta compilação do { -app-name } não está registrada na proteção BPF, que mantém programas desconhecidos fora da pasta do { -app-name }.
refusal-bpf-enroll-failed = O registro não funcionou: { $error }
refusal-bpf-enroll = Registre-a com:  { $command }
refusal-bpf-enroll-sudo = ou, sem janela de senha:  { $command }
refusal-bpf-binary = <caminho do vaultkeeper>
refusal-bpf-traced = A proteção BPF recusa este { -app-name } embora esteja registrado: ele foi iniciado sob um depurador, strace ou um supervisor seccomp. Inicie-o normalmente.
refusal-bpf-still-refused = a pasta continua negada após o registro
chain-name-kernel = Kernel
chain-name-runtime-dir = Pasta de execução
chain-name-wayland = Sessão Wayland
chain-name-key-memory = Chaves na memória

## Feature names in "… is not available"
feature-auto-type = Autodigitação
feature-opening-links = Abrir links
feature-security-key = Chave de segurança
feature-security-key-access = Acesso à chave de segurança
feature-touch-id = Touch ID
feature-touch-id-enrolment = Ativação do Touch ID
feature-windows-hello = Windows Hello

browser-unverified = Navegador não verificado
copy-no-clipboard = a área de transferência não está disponível
