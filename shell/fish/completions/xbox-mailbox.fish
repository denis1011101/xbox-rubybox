# Fish completions for xbox-mailbox (agterm Codex/Neon bridge for Xbox RubyBox)
complete -c xbox-mailbox -f

complete -c xbox-mailbox -n "__fish_use_subcommand" -a serve -d "Слушать mailbox панели agterm и выполнять задачи Ruby на Xbox"
complete -c xbox-mailbox -n "__fish_use_subcommand" -a status -d "Проверить agterm split и доступность Xbox RubyBox"
complete -c xbox-mailbox -n "__fish_use_subcommand" -a help -d "Показать справку"

complete -c xbox-mailbox -l host -r -d "IPv4-адрес Xbox"
complete -c xbox-mailbox -l port -r -d "Порт Xbox (по умолчанию 8743)"
complete -c xbox-mailbox -l config -r -F -d "Путь к config.json"
complete -c xbox-mailbox -l once -d "Обработать одно входящее задание и завершиться"
complete -c xbox-mailbox -l require-prefix -d "Принимать только задания с префиксом ruby:"
complete -c xbox-mailbox -l json -d "Вывод статуса в JSON"
complete -c xbox-mailbox -s h -l help -d "Справка"
