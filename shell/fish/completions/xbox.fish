# Fish completions for xbox (Xbox RubyBox CLI)
complete -c xbox -f

complete -c xbox -n "__fish_use_subcommand" -a pair -d "Безопасное сопряжение с подтверждением на Xbox"
complete -c xbox -n "__fish_use_subcommand" -a status -d "Состояние Xbox, модели и памяти"
complete -c xbox -n "__fish_use_subcommand" -a devices -d "Список доверенных ПК"
complete -c xbox -n "__fish_use_subcommand" -a revoke -d "Отозвать доверие ПК"
complete -c xbox -n "__fish_use_subcommand" -a unpair -d "Алиас revoke"
complete -c xbox -n "__fish_use_subcommand" -a help -d "Показать справку"

complete -c xbox -l host -r -d "IPv4-адрес Xbox"
complete -c xbox -l port -r -d "Порт Xbox (по умолчанию 8743)"
complete -c xbox -l config -r -F -d "Путь к config.json"
complete -c xbox -l json -d "Вывод в JSON (status, devices)"
complete -c xbox -l version -d "Версия xbox-rubybox"
complete -c xbox -s h -l help -d "Справка"

complete -c xbox -n "__fish_seen_subcommand_from pair" -l name -r -d "Имя ПК на экране Xbox"
complete -c xbox -n "__fish_seen_subcommand_from status devices" -l json -d "Вывод в JSON"
complete -c xbox -n "__fish_seen_subcommand_from revoke unpair" -l all -d "Отозвать все доверенные ПК"
complete -c xbox -n "__fish_seen_subcommand_from revoke unpair" -l id -r -d "ID доверенного ПК"
complete -c xbox -n "__fish_seen_subcommand_from revoke unpair" -l local-only -d "Удалить только локальный config.json"
