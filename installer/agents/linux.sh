#!/bin/sh
set -eu

usage() {
    printf '%s\n' 'AuditLedger Agent для Linux' \
        'Запуск мастера: sudo sh ИМЯ_УСТАНОВЩИКА.run' \
        'Развёртывание: sudo sh ИМЯ_УСТАНОВЩИКА.run --server IP --accept-license' \
        'Поместите agent.json из регистрационного комплекта рядом с установщиком.'
}

main() {
    server= accepted=
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --help|-h) usage; return ;;
            --server)
                [ "$#" -ge 2 ] && [ -n "$2" ] || { usage >&2; return 2; }
                server=$2
                shift ;;
            --accept-license) accepted=yes ;;
            *) usage >&2; return 2 ;;
        esac
        shift
    done

    [ "$(uname -s)" = Linux ] || { echo 'Установщик предназначен для Linux.' >&2; return 2; }
    [ "$(id -u)" -eq 0 ] || { echo 'Запустите установщик с sudo.' >&2; return 2; }
    if [ ! -t 0 ] && { [ -z "$server" ] || [ -z "$accepted" ]; }; then
        usage >&2
        return 2
    fi
    script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
    profile=$script_dir/agent.json
    [ -f "$profile" ] || { echo 'Рядом с установщиком отсутствует agent.json.' >&2; return 2; }

    umask 077
    work=$(mktemp -d)
    trap 'rm -f -- "$work/terms.txt" "$work/agent.json" "$work/install_endpoint_agent_linux.sh" "$work/auditledger-linux-agent" "$work/linux_inventory.sh"; rmdir -- "$work"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    line=$(awk '/^__AUDITLEDGER_AGENT_ARCHIVE__$/ { print NR + 1; exit }' "$0")
    [ -n "$line" ] || { echo 'Не найден архив компонентов установщика.' >&2; return 2; }
    tail -n "+$line" "$0" | tar -xzf - -C "$work" -- \
        terms.txt install_endpoint_agent_linux.sh auditledger-linux-agent linux_inventory.sh
    chmod 0755 -- "$work/auditledger-linux-agent"

    if [ -z "$accepted" ]; then
        cat "$work/terms.txt"
        printf '\n%s' 'Введите MIT, чтобы принять лицензию и продолжить: '
        IFS= read -r answer || return 2
        [ "$answer" = MIT ] || { echo 'Установка отменена.'; return 2; }
    fi
    if [ -z "$server" ]; then
        printf '%s' 'IP-адрес сервера AuditLedger: '
        IFS= read -r server || return 2
        [ -n "$server" ] || return 2
    fi

    install -m 0600 -- "$profile" "$work/agent.json"
    printf '%s\n' 'Проверяется профиль и устанавливается служба AuditLedger Agent.'
    sh "$work/install_endpoint_agent_linux.sh" "$server"
    printf '%s\n' 'Готово. Служба запущена и включена в автозагрузку.' \
        'Первый опрос можно проверить на странице «Агенты сбора».'
}

main "$@"
exit $?
__AUDITLEDGER_AGENT_ARCHIVE__
