# AuditLedger

![Сверхновая из заставки AuditLedger](docs/manuals/edition/supernova.gif)

AuditLedger собирает факты об утверждённых объектах, сверяет их с каталогами и правилами и сохраняет основания выводов. Веб-интерфейс и планировщик работают на Python, отдельный исполнитель проверок написан на Rust, историю храним в PostgreSQL.

## Установка и руководство

1. Скачиваем установщик сервера для Windows x64, установщики агентов для Windows и Linux, руководство и контрольные суммы. [Комплект 0.1.6](https://github.com/Amtonsi/AuditLedger/releases/tag/v0.1.6).
2. Сверяем хеш через `Get-FileHash -Algorithm SHA256 -LiteralPath .\AuditLedger-0.1.6-Windows-x64-Setup.exe`. Запускаем мастер, читаем условия применения и MIT и выбираем компоненты.
3. После экрана «Готово» проверяем `http://127.0.0.1:8080/readyz`. Открываем интерфейс на ноутбуке и меняем начальный пароль при первом входе.
4. Открываем встроенное руководство из меню «Пуск» или скачиваем автономный `AuditLedger-Guide.html`. Для регистрации узлов используем раздел «Агенты сбора» и [инструкцию по установке агентов](installer/agents/README.md).

## Что проверено

На ноутбуке с Windows 11 прошли чистая установка сервера, импорт встроенных каталогов и восстановление БД из резервной копии. На Windows 10 Test проверили сбор через агент и выгрузку отчётов. Полноту онлайн-обновления БДУ, CVE и Windows OVAL в этом цикле ещё предстоит подтвердить. Windows XP использует подписанные снимки. [Протокол приёмки](docs/acceptance/clean-install-20261205.md).

## Путь данных

Агенты Windows и Linux передают снимки по защищённому каналу. Сервер сохраняет их в PostgreSQL, применяет каталоги уязвимостей и формирует отчёт. На узлах без агента используются настроенные протоколы. Для изолированных сегментов предусмотрена отдельная оценка подписанных выгрузок. [Сбор и хранение снимков](docs/manuals/edition/04-snapshots.md).

![Браузер, веб-сервер, планировщик, исполнитель и PostgreSQL](docs/manuals/edition/server-architecture.svg)

Подробности реализации представлены в [карте покрытия](docs/coverage.md), а условия собственных и сторонних материалов описаны в [MIT](LICENSE) и [уведомлениях](docs/third-party.md).

## Веб-интерфейс

| Экран | Что показывает |
|---|---|
| [Вход](docs/manuals/edition/login.png) | Сверхновая, форма входа и поле MFA |
| [Загрузка](docs/manuals/edition/screenshots/loading.jpg) | Появление рабочей области после входа |
| [Обзор проекта](docs/manuals/edition/screenshots/workspace-dashboard.png) | Навигация, показатели, карта сети и обследования |
| [Задания](docs/manuals/edition/screenshots/tasks.jpg) | Настройка запуска, расписание и история |
| [Топология](docs/manuals/edition/screenshots/topology.jpg) | Подсети, типы устройств и наблюдавшиеся связи |
| [Агенты сбора](docs/manuals/edition/screenshots/endpoint-agents.png) | Установочный комплект, последний запрос и отзыв доступа |
| [Настройки сервера](docs/manuals/edition/screenshots/settings.jpg) | Каталоги, правила и обновления |

![Обзор проекта AuditLedger](docs/manuals/edition/screenshots/workspace-dashboard.png)

<details>
<summary>Показать экран загрузки и настройки сервера</summary>

![Сборка рабочего пространства после входа](docs/manuals/edition/screenshots/loading.jpg)

![Настройки сервера](docs/manuals/edition/screenshots/settings.jpg)

</details>

Остальные страницы и их поля показаны в [едином руководстве](docs/manuals/index.md). В приложении руководства находятся исходники, назначение каждого файла, указатель функций, сценарии тестов и контрольные суммы.

## Быстрый запуск на Linux

Нужны Python 3.14, uv 0.13.10, Rust 1.100.0 и запущенный PostgreSQL 17. Создайте пустую БД с отдельным владельцем и передайте её DSN через `AUDIT_DATABASE_URL`. Команды выполняются из корня проекта.

```sh
uv sync --locked
cargo build --locked
uv run --locked python -m auditledger migrate
uv run --locked python -m auditledger user-add auditadmin
uv run --locked python -m auditledger server-admin auditadmin
uv run --locked python -m auditledger project-add 'Локальный аудит' auditadmin
uv run --locked python -m auditledger capture host.json
export AUDIT_WORKER_TOKEN="$(uv run --locked python -m auditledger worker-token)"
```

Запустите три процесса с теми же переменными окружения.

```sh
uv run --locked python -m auditledger serve
uv run --locked python -m auditledger scheduler
./target/debug/audit-worker serve
```

Откройте [http://127.0.0.1:8080](http://127.0.0.1:8080), войдите, откройте проект, добавьте актив и загрузите `host.json` в форму «Аудит снимка». Откройте результаты и доказательства. JSON и CSV доступны со страницы обследования.

Пример выше создаёт администратора с выбранным паролем. Для чистой БД без пользователей доступен [первый вход с обязательной сменой пароля](docs/deployment.md#первый-вход). Инструкции для Windows и Docker Compose приведены в [развёртывании](docs/deployment.md).

Раздел «Задания» проекта сохраняет область, режим и периодичность обработки данных узлов. «Настройки сервера» показывают состояние каталогов и принимают подписанные выпуски. [Управление заданиями и обновлениями](docs/operations.md#задания-и-обновления-на-сервере).

## Учебные сценарии

Создайте отдельный проект и подготовьте снимки.

```sh
uv run --locked python -m auditledger project-add 'Учебный аудит' auditadmin --training
uv run --locked python -m auditledger simulate baseline baseline.json
uv run --locked python -m auditledger simulate public-firewall-disabled disabled.json
uv run --locked python -m auditledger simulate public-firewall-unreadable unreadable.json
```

Загрузите по очереди три снимка в один учебный актив. У правила `WIN-FW-PUBLIC` ожидаются `not_detected`, `detected` и `unknown`. При потере доступа итог запуска будет `partial`. Источник `synthetic-test/1` указывает на учебные данные в интерфейсе и выгрузках.

## Сетевые наблюдения

В рабочем проекте доступны готовые отчёты Nmap, Wireshark, Zeek и osquery. Карта группирует наблюдавшиеся IP-связи и показывает тип устройства с основанием для определения. Из строки узла доступны история проверок и отчёт о применимости CVE с условиями по версиям, настройкам и исправлениям. Проверка сегментации сопоставляет установленные TCP-соединения из выбранного журнала Zeek с правилами проекта. [Сетевые наблюдения](docs/network-tools.md) · [Сегментация](docs/network-tools.md#проверка-сегментации) · [Применимость уязвимостей](docs/applicability.md).

Из проекта можно читать подготовленные выгрузки Windows и Linux по заданному диапазону. Общий каталог позволяет находить новые выгрузки без регистрации каждой машины. AuditLedger импортирует OVAL Results и сопоставляет сохранённые OVAL System Characteristics с утверждёнными определениями через OpenSCAP. [Настройка источников и форматы диапазона](docs/node-reports.md).

Архив ScanOVAL для Astra Linux SE 1.8 можно загрузить командой `scanoval-import`. Она подготовит подписанные определения и параметры для коллекции узлов Astra. [Импорт правил Astra Linux](docs/scanoval-compatibility.md#подписанные-определения-astra-linux-se-18).

## Каталоги

```sh
uv run --locked python -m auditledger catalog-refresh bda bda.zip
uv run --locked python -m auditledger catalog-refresh cve cve.zip
uv run --locked python -m auditledger catalog-refresh nvd-cve nvd-cve.zip
uv run --locked python -m auditledger catalog-refresh nvd-cpe nvd-cpe.zip
uv run --locked python -m auditledger catalog-refresh nvd-match nvd-match.zip
uv run --locked python -m auditledger catalog-refresh bdu bdu.zip
```

БДА и NVD публикуются выборками. В «Настройках сервера» можно импортировать полную выгрузку БДУ и ежедневный архив CVE. Для переноса пакетов в закрытую сеть используйте `catalog-fetch` и `catalog-import`. [Источники](docs/data-sources.md) · [Офлайн-обновления](docs/offline-updates.md).

## Документация

- [Единое офлайн-руководство AuditLedger с иллюстрациями и полным листингом](docs/manuals/index.md)
- [Сборка установщика Windows](installer/windows/README.md)
- [Архитектура](docs/architecture.md) и [ADR](docs/adr/0001-platform.md)
- [Формат правил и добавление проверок](docs/rule-format.md)
- [Безопасность](docs/security.md)
- [Испытания](docs/testing.md)
- [Резервное копирование и эксплуатация](docs/operations.md)
- [Оставшиеся задачи](docs/backlog.md)

OpenAPI и JSON Schema находятся в `contracts/`. Приложение и встроенные правила не используют модели или внешние сервисы AI.

## Лицензия

Код и руководство AuditLedger распространяются по [MIT](LICENSE). У сторонних компонентов и данных действуют [собственные условия](docs/third-party.md).

[Отдельная справка о законах, применимых к неправомерному использованию](docs/legal-use.md).
