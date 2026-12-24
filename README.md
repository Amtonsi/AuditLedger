# AuditLedger

![Сверхновая из заставки AuditLedger](docs/manuals/edition/supernova.gif)

AuditLedger собирает факты об утверждённых объектах, сверяет их с каталогами и правилами и сохраняет основания выводов. API сервера, планировщик и исполнитель заданий работают на native Rust, состояние и историю храним в PostgreSQL. Сервер выполняет анализ и оценку OVAL и формирует отчёты; native-агенты Windows и Linux собирают факты и передают их серверу.

## Установка и руководство

1. После фактической публикации потребуется скачать и проверить установщик сервера для Windows x64, установщики агентов, руководство и контрольные суммы. [Страница комплекта 1.0.0](https://github.com/Amtonsi/AuditLedger/releases/tag/v1.0.0). Сейчас публикация и проверка загруженного артефакта не выполнены; доступность release и его стабильность не заявляются.
2. Сверяем хеш через `Get-FileHash -Algorithm SHA256 -LiteralPath .\AuditLedger-1.0.0-Windows-x64-Setup.exe`. Запускаем мастер, читаем условия применения и MIT и выбираем компоненты.
3. После экрана «Готово» проверяем `http://127.0.0.1:8080/readyz`. Открываем интерфейс на ноутбуке и меняем начальный пароль при первом входе.
4. Открываем встроенное руководство из меню «Пуск» или скачиваем автономный `AuditLedger-Guide.html`. Для регистрации узлов используем раздел «Агенты сбора» и [инструкцию по установке агентов](installer/agents/README.md).

## Подтверждённые результаты и ограничения 1.0.0

Реестр [final-qa.json](docs/manuals/edition/final-qa.json) отделяет завершённые проверки от оставшихся ограничений. Старые промежуточные счётчики не используются как доказательство текущего состояния.

- **A1 — PASS с явным исключением.** Same-facts приёмка завершена с `acceptance_success=true` и нулём definition disagreements. Сохранено одно подтверждённое reference/spec conflict по `oval:ru.altx-soft.win:tst:80343`; это не полное совпадение всех test outcomes и не production parity.
- **Параллельный планировщик — PASS для проверенного live-сценария.** Две operations одновременно находились в running и обе завершились со статусом `completed`. Это не подтверждение live-ёмкости 1 000 узлов.
- **WinRM — PASS.** Подтверждены подключения Windows 10 и Windows 7 с проверкой сертификата после remediation.
- **Windows XP — PASS только для legacy-импорта с ограничениями.** MSI остаётся `partial` с одной ошибкой, processes — `partial`, для семи процессов executable path недоступен. ScanOVAL comparison для XP не выполнялся и не заявляется.
- **Linux soak/recovery/snapshots — PASS только на Debian 12 x86_64.** Проведён реальный soak длительностью 3 601 секунду со 121 образцом, шесть циклов inventory/snapshots и восстановление службы после SIGKILL. Это не общая стабильность Linux: downgrade отдельно **BLOCKED**, потому что предыдущий installer и безопасный fixture отсутствуют; downgrade не выполнялся.

### Production OVAL same-state parity

Сравнение production snapshots с ScanOVAL завершено со статусом **BLOCKED**. Обе платформы имеют `definition_parity=false`; цель 100 % parity **не достигнута**, production parity не достигнуто.

| Платформа | Status disagreements | OVAL unknown | Other / not evaluated definitions |
|---|---:|---:|---:|
| Windows 10 | 27 950 | 26 823 | 1 475 |
| Windows 7 | 28 194 | 26 962 | 1 476 |

`unknown` и `other/not evaluated` не являются совпадением, результатом `false` или доказательством отсутствия уязвимости. A1 same-facts и QA recomputed parity не заменяют production same-state parity. Windows XP в цель сравнения не входит.

## Планировщик и файловый обход

Native Rust-планировщик запускает **два асинхронных project worker**. Два ordinary-запуска могут идти параллельно, включая задания одного проекта. Ожидающий exclusive не мешает более поздним ordinary занимать свободные места; запущенный exclusive требует отсутствия других активных project operations и блокирует их до завершения.

Верхний предел 4 у `parallelism` снят: принимается положительное 32-битное целое, включая **1 000**. Unit-проверка подтверждает параллельную обработку 1 000 источников и порядок результатов, а не live-обработку 1 000 узлов. Production-ёмкость такого размера не подтверждена.

Lossless-контракт файлового обхода выделяет 8 МиБ одному agent pass и до **32 768** уникальных ссылок файловых доказательств на downstream-этапе. Регрессии выше прежней границы около 12 000 пройдены; переполнение остаётся видимым `partial`. Завершение раздела `files` не отменяет частичные разделы и не доказывает production parity.

## Что ещё не завершено

**UI/memory/clean install пока PENDING.** Проверка каждого UI control, финальный общий memory soak и чистая установка текущего комплекта не заявлены как завершённые. Последний loaded memory soak имеет `NOT_PASS`: gate получил меньше двух active operations, а полный интервал 1 800 секунд не покрыт. Отдельный Linux agent soak не заменяет общий memory soak.

Публикация, загрузка и проверка опубликованного артефакта не выполнялись. До фактической загрузки доступность release, production stability и `release_ready=true` не заявляются.

## Путь данных

Native-агент Windows 7 SP1 и новее собирает факты и передаёт снимки по защищённому каналу. Windows XP остаётся отдельным legacy-сценарием с подписанными снимками. Linux-агент собран как native ELF на Rust; инвентаризацию он выполняет через `/bin/sh` и расположенный рядом `linux_inventory.sh`. Его systemd unit использует `DynamicUser=yes`, а профиль и необязательный CA передаёт через `LoadCredential`.

Сервер сохраняет полученные факты в PostgreSQL, выполняет анализ и оценку OVAL, применяет каталоги уязвимостей и формирует отчёты. На узлах без агента используются настроенные протоколы. Для изолированных сегментов предусмотрена отдельная оценка подписанных выгрузок. [Сбор и хранение снимков](docs/manuals/edition/04-snapshots.md).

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

## Быстрый запуск на Linux для разработки

Команды `uv run ...` в этом разделе и следующих примерах относятся к сохранённому development workflow на Python/uv. Они не описывают production runtime: в Compose API и планировщик запускаются через native Rust-бинарник `auditledger-server`, а отдельный исполнитель — через `audit-worker`; PostgreSQL 17 остаётся хранилищем. Команды production-развёртывания через Compose приведены в [развёртывании](docs/deployment.md#docker-compose).

Для development workflow нужны Python 3.14, uv 0.13.10, Rust 1.100.0 и запущенный PostgreSQL 17. Создайте пустую БД с отдельным владельцем и передайте её DSN через `AUDIT_DATABASE_URL`. Команды выполняются из корня проекта.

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
