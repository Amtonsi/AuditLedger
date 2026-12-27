# AuditLedger

AuditLedger проверяет, какие уязвимости применимы к компьютерам в сети. Снимок можно получить **с агентом или без него**. Сервер сопоставляет версии программ, обновления и другие сведения с условиями OVAL. В отчёте видно, какие данные подтверждают вывод и чего не хватило для ответа.

[![Открыть демонстрацию AuditLedger с озвучкой. Два способа сканирования и проверка применимости уязвимостей](docs/media/AuditLedger-preview.webp)](https://github.com/Amtonsi/AuditLedger/raw/refs/heads/main/docs/media/AuditLedger-Windows-Demo.mp4)

**[Проверка уязвимостей в AuditLedger · 1 мин 57 с](https://github.com/Amtonsi/AuditLedger/raw/refs/heads/main/docs/media/AuditLedger-Windows-Demo.mp4)** · [Русские субтитры](docs/media/AuditLedger-Windows-Demo.vtt)

Как работает агент, что доступно серверу в режиме «Аудит» и где найти исходные данные проверки. На учебном примере Windows 11 сверяем версию приложения по двум источникам и разбираем два результата из раздела «Применимость». У одной программы версия вне диапазона из правила, для другой сведений пока недостаточно.

**[Обзор для Instagram · 59 с](https://github.com/Amtonsi/AuditLedger/raw/refs/heads/main/docs/media/AuditLedger-Instagram-59s.mp4)** · [Русские субтитры](docs/media/AuditLedger-Instagram-59s.vtt) · [12 сцен с кадрами и текстом озвучки](docs/media/AuditLedger-Instagram-59s.ru.md)

Программа установлена. Значит ли это, что компьютер уязвим? За минуту покажем, чем отличаются снимки с агентом и без него, как прочитать результаты OVAL и где проверить, помогло ли обновление.

[Короткая версия · 30 с](https://github.com/Amtonsi/AuditLedger/raw/refs/heads/main/docs/media/AuditLedger-Instagram-30s.mp4) · [Русские субтитры](docs/media/AuditLedger-Instagram-30s.vtt)

Во всех роликах есть русская озвучка и встроенные субтитры. Оба коротких обзора сняты в вертикальном формате. Названия программ и данные узлов в примерах вымышлены.

## Установка и руководство

**Предупреждение для Windows x64.** В [опубликованном комплекте 1.0.0](https://github.com/Amtonsi/AuditLedger/releases/tag/v1.0.0) отсутствуют зависимости PostgreSQL. На чистой системе `initdb.exe` может завершиться с кодом `0xC0000135`, а установщик остановится на импорте каталогов. Для новой установки используйте проверенную сборку с полным комплектом библиотек. Изменения в `main` не обновляют файлы уже опубликованного релиза.

1. Подготовьте сервер по [инструкции по сборке для Windows](installer/windows/README.md). Перед установкой проверьте SHA-256 установщика по контрольной сумме, сформированной при сборке.
2. Запустите мастер, ознакомьтесь с условиями применения и лицензией MIT, затем выберите компоненты.
3. После экрана «Готово» проверяем `http://127.0.0.1:8080/readyz`. Открываем интерфейс на ноутбуке и меняем начальный пароль при первом входе.
4. Открываем встроенное руководство из меню «Пуск» или скачиваем автономный `AuditLedger-Guide.html`. Для регистрации узлов используем раздел «Агенты сбора» и [инструкцию по установке агентов](installer/agents/README.md).

## Испытания сервера и проверка снимков

В [QA35](docs/acceptance/windows-qa35-20261227.md) планировщик использует одно соединение с PostgreSQL для основной работы и последующей проверки сроков хранения. За 30 минут сервер завершил 7 648 заданий без ошибок. С базой сверены 489 472 учебных отчёта. **Один критерий не выполнен.** К концу измерений суммарное число дескрипторов PostgreSQL выросло на 1 965 при допустимом росте до 256. У 12 процессов, видимых в обоих замерах, число дескрипторов снизилось на 17. После завершения очереди общий прирост составил 52. [Протокол QA35 в JSON](docs/acceptance/windows-qa35-20261227.json).

### Снимки и отчёты в QA34

[Сверка со ScanOVAL по четырём архивным отчётам](docs/acceptance/scanoval-reconciliation.md) показывает, где именно различаются ответы. Из 1 343 положительных результатов ScanOVAL при независимом сборе совпали 1 257. В остальных 86 строках у AuditLedger было 13 ответов «нет», 71 неопределённый ответ и две невыполненные проверки. [Сводка по системам и частям каталога в JSON](docs/acceptance/scanoval-reconciliation.json).

Отчёт по выбранному снимку можно сохранить в PDF. В [учебном примере на двух страницах](docs/acceptance/training-snapshot-qa34.pdf) одно условие OVAL выполнено, для другого недостаточно данных. Отдельно показаны совпадения по версиям ПО и ОС. Пустой раздел OVAL больше не скрывает инвентаризацию.

В [протоколе QA34](docs/acceptance/windows-qa34-20261227.md) собраны результаты проверки сервера, установщика, настольного интерфейса и двух получасовых прогонов под нагрузкой. Первый прогон прошёл полностью. В повторном был превышен порог роста числа дескрипторов PostgreSQL.

Для сравнения со ScanOVAL повторно сверены четыре архивные сводки. При одинаковых исходных наблюдениях совпали статусы всех 96 178 определений. Осталось одно расхождение на уровне отдельных тестов. При независимом сборе осталось 38 621 различие. Пока не подтверждено, что без агента удаётся получить все те же данные, что и с агентом.

[Интерактивное сравнение со ScanOVAL для загрузки](docs/acceptance/scanoval-qa34.html) · [Разбор 71 строки с ответом «да» у ScanOVAL](docs/acceptance/scanoval-qa34.png) · [Сводка и контрольные суммы QA34 в JSON](docs/acceptance/windows-qa34-20261227.json)

## Что проверено в QA32

На ноутбуке с Windows 11 сервер из пакета прошёл первый запуск и перезапуск с отдельной базой PostgreSQL 18.6. В каталоги загружены 104 703 записи БДУ, 2 933 БДА и 449 615 CVE. В двух частях каталога OVAL проверено 48 089 записей. Для выпуска 1.0.0 и QA32 используются разные установщики.

- **Снимки.** При импорте четырёх подписанных снимков Windows XP, 7, 10 и 11 сохранились все 64 исходных раздела и 5 897 пар записей и источников. Для XP сервер добавил четыре отметки «Неприменимо». В 13 разделах исходные сведения были неполными. Ограничения сохранены в отчётах.
- **Выгрузки.** Исправлена ссылка на зашифрованный PDF в завершённом задании. В Chrome по ссылкам со страницы скачали HTML, XML, PDF и PDF.age. Зашифрованный файл расшифровали и проверили.
- **Интерфейс.** В восьми сериях проверено 50 страниц настольного интерфейса. В сценариях учтено 179 из 181 элемента. Два элемента компактной раскладки исключены из текущего прогона.
- **Нагрузка.** Сервер ответил при каждом замере (181 из 181). За 30 минут завершилась 5 651 операция. Ещё 8 завершились при обработке остатка очереди. Всего проверено 362 176 отчётов. По журналу нет пауз, во время которых оба исполнителя свободны.

[Протокол и контрольные суммы QA32](docs/acceptance/windows-20261227.md) · [Результаты в JSON](docs/acceptance/windows-20261227.json)

В [проверке QA33](docs/acceptance/windows-qa33-20261227.md) отдельно сопоставили импорт 26 снимков, результаты ScanOVAL и полноту 110 пар архивных отчётов Windows 11. Совпадение списка программ само по себе не подтверждает равную полноту снимков.

## Подтверждённые результаты и ограничения 1.0.0

[Реестр при выпуске 1.0.0](docs/manuals/edition/final-qa.json) фиксирует исходные результаты по UI/memory/clean install и остальным сценариям. [Повторные проверки](docs/acceptance/windows-20261225.md) относятся к исправленной сборке.

- **A1 — PASS с явным исключением.** Same-facts приёмка завершена с `acceptance_success=true` и нулём definition disagreements. Сохранено одно подтверждённое reference/spec conflict по `oval:ru.altx-soft.win:tst:80343`; это не полное совпадение всех test outcomes и не production parity.
- **Параллельный планировщик — PASS для проверенного live-сценария.** Две operations одновременно находились в running и обе завершились со статусом `completed`. Это не подтверждение live-ёмкости 1 000 узлов.
- **WinRM — PASS.** Подтверждены подключения Windows 10 и Windows 7 с проверкой сертификата после remediation.
- **Windows XP — PASS только для legacy-импорта с ограничениями.** MSI остаётся `partial` с одной ошибкой, processes — `partial`, для семи процессов executable path недоступен. ScanOVAL comparison для XP не выполнялся и не заявляется.
- **Linux на Debian 12 x86_64.** Проверены 3 601 секунда работы со 121 замером, шесть циклов инвентаризации и восстановление после SIGKILL. При выпуске 1.0.0 проверка понижения версии была заблокирована. 25 декабря установщик 0.1.6 отказался заменять установленную версию 1.0.0. Конфигурация, файлы и PID службы сохранились.

### Сверка результатов OVAL со ScanOVAL

На одних и тех же исходных данных совпали все 96 178 статусов определений. Из них 96 011 — однозначные ответы, 167 — общие `unknown`. Среди отдельных тестов совпали 91 553 из 91 554 статусов. В это число входят 48 735 однозначных ответов, 42 695 общих `error` и 123 общих `unknown`. В одном тесте архивный отчёт ScanOVAL учитывает отсутствующий файл при проверке состояния существующих файлов. В строгой сверке это расхождение сохранено. [Сводка по системам в JSON](docs/acceptance/snapshots-scanoval.json).

При независимом повторном расчёте по двум архивным снимкам агента осталось 38 621 различие из 96 178 строк. До исправлений при том же способе подсчёта было 56 866. Устранено 18 245 различий без потери прежних совпадений. Все 19 противоположных ответов присутствовали уже в исходных отчётах. Для новых снимков Windows 7 и 10 из 1 824 сопоставимых записей реестра 1 815 совпали точно, ещё девять отличаются формой представления. Время сбора различается. [Подробный разбор с командами для проверки](docs/acceptance/snapshots-scanoval.md).

[Почему AuditLedger вернул `unknown` в 38 108 строках](docs/acceptance/oval-unknown-windows.md) — в 38 094 случаях в старых снимках не было сведений об объекте, в 14 случаях не удалось сравнить версию одного файла. В разборе показано, от чего зависел 71 положительный ответ ScanOVAL и что удалось проверить по более поздним данным. [Счётчики в JSON](docs/acceptance/oval-unknown-windows.json).

**При выпуске 1.0.0** независимое сравнение получило статус **BLOCKED**, production parity не достигнуто. Таблица ниже показывает исторические счётчики выпуска без дополнительных экземпляров правил.

| Платформа | Status disagreements | OVAL unknown | Other / not evaluated definitions |
|---|---:|---:|---:|
| Windows 10 | 27 950 | 26 823 | 1 475 |
| Windows 7 | 28 194 | 26 962 | 1 476 |

`unknown` и `other/not evaluated` не являются совпадением, результатом `false` или доказательством отсутствия уязвимости. Для проверки на одинаковом состоянии нужны два независимых снимка одной системы до любых изменений. Windows XP в это сравнение не входит.

## Планировщик и файловый обход

Планировщик выполняет параллельно два обычных задания, в том числе в одном проекте. Задание с исключительным доступом запускается, когда остальные операции проекта завершены. Пока оно выполняется, новые операции в этом проекте ждут. Пока оно только ожидает, свободные места могут занимать обычные задания.

Настройка `parallelism` принимает положительное 32-разрядное целое. Проверены порядок и параллельная обработка 1 000 синтетических источников. Для подтверждения такой ёмкости на 1 000 реальных узлах требуется отдельное испытание.

За один проход агент выделяет на файловый обход 8 МиБ. При дальнейшей обработке поддерживается до 32 768 уникальных ссылок на файловые свидетельства. Если объём превышен, результат помечается как частичный. Полнота других разделов отражается отдельно.

## Что ещё не завершено

Нужны парные независимые снимки Windows 7 и 10 на одном и том же состоянии системы для сопоставления со ScanOVAL. Для QA34 предстоит пройти мастер на чистой Windows и подтвердить автозапуск после перезагрузки. Результаты [проверки мастера от 25 декабря](docs/acceptance/windows-20261225.md) относятся к предыдущему комплекту.

## Путь данных

Сервер, планировщик и агенты Windows и Linux написаны на Rust. История снимков и результаты проверок хранятся в PostgreSQL.

| Режим | Как поступают данные | Что учитывать при проверке |
|---|---|---|
| С агентом | Агент собирает сведения на узле и передаёт снимок серверу по защищённому каналу. | Агент Windows поддерживает системы начиная с Windows 7 SP1. Агент Linux использует локальный сценарий инвентаризации. Доступ к данным зависит от прав процесса. |
| Без агента | Сервер в режиме «Аудит» запрашивает сведения по настроенным сетевым протоколам. | Проверяйте статус каждого раздела и источник. Недоступный для чтения объект может существовать. |
| Подписанная выгрузка | Сервер проверяет подпись готового файла и связь с узлом проекта. Этот способ подходит и для Windows XP. | Сверяйте время исходного сбора. Повторный расчёт по обновлённому каталогу сохраняет дату снимка. |

[Сбор и хранение снимков](docs/manuals/edition/04-snapshots.md) · [Когда сервер дополняет сетевой аудит](docs/manuals/edition/04-snapshots.md#дополнение-сетевого-аудита)

![Браузер, веб-сервер, планировщик, исполнитель и PostgreSQL](docs/manuals/edition/server-architecture.svg)

Подробности реализации представлены в [карте покрытия](docs/coverage.md), а условия собственных и сторонних материалов описаны в [MIT](LICENSE) и [уведомлениях](docs/third-party.md).

## Веб-интерфейс

В разделе «Инвентаризация» выберите узел, чтобы открыть снимок и увидеть, на каких данных основан каждый вывод. На узком экране дополнительные параметры поиска открываются кнопкой «Ещё фильтры». Проекты и результаты на иллюстрациях вымышлены.

На экране входа и при загрузке знак AuditLedger собран из объёмных слоёв. При переходе между разделами проекта меняется рабочая область. Кнопка «Пауза» отключает движение и сохраняет выбор в браузере, если разрешено локальное хранение. При системной настройке уменьшения движения заставка пропускается автоматически.

| Экран | Что показывает |
|---|---|
| [Вход](docs/manuals/edition/login.png) | Объёмный знак AuditLedger, форма входа и поле MFA |
| [Загрузка](docs/manuals/edition/screenshots/loading.jpg) | Появление рабочей области после входа |
| [Рабочая область](docs/manuals/edition/screenshots/home.jpg) | Список проектов, последние обследования и текущая задача |
| [Обзор проекта](docs/manuals/edition/screenshots/workspace-dashboard.png) | Навигация, показатели, карта сети и обследования |
| [Инвентаризация](docs/manuals/edition/screenshots/inventory.jpg) | Последние снимки узлов, поиск и фильтры |
| [Карточка снимка](docs/manuals/edition/screenshots/snapshot.jpg) | Данные узла, полнота сбора и результаты Windows OVAL |
| [Задания](docs/manuals/edition/screenshots/tasks.jpg) | Настройка запуска, расписание и история |
| [Топология](docs/manuals/edition/screenshots/topology.jpg) | Подсети, типы устройств и наблюдавшиеся связи |
| [Агенты сбора](docs/manuals/edition/screenshots/endpoint-agents.png) | Установочный комплект, последний запрос и отзыв доступа |
| [Настройки сервера](docs/manuals/edition/screenshots/settings.jpg) | Каталоги, правила и обновления |

![Обзор проекта AuditLedger](docs/manuals/edition/screenshots/workspace-dashboard.png)

<details>
<summary>Все 32 экрана по разделам</summary>

| Раздел | Открыть изображение в полном размере |
|---|---|
| Снимки узлов | [Карточка снимка](docs/manuals/edition/screenshots/snapshot.jpg) · [Версия и два источника](docs/manuals/edition/screenshots/program-evidence.jpg) · [Ограничения сбора ПО](docs/manuals/edition/screenshots/software-coverage.jpg) · [Полнота разделов](docs/manuals/edition/screenshots/audit-coverage.jpg) · [Два представления реестра](docs/manuals/edition/screenshots/oval.jpg) · [HTML-отчёт](docs/manuals/edition/screenshots/export.jpg) |
| Проекты и задания | [Вход](docs/manuals/edition/login.png) · [Загрузка](docs/manuals/edition/screenshots/loading.jpg) · [Рабочая область](docs/manuals/edition/screenshots/home.jpg) · [Навигация](docs/manuals/edition/screenshots/workspace.jpg) · [Обзор проекта](docs/manuals/edition/screenshots/workspace-dashboard.png) · [Задания](docs/manuals/edition/screenshots/tasks.jpg) |
| Сеть | [Топология](docs/manuals/edition/screenshots/topology.jpg) · [Наблюдения](docs/manuals/edition/screenshots/observations.jpg) · [Ручной анализ](docs/manuals/edition/screenshots/analysis.jpg) · [Сегментация](docs/manuals/edition/screenshots/segmentation.jpg) · [Покрытие сети](docs/manuals/edition/screenshots/coverage.jpg) |
| Источники | [Инвентаризация](docs/manuals/edition/screenshots/inventory.jpg) · [Агенты сбора](docs/manuals/edition/screenshots/endpoint-agents.png) · [Архив импорта](docs/manuals/edition/screenshots/snapshot-folder.jpg) · [Контроль узлов](docs/manuals/edition/screenshots/monitor.jpg) |
| Результаты | [Отчёты узлов](docs/manuals/edition/screenshots/reports.jpg) · [Применимость](docs/manuals/edition/screenshots/applicability.jpg) · [Контроль устранения](docs/manuals/edition/screenshots/remediation.jpg) · [Консолидация](docs/manuals/edition/screenshots/consolidation.jpg) · [Шаблоны SIEM](docs/manuals/edition/screenshots/siem-templates.jpg) |
| Администрирование | [Каталоги](docs/manuals/edition/screenshots/catalog.jpg) · [Параметры сервера](docs/manuals/edition/screenshots/settings.jpg) · [Безопасность](docs/manuals/edition/screenshots/security.jpg) · [Хранение](docs/manuals/edition/screenshots/storage.jpg) · [Пользователи](docs/manuals/edition/screenshots/users.jpg) · [Моя учётная запись](docs/manuals/edition/screenshots/account.jpg) |

</details>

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
