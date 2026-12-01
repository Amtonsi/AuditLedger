# Развёртывание

Версии проекта закреплены в `rust-toolchain.toml`, `Cargo.lock` и `uv.lock`. Целевая ветка Python 3.14 и PostgreSQL 17. Локальный Windows-стенд использует CPython 3.14.4 и PostgreSQL 17.12. Для Compose заданы Python 3.14.9, Rust 1.100.0, PostgreSQL 17.12 и uv 0.13.10.

## Linux без Docker

Выполните [быстрый запуск](../README.md). Сервер и планировщик запускайте как отдельные непривилегированные процессы. Локальный снимок можно создать с обычными правами. Linux-сборщик читает два файла `/proc/sys` и метаданные платформы.

## Windows без Docker

Установите зависимые инструменты. Выберите поддерживаемую комбинацию Rust и линкера для своего хоста. Активируйте три PowerShell-процесса с одними переменными среды для сервера, планировщика и работника.

```powershell
uv sync --locked
cargo build --locked
# AUDIT_DATABASE_URL должен указывать на подготовленную БД PostgreSQL 17.
$env:AUDIT_WORKER_TOKEN = uv run --locked python -m auditledger worker-token
uv run --locked python -m auditledger migrate
uv run --locked python -m auditledger user-add auditadmin
uv run --locked python -m auditledger server-admin auditadmin
uv run --locked python -m auditledger project-add "Аудит инфраструктуры" auditadmin
uv run --locked python -m auditledger capture host.json
```

Команды трёх процессов.

```powershell
uv run --locked python -m auditledger serve
uv run --locked python -m auditledger scheduler
.\target\debug\audit-worker.exe serve
```

Если `Get-NetFirewallProfile -PolicyStore ActiveStore` ограничен правами, снимок укажет недоступность данных. Для запуска локального сборщика с повышенными правами применяйте обычный порядок вашей системы.

## Первый вход

На чистой БД выполните миграции, запустите `serve` на loopback и откройте `http://localhost:8080/` на сервере. Если пользователей ещё нет, войдите с именем и паролем `Admin`. Сервер создаст рабочий проект «Аудит инфраструктуры», назначит `Admin` администратором проекта и предложит сменить пароль. После смены войдите с новым паролем. Дополнительные рабочие и учебные проекты создаются на главной странице кнопкой «Создать проект».

Установщик Windows включает общий просмотр проектов через `AUDIT_SHARED_PROJECTS=1`. Вошедший пользователь без назначенной роли получает права наблюдателя. Учётные записи с назначенной ролью продолжают использовать её. Для других вариантов развёртывания это значение можно указать в окружении веб-сервера.

Первичный пароль используется только на loopback до завершения настройки. Смените его до включения сетевого HTTPS-доступа. В установке с существующими пользователями создание начальной учётной записи при входе отключено. Можно заранее создать собственного администратора через `user-add`, как в примере выше.

После обычного входа на стартовой странице последовательно появляются изображение, заголовок, навигация и проекты. Любая клавиша или кнопка «Пропустить сборку» сразу показывает всю страницу. При настройке ОС «Уменьшить движение» страница появляется сразу.

## Источники отчётов узлов

Для чтения сетевых выгрузок Windows и Linux задайте `AUDIT_NODE_SOURCES_FILE` в окружении веб-приложения и планировщика. Выдайте их служебным учётным записям доступ к указанным файлам. [Настройка источников узлов](node-reports.md).

## Доступ по HTTPS

Для подключения из локальной сети выберите конкретный адрес сервера. Сертификат должен включать этот адрес или имя в SAN и быть доверенным для клиентских браузеров. Если вы используете DNS-имя, дополнительно укажите его в `AUDIT_HTTP_SERVER_NAME`. При старте без сертификата интерфейс доступен на loopback.

```powershell
$env:AUDIT_HTTP_ADDR = '192.168.152.1:8443'
$env:AUDIT_TLS_CERT_FILE = 'C:\AuditLedger\tls\server-chain.pem'
$env:AUDIT_TLS_KEY_FILE = 'C:\AuditLedger\tls\server-key.pem'
$env:AUDIT_WORKER_ADDR = '127.0.0.1:8081'
uv run --locked python -m auditledger serve
```

Перед первым запуском новой версии выполните `uv run --locked python -m auditledger migrate`. Пример адреса относится к VMware VMnet8. Укажите адрес вашего сервера и реальные пути к PEM. В HTTPS-режиме сервер также запускает локальный API исполнителя. В отдельной оболочке исполнителя задайте тот же адрес, что указан в `AUDIT_WORKER_ADDR` сервера, через его обычную переменную `AUDIT_HTTP_ADDR`.

```powershell
$env:AUDIT_HTTP_ADDR = '127.0.0.1:8081'
.\target\release\audit-worker.exe serve
```

## Docker Compose

Скопируйте `.env.example` в `.env`. Задайте разные случайные значения `AUDIT_DB_PASSWORD`, `AUDIT_DB_APP_PASSWORD` и `AUDIT_WORKER_TOKEN` из URL-безопасного алфавита. Для пароля роли приложения подойдёт вывод команды `python -m auditledger worker-token`. При обновлении существующего Compose добавьте `AUDIT_DB_APP_PASSWORD`, сохранив пароль владельца БД и существующий том. Сервис миграций создаст или обновит ограниченную роль `audit_runtime`. Веб-служба и планировщик подключаются под этой ролью. `AUDIT_WEB_PORT` задаёт локальный порт интерфейса.

```sh
docker compose up -d --build
docker compose ps
docker compose exec api /opt/audit-env/bin/python -m auditledger user-add auditadmin
docker compose exec api /opt/audit-env/bin/python -m auditledger project-add 'Локальный аудит' auditadmin
```

Снимок собирается на обследуемом хосте или в гостевой системе, которую требуется проверить. Собранный в контейнере снимок описывает доступные контейнеру значения sysctl.

Для локального испытания выделите от двух логических ядер, 2 ГиБ оперативной памяти и место под Python, Rust и БД. Хранение полных выгрузок и их исторических редакций требует отдельного измерения диска и памяти.

Для установки без Compose с отдельными ролями выполните миграции под владельцем выделенной БД командой `python -m auditledger migrate --provision-runtime` с заданным `AUDIT_DB_APP_PASSWORD`. Затем переключите DSN веб-службы и планировщика на `audit_runtime`. При каждом обновлении миграции запускаются под владельцем БД.

Состояние БД проверяется через `/readyz`, запуск HTTP через `/healthz`. Режим loopback рассчитан на локальное использование.
