# Уведомления о компонентах и данных

[MIT](../LICENSE) относится к собственным материалам AuditLedger. Ниже указаны условия сторонних компонентов и данных.

Точные версии Python-пакетов и контрольные суммы дистрибутивов лежат в `uv.lock`. Зависимости Rust закреплены в `Cargo.lock`. При переносе предварительно собранных бинарников сохраняйте поставляемые с ними файлы лицензий и уведомлений.

| Основная зависимость | Лицензия |
|---|---|
| FastAPI, jsonschema, truststore, serde и serde_json | MIT для первых трёх, MIT OR Apache-2.0 для serde и serde_json |
| Uvicorn, Jinja2 и httpx | BSD-3-Clause |
| PySNMP | BSD-2-Clause |
| psycopg и psycopg-binary | LGPL-3.0-only |
| cryptography | Apache-2.0 OR BSD-3-Clause |
| python-multipart | Apache-2.0 |
| defusedxml | PSF-2.0 |
| ReportLab | BSD |
| ureq | MIT OR Apache-2.0 |

- Схемы CVE Record берутся из [CVEProject/cve-schema](https://github.com/CVEProject/cve-schema) и сопровождаются [CC0 1.0](../contracts/upstream/cve/LICENSE.txt). Встроенные схемы CVSS сохраняют сведения об источнике и авторстве из оригинала.
- Данные CVE List предоставляются на условиях [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse). Приложение включает схему и отдельный адаптер. Записи получает оператор.
- Сведения NVD получает оператор у [NIST NVD](https://nvd.nist.gov/). Проверяйте правила использования данных на сайте NIST при публикации производных материалов.
- Материалы ФСТЭК указываются с URL оригиналов. Публичные карточки BDA и выгрузка БДУ загружаются оператором. Реальные карточки и архивы ФСТЭК в исходники проекта не включены.
- PostgreSQL распространяется по [PostgreSQL License](https://www.postgresql.org/about/licence/). Локальный тестовый экземпляр 17.12 получен из пакета [embedded-postgres для Windows x64](https://www.npmjs.com/package/%40embedded-postgres/windows-x64) со сверкой SHA-512.
- Шрифт интерфейса [Inter](https://github.com/google/fonts/tree/5026800714d07231937d92eb4cceabf06e05d74e/ofl/inter) сопровождается [SIL Open Font License](../auditledger/static/inter.LICENSE.txt).
- Иконки навигации [Lucide](https://github.com/lucide-icons/lucide/tree/4bf621064bed45d114ba31435b85760513830d1c/icons) сопровождаются [уведомлением о лицензиях](../auditledger/static/icons/LICENSE.txt).
