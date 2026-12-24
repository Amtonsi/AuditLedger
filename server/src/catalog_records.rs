use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::sync::OnceLock;

use crate::auth::AuthError;

const BDA_BASE: &str = "https://bduasutp.fstec.ru";
const SOFTWARE_PATH: &str = "/bdu-service/api/v1/software-vulnerabilities";
const SOFTWARE_FIELDS: [&str; 14] = [
    "possible_mitigation_measure",
    "repair_information",
    "source_links",
    "other_information",
    "cvssv2_vector",
    "cvssv3_vector",
    "discovered_at",
    "publication_at",
    "vulnerability_severity_levels",
    "software_versions",
    "software_manufacturers",
    "equipments",
    "equipment_types",
    "hardware_platforms",
];

#[derive(Debug)]
pub(crate) struct Record {
    pub(crate) external_id: String,
    pub(crate) kind: &'static str,
    pub(crate) normalized: Value,
}

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

#[derive(Clone, Copy)]
struct StrictValue(usize);

impl<'de> DeserializeSeed<'de> for StrictValue {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValue {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a finite JSON value with unique object properties")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }
    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }
    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }
    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_some<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.0 >= 128 {
            return Err(de::Error::custom("JSON nesting limit exceeded"));
        }
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(StrictValue(self.0 + 1))? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut input: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.0 >= 128 {
            return Err(de::Error::custom("JSON nesting limit exceeded"));
        }
        let mut object = Map::new();
        while let Some(key) = input.next_key::<String>()? {
            let value = input.next_value_seed(StrictValue(self.0 + 1))?;
            if object.insert(key, value).is_some() {
                return Err(de::Error::custom("duplicate JSON property"));
            }
        }
        Ok(Value::Object(object))
    }
}

pub(crate) fn json_document(data: &[u8], limit: usize) -> Result<Value, AuthError> {
    if data.is_empty() || data.len() > limit {
        return Err(invalid(
            "JSON-документ пуст или превышает допустимый размер.",
        ));
    }
    let mut deserializer = serde_json::Deserializer::from_slice(data);
    let value = StrictValue(0).deserialize(&mut deserializer).map_err(|_| {
        invalid("Некорректный JSON: повторный ключ, неподдерживаемое число или структура.")
    })?;
    deserializer
        .end()
        .map_err(|_| invalid("После JSON-документа обнаружены посторонние данные."))?;
    Ok(value)
}

fn digits(value: &str, minimum: usize, maximum: usize) -> bool {
    (minimum..=maximum).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn valid_cve(value: &str) -> bool {
    value.strip_prefix("CVE-").is_some_and(|rest| {
        rest.split_once('-')
            .is_some_and(|(year, sequence)| digits(year, 4, 4) && digits(sequence, 4, 19))
    })
}

fn valid_bdu(value: &str) -> bool {
    value.strip_prefix("BDU:").is_some_and(|rest| {
        rest.split_once('-')
            .is_some_and(|(year, sequence)| digits(year, 4, 4) && digits(sequence, 1, 12))
    })
}

fn valid_uuid(value: &str, lowercase_only: bool) -> bool {
    if value.len() != 36 {
        return false;
    }
    value.bytes().enumerate().all(|(index, byte)| match index {
        8 | 13 | 18 | 23 => byte == b'-',
        _ => byte.is_ascii_hexdigit() && (!lowercase_only || !byte.is_ascii_uppercase()),
    })
}

fn card_url(url: &str) -> Option<(&str, &str)> {
    let path = url.strip_prefix(BDA_BASE)?;
    let (category, uuid) = path.strip_prefix('/')?.split_once('/')?;
    if !matches!(
        category,
        "vulnerabilities-settings" | "vulnerabilities-web-apps"
    ) || !valid_uuid(uuid, true)
    {
        return None;
    }
    Some((category, uuid))
}

fn decode_entities(value: &str) -> Result<String, AuthError> {
    let mut decoded = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(position) = rest.find('&') {
        decoded.push_str(&rest[..position]);
        rest = &rest[position..];
        let Some(end) = rest[1..].find(';').map(|index| index + 1) else {
            decoded.push('&');
            rest = &rest[1..];
            continue;
        };
        if end > 32 {
            decoded.push('&');
            rest = &rest[1..];
            continue;
        }
        let entity = &rest[1..end];
        let character = if let Some(hex) = entity
            .strip_prefix("#x")
            .or_else(|| entity.strip_prefix("#X"))
        {
            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
        } else if let Some(decimal) = entity.strip_prefix('#') {
            decimal.parse::<u32>().ok().and_then(char::from_u32)
        } else {
            match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                _ => None,
            }
        };
        if let Some(character) = character {
            decoded.push(character);
            rest = &rest[end + 1..];
        } else if entity.starts_with('#') {
            return Err(invalid("Некорректная числовая ссылка в HTML БДА."));
        } else {
            decoded.push('&');
            rest = &rest[1..];
        }
    }
    decoded.push_str(rest);
    Ok(decoded)
}

#[derive(Debug)]
enum HtmlToken {
    Start(String, Vec<(String, String)>),
    End(String),
    Text(String),
}

fn html_tokens(data: &[u8]) -> Result<Vec<HtmlToken>, AuthError> {
    let source = std::str::from_utf8(data).map_err(|_| invalid("HTML БДА должен быть в UTF-8."))?;
    let bytes = source.as_bytes();
    let mut cursor = 0usize;
    let mut tokens = Vec::new();
    while cursor < bytes.len() {
        if bytes[cursor] != b'<' {
            let start = cursor;
            while cursor < bytes.len() && bytes[cursor] != b'<' {
                cursor += 1;
            }
            tokens.push(HtmlToken::Text(decode_entities(&source[start..cursor])?));
            continue;
        }
        if source[cursor..].starts_with("<!--") {
            let end = source[cursor + 4..]
                .find("-->")
                .map(|index| cursor + 4 + index + 3)
                .ok_or_else(|| invalid("Незавершённый комментарий HTML БДА."))?;
            cursor = end;
            continue;
        }
        if source[cursor..].starts_with("<!") || source[cursor..].starts_with("<?") {
            cursor = source[cursor + 2..]
                .find('>')
                .map(|index| cursor + 2 + index + 1)
                .ok_or_else(|| invalid("Некорректное объявление HTML БДА."))?;
            continue;
        }
        let closing = bytes.get(cursor + 1) == Some(&b'/');
        let mut position = cursor + 1 + usize::from(closing);
        while bytes.get(position).is_some_and(u8::is_ascii_whitespace) {
            position += 1;
        }
        let start = position;
        while bytes.get(position).is_some_and(u8::is_ascii_alphanumeric) {
            position += 1;
        }
        if position == start {
            tokens.push(HtmlToken::Text("<".into()));
            cursor += 1;
            continue;
        }
        let tag = source[start..position].to_ascii_lowercase();
        if closing {
            let end = source[position..]
                .find('>')
                .map(|index| position + index)
                .ok_or_else(|| invalid("Незавершённый закрывающий тег HTML БДА."))?;
            tokens.push(HtmlToken::End(tag));
            cursor = end + 1;
            continue;
        }
        let mut attributes = Vec::new();
        let empty;
        loop {
            while bytes.get(position).is_some_and(u8::is_ascii_whitespace) {
                position += 1;
            }
            match bytes.get(position) {
                Some(b'>') => {
                    position += 1;
                    empty = false;
                    break;
                }
                Some(b'/') if bytes.get(position + 1) == Some(&b'>') => {
                    position += 2;
                    empty = true;
                    break;
                }
                None => return Err(invalid("Незавершённый тег HTML БДА.")),
                _ => {}
            }
            let name_start = position;
            while bytes.get(position).is_some_and(|byte| {
                !byte.is_ascii_whitespace() && !matches!(byte, b'=' | b'/' | b'>')
            }) {
                position += 1;
            }
            if name_start == position {
                return Err(invalid("Некорректный атрибут HTML БДА."));
            }
            let name = source[name_start..position].to_ascii_lowercase();
            while bytes.get(position).is_some_and(u8::is_ascii_whitespace) {
                position += 1;
            }
            let mut value = String::new();
            if bytes.get(position) == Some(&b'=') {
                position += 1;
                while bytes.get(position).is_some_and(u8::is_ascii_whitespace) {
                    position += 1;
                }
                if let Some(quote @ (b'\'' | b'"')) = bytes.get(position).copied() {
                    position += 1;
                    let value_start = position;
                    while bytes.get(position).is_some_and(|byte| *byte != quote) {
                        position += 1;
                    }
                    if position == bytes.len() {
                        return Err(invalid("Незавершённый атрибут HTML БДА."));
                    }
                    value = decode_entities(&source[value_start..position])?;
                    position += 1;
                } else {
                    let value_start = position;
                    while bytes.get(position).is_some_and(|byte| {
                        !byte.is_ascii_whitespace() && !matches!(byte, b'/' | b'>')
                    }) {
                        position += 1;
                    }
                    value = decode_entities(&source[value_start..position])?;
                }
            }
            attributes.push((name, value));
        }
        tokens.push(HtmlToken::Start(tag.clone(), attributes));
        cursor = position;
        if empty {
            tokens.push(HtmlToken::End(tag));
        }
    }
    Ok(tokens)
}

fn normalized_text(parts: &str) -> String {
    parts.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn software_page(data: &[u8], url: &str) -> Result<Vec<Record>, AuthError> {
    let prefix = format!("{BDA_BASE}{SOFTWARE_PATH}?current_page=");
    let page_text = url
        .strip_prefix(&prefix)
        .ok_or_else(|| invalid("Неподдерживаемый URL БДА."))?;
    if page_text.len() > 4 || !digits(page_text, 1, 4) || page_text.starts_with('0') {
        return Err(invalid("Некорректный номер страницы БДА."));
    }
    let page = page_text
        .parse::<u64>()
        .map_err(|_| invalid("Некорректный номер страницы БДА."))?;
    let document = json_document(data, 2 * 1024 * 1024)?;
    let object = document
        .as_object()
        .ok_or_else(|| invalid("БДА вернула неверный JSON-документ."))?;
    let integer = |name: &str| {
        object
            .get(name)
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid(format!("Отсутствует числовое поле БДА: {name}.")))
    };
    let current = integer("current_page")?;
    let per = integer("per_page")?;
    let total = integer("total")?;
    let last = integer("last_page")?;
    if current != page {
        return Err(invalid(
            "БДА вернула неверную страницу ПО и промышленных протоколов.",
        ));
    }
    if !(1..=20).contains(&per)
        || total == 0
        || last != (total + per - 1) / per
        || page == 0
        || page > last
    {
        return Err(invalid(
            "Метаданные страниц ПО и промышленных протоколов БДА изменились.",
        ));
    }
    let rows = object
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("В ответе БДА отсутствует список карточек."))?;
    let expected = std::cmp::min(per, total - (page - 1) * per);
    if rows.len() as u64 != expected {
        return Err(invalid(
            "Страница ПО и промышленных протоколов БДА неполная.",
        ));
    }
    let mut seen = HashSet::new();
    let mut records = Vec::with_capacity(rows.len());
    for row in rows {
        let item = row.as_object().ok_or_else(|| {
            invalid("Неверная запись в разделе ПО и промышленных протоколов БДА.")
        })?;
        let string = |name: &str| {
            item.get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| invalid(format!("Отсутствует строковое поле БДА: {name}.")))
        };
        let id = string("id")?;
        let external = string("code")?;
        let title = string("title")?.trim();
        let valid_code = external.strip_prefix("BDA:").is_some_and(|code| {
            code.split_once('-')
                .is_some_and(|(year, sequence)| digits(year, 4, 4) && digits(sequence, 1, 12))
        });
        if !valid_uuid(id, true)
            || !valid_code
            || title.is_empty()
            || title.chars().count() > 4096
            || !seen.insert(external.to_owned())
        {
            return Err(invalid(
                "Некорректная или повторная карточка ПО и промышленных протоколов БДА.",
            ));
        }
        let fields = SOFTWARE_FIELDS
            .iter()
            .filter_map(|name| {
                item.get(*name)
                    .map(|value| ((*name).to_owned(), value.clone()))
            })
            .collect::<Map<_, _>>();
        let mut references = BTreeSet::new();
        if let Some(source) = fields.get("source_links").and_then(Value::as_str) {
            static REFERENCES: OnceLock<fancy_regex::Regex> = OnceLock::new();
            let pattern = REFERENCES.get_or_init(|| {
                fancy_regex::Regex::new(
                    r"\b(?:CVE-[0-9]{4}-[0-9]{4,19}|BDU:[0-9]{4}-[0-9]{1,12})\b",
                )
                .expect("constant reference pattern")
            });
            for found in pattern.find_iter(source) {
                let found =
                    found.map_err(|_| invalid("Не удалось разобрать ссылки карточки БДА."))?;
                references.insert(found.as_str().to_owned());
            }
        }
        let relationships = references
            .into_iter()
            .take(32)
            .map(|to| json!({"type":"related_to","from":external,"to":to}))
            .collect::<Vec<_>>();
        records.push(Record {
            external_id: external.to_owned(), kind: "industrial_software_vulnerability",
            normalized: json!({"title":title,"description":item.get("description").cloned().unwrap_or(Value::Null),
                "url":format!("{BDA_BASE}/#/vulnerabilities-software/{id}"),"fields":fields,"relationships":relationships}),
        });
    }
    Ok(records)
}

fn bda_card(data: &[u8], url: &str, category: &str) -> Result<Record, AuthError> {
    let (kind, prefix) = match category {
        "vulnerabilities-settings" => ("configuration_weakness", "C"),
        "vulnerabilities-web-apps" => ("web_application_weakness", "W"),
        _ => return Err(invalid("Неподдерживаемая категория БДА.")),
    };
    let mut article_count = 0u32;
    let mut article_open = false;
    let mut suppressed = 0u32;
    let mut section = None::<String>;
    let mut title = String::new();
    let mut external = String::new();
    let mut description = String::new();
    let mut rows = BTreeMap::<String, (String, Vec<(String, String)>)>::new();
    let mut row = None::<(Vec<String>, Vec<(String, String)>)>;
    let mut cell = None::<String>;
    let mut link = None::<(String, String)>;
    for token in html_tokens(data)? {
        match token {
            HtmlToken::Start(tag, attributes) => {
                if tag == "article" {
                    article_open = true;
                    article_count += 1;
                }
                if !article_open {
                    continue;
                }
                if matches!(tag.as_str(), "script" | "style") {
                    suppressed += 1;
                }
                if matches!(tag.as_str(), "h1" | "h2" | "content") {
                    section = Some(tag.clone());
                }
                if tag == "tr" {
                    row = Some((Vec::new(), Vec::new()));
                }
                if tag == "td" {
                    cell = Some(String::new());
                }
                if tag == "a" && cell.is_some() {
                    let href = attributes
                        .iter()
                        .rev()
                        .find(|(name, _)| name == "href")
                        .map(|(_, value)| value.clone())
                        .unwrap_or_default();
                    link = Some((href, String::new()));
                }
            }
            HtmlToken::Text(text) => {
                if !article_open || suppressed > 0 {
                    continue;
                }
                match section.as_deref() {
                    Some("h1") => title.push_str(&text),
                    Some("h2") => external.push_str(&text),
                    Some("content") => description.push_str(&text),
                    _ => {}
                }
                if let Some(value) = cell.as_mut() {
                    value.push_str(&text);
                }
                if let Some((_, label)) = link.as_mut() {
                    label.push_str(&text);
                }
            }
            HtmlToken::End(tag) => {
                if tag == "article" {
                    article_open = false;
                    section = None;
                    continue;
                }
                if !article_open {
                    continue;
                }
                if matches!(tag.as_str(), "script" | "style") {
                    suppressed = suppressed.saturating_sub(1);
                }
                if section.as_deref() == Some(tag.as_str()) {
                    section = None;
                }
                if tag == "td" {
                    if let (Some(value), Some((cells, _))) = (cell.take(), row.as_mut()) {
                        cells.push(normalized_text(&value));
                    }
                }
                if tag == "a" {
                    if let (Some((href, label)), Some((_, links))) = (link.take(), row.as_mut()) {
                        links.push((href, label.trim().to_owned()));
                    }
                }
                if tag == "tr" {
                    if let Some((cells, links)) = row.take() {
                        if cells.len() == 2 {
                            rows.insert(cells[0].clone(), (cells[1].clone(), links));
                        }
                    }
                }
            }
        }
    }
    let title = normalized_text(&title);
    let external = normalized_text(&external);
    let description = normalized_text(&description);
    let valid_external = external
        .strip_prefix(&format!("BDA:{prefix}"))
        .is_some_and(|value| digits(value, 3, 128));
    let types = rows
        .get("Типы ошибок")
        .ok_or_else(|| invalid("В карточке БДА отсутствуют типы ошибок."))?;
    if article_count != 1
        || article_open
        || title.is_empty()
        || description.is_empty()
        || !valid_external
    {
        return Err(invalid("Структура карточки БДА изменилась или неполна."));
    }
    let mut relationships = Vec::new();
    for (href, label) in &types.1 {
        if let Some(number) = label
            .strip_prefix("CWE-")
            .filter(|number| digits(number, 1, 19))
        {
            let number = number
                .parse::<u128>()
                .map_err(|_| invalid("Некорректный идентификатор CWE."))?;
            relationships.push(json!({"type":"related_to","from":external,"to":format!("CWE-{number}"),"url":href}));
        }
    }
    if let Some((_, links)) = rows.get("Примеры записей уязвимостей в БДУ")
    {
        for (href, label) in links {
            if valid_bdu(label) {
                relationships
                    .push(json!({"type":"example_of","from":label,"to":external,"url":href}));
            }
        }
    }
    let fields = rows
        .into_iter()
        .map(|(name, (text, _))| (name, Value::String(text)))
        .collect::<Map<_, _>>();
    Ok(Record {
        external_id: external,
        kind,
        normalized: json!({"title":title,"description":description,"url":url,"relationships":relationships,"fields":fields}),
    })
}

pub(crate) fn bda(data: &[u8], url: &str) -> Result<Vec<Record>, AuthError> {
    if data.len() > 2 * 1024 * 1024 {
        return Err(invalid("Документ БДА превышает допустимый размер."));
    }
    if url.starts_with(&format!("{BDA_BASE}{SOFTWARE_PATH}?")) {
        return software_page(data, url);
    }
    let (category, _) =
        card_url(url).ok_or_else(|| invalid("Неподдерживаемый URL карточки БДА."))?;
    Ok(vec![bda_card(data, url, category)?])
}

pub(crate) fn bda_index(data: &[u8], category: &str) -> Result<Vec<(String, String)>, AuthError> {
    if !matches!(
        category,
        "vulnerabilities-settings" | "vulnerabilities-web-apps"
    ) || data.len() > 8 * 1024 * 1024
    {
        return Err(invalid("Неподдерживаемая категория или размер списка БДА."));
    }
    let prefix = format!("/{category}/");
    let mut cards = BTreeMap::new();
    for token in html_tokens(data)? {
        let HtmlToken::Start(tag, attributes) = token else {
            continue;
        };
        if tag != "a" {
            continue;
        }
        let href = attributes
            .iter()
            .rev()
            .find(|(name, _)| name == "href")
            .map(|(_, value)| value.as_str())
            .unwrap_or("");
        let path = href.strip_prefix(BDA_BASE).unwrap_or(href);
        if let Some(uuid) = path
            .strip_prefix(&prefix)
            .filter(|uuid| valid_uuid(uuid, true))
        {
            cards.insert(
                format!("{category}-{uuid}.html"),
                format!("{BDA_BASE}{prefix}{uuid}"),
            );
        }
    }
    if cards.is_empty() {
        return Err(invalid(format!(
            "В списке БДА {category} не найдено карточек."
        )));
    }
    Ok(cards.into_iter().collect())
}

pub(crate) fn nvd_page(source: &str, data: &[u8]) -> Result<(Value, Vec<Record>), AuthError> {
    let (collection, wrapper, key, kind) = match source {
        "nvd-cve" => ("vulnerabilities", "cve", "id", "vulnerability"),
        "nvd-cpe" => ("products", "cpe", "cpeNameId", "cpe"),
        "nvd-match" => (
            "matchStrings",
            "matchString",
            "matchCriteriaId",
            "cpe_match",
        ),
        _ => return Err(invalid("Неподдерживаемый источник NVD.")),
    };
    let document = json_document(data, 32 * 1024 * 1024)?;
    let object = document
        .as_object()
        .ok_or_else(|| invalid("Некорректный ответ NVD."))?;
    if object.get("version").and_then(Value::as_str) != Some("2.0") {
        return Err(invalid("Неподдерживаемая версия NVD API."));
    }
    let rows = object
        .get(collection)
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("В ответе NVD отсутствует коллекция записей."))?;
    let integer = |name: &str| {
        object
            .get(name)
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid(format!("Некорректное поле пагинации NVD: {name}.")))
    };
    let start = integer("startIndex")?;
    let count = integer("resultsPerPage")?;
    let total = integer("totalResults")?;
    if rows.len() as u64 != count || start.checked_add(count).is_none_or(|end| end > total) {
        return Err(invalid("Несогласованная пагинация NVD."));
    }
    let mut records = Vec::with_capacity(rows.len());
    for row in rows {
        let content = row
            .as_object()
            .and_then(|item| item.get(wrapper))
            .and_then(Value::as_object)
            .ok_or_else(|| invalid("Некорректная обёртка записи NVD."))?;
        let external = content
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("В записи NVD отсутствует идентификатор."))?;
        let external = if kind == "vulnerability" {
            if !valid_cve(external) {
                return Err(invalid("Некорректный идентификатор CVE в NVD."));
            }
            external.to_owned()
        } else {
            if !valid_uuid(external, false) {
                return Err(invalid("Некорректный UUID записи NVD."));
            }
            external.to_ascii_lowercase()
        };
        records.push(Record {
            external_id: external,
            kind,
            normalized: Value::Object(content.clone()),
        });
    }
    Ok((document, records))
}

fn cve_validator(version: &str) -> Result<&'static jsonschema::Validator, AuthError> {
    static V5_0: OnceLock<Result<jsonschema::Validator, String>> = OnceLock::new();
    static V5_1: OnceLock<Result<jsonschema::Validator, String>> = OnceLock::new();
    static V5_2: OnceLock<Result<jsonschema::Validator, String>> = OnceLock::new();
    let (slot, schema) = match version {
        "5.0" => (
            &V5_0,
            include_str!("../../contracts/upstream/cve/5.0.0.json"),
        ),
        "5.1" | "5.1.1" => (
            &V5_1,
            include_str!("../../contracts/upstream/cve/5.1.1.json"),
        ),
        "5.2" | "5.2.0" => (
            &V5_2,
            include_str!("../../contracts/upstream/cve/5.2.0.json"),
        ),
        _ => return Err(invalid("Неподдерживаемая версия CVE Program.")),
    };
    slot.get_or_init(|| {
        let schema = serde_json::from_str(schema).map_err(|error| error.to_string())?;
        jsonschema::draft7::options()
            .should_validate_formats(false)
            .offline()
            .build(&schema)
            .map_err(|error| error.to_string())
    })
    .as_ref()
    .map_err(|error| {
        eprintln!("Embedded CVE schema error: {error}");
        AuthError::Unavailable
    })
}

pub(crate) fn cve(data: &[u8]) -> Result<Record, AuthError> {
    let document = json_document(data, 4 * 1024 * 1024)?;
    let object = document
        .as_object()
        .ok_or_else(|| invalid("Ожидалась запись CVE Program."))?;
    if object.get("dataType").and_then(Value::as_str) != Some("CVE_RECORD") {
        return Err(invalid("Ожидался CVE Program CVE_RECORD."));
    }
    let version = object
        .get("dataVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("В записи CVE отсутствует dataVersion."))?;
    let validator = cve_validator(version)?;
    if let Some(error) = validator.iter_errors(&document).next() {
        let path = error.instance_path().to_string();
        return Err(invalid(format!(
            "Запись CVE Program не соответствует схеме: {}",
            if path.is_empty() { "document" } else { &path }
        )));
    }
    let metadata = object
        .get("cveMetadata")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("В записи CVE отсутствуют метаданные."))?;
    let external = metadata
        .get("cveId")
        .and_then(Value::as_str)
        .filter(|value| valid_cve(value))
        .ok_or_else(|| invalid("Некорректный идентификатор CVE Program."))?;
    let state = metadata
        .get("state")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("В записи CVE отсутствует состояние."))?;
    let containers = object
        .get("containers")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("В записи CVE отсутствуют контейнеры."))?;
    let cna = containers
        .get("cna")
        .cloned()
        .ok_or_else(|| invalid("В записи CVE отсутствует CNA-контейнер."))?;
    let mut groups = vec![json!({"origin":"cna","data":cna})];
    if let Some(adp) = containers.get("adp").and_then(Value::as_array) {
        for item in adp {
            let provider = item
                .get("providerMetadata")
                .and_then(|value| value.get("shortName"))
                .and_then(Value::as_str);
            let origin = if item.get("title").and_then(Value::as_str)
                == Some("CVE Program Container")
                && provider == Some("CVE")
            {
                "cve_program"
            } else {
                "adp"
            };
            groups.push(json!({"origin":origin,"data":item}));
        }
    }
    Ok(Record {
        external_id: external.to_owned(),
        kind: "vulnerability",
        normalized: json!({
            "state":state,"data_version":version,"metadata":metadata,"containers":groups,
        }),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn strict_json_rejects_nested_duplicate_keys_and_unbounded_numbers() {
        assert!(super::json_document(br#"{"outer":{"same":1,"same":2}}"#, 4096).is_err());
        assert!(super::json_document(br#"{"value":1e999}"#, 4096).is_err());
        assert_eq!(
            super::json_document(br#"{"value":3.2e0}"#, 4096).unwrap()["value"],
            3.2
        );
    }

    #[test]
    fn bda_card_preserves_cwe_and_reverse_bdu_relationships() {
        let page = r#"<article><h1>Синтетическая карточка</h1><h2>BDA:W999</h2>
        <content>Учебные &amp; проверенные данные</content><table>
        <tr><td>Типы ошибок</td><td><a href="https://cwe.mitre.org/">CWE-0284</a></td></tr>
        <tr><td>Примеры записей уязвимостей в БДУ</td><td>
        <a href="https://bdu.fstec.ru/vul/2099-00001">BDU:2099-00001</a></td></tr></table></article>"#;
        let records = super::bda(page.as_bytes(), "https://bduasutp.fstec.ru/vulnerabilities-web-apps/856f8649-20ea-4719-8c0d-81926433ab09").unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].external_id, "BDA:W999");
        assert_eq!(records[0].kind, "web_application_weakness");
        assert_eq!(
            records[0].normalized["description"],
            "Учебные & проверенные данные"
        );
        assert_eq!(records[0].normalized["relationships"][0]["to"], "CWE-284");
        assert_eq!(
            records[0].normalized["relationships"][1]["type"],
            "example_of"
        );
        assert_eq!(
            records[0].normalized["relationships"][1]["from"],
            "BDU:2099-00001"
        );
        assert!(super::bda(b"<html>Changed layout</html>", "https://bduasutp.fstec.ru/vulnerabilities-web-apps/856f8649-20ea-4719-8c0d-81926433ab09").is_err());
    }

    #[test]
    fn bda_software_checks_page_metadata_and_typed_references() {
        let data = r#"{"current_page":2,"per_page":1,"last_page":2,"total":2,"data":[{
            "id":"aaaaaaaa-aaaa-aaaa-aaaa-000000000002","code":"BDA:2099-002","title":"Синтетическая карточка",
            "source_links":"CVE-2099-0001 и BDU:2099-00001"}]}"#;
        let url =
            "https://bduasutp.fstec.ru/bdu-service/api/v1/software-vulnerabilities?current_page=2";
        let records = super::bda(data.as_bytes(), url).unwrap();
        assert_eq!(records[0].external_id, "BDA:2099-002");
        assert_eq!(records[0].kind, "industrial_software_vulnerability");
        let references = records[0].normalized["relationships"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["to"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(references, ["BDU:2099-00001", "CVE-2099-0001"]);
        assert!(
            super::bda(
                br#"{"current_page":2,"per_page":1,"last_page":3,"total":3,"data":[]}"#,
                url
            )
            .is_err()
        );
    }

    #[test]
    fn bda_index_accepts_only_the_requested_official_category() {
        let card = "https://bduasutp.fstec.ru/vulnerabilities-settings/f1646ba6-d934-43d2-807a-b7053e0befb9";
        let page = format!(
            r#"<a href="{card}">Карточка</a><a href="{card}">Дубликат</a>
            <a href="https://example.invalid/vulnerabilities-settings/f1646ba6-d934-43d2-807a-b7053e0befb9">Другой сайт</a>
            <a href="https://bduasutp.fstec.ru/vulnerabilities-web-apps/856f8649-20ea-4719-8c0d-81926433ab09">Другая категория</a>"#
        );
        let records = super::bda_index(page.as_bytes(), "vulnerabilities-settings").unwrap();
        assert_eq!(
            records,
            [(
                "vulnerabilities-settings-f1646ba6-d934-43d2-807a-b7053e0befb9.html".into(),
                card.into()
            )]
        );
        assert!(super::bda_index(page.as_bytes(), "unknown-category").is_err());
    }

    #[test]
    fn nvd_preserves_records_and_rejects_inconsistent_pagination() {
        let data = br#"{"version":"2.0","startIndex":0,"resultsPerPage":1,"totalResults":1,
            "vulnerabilities":[{"cve":{"id":"CVE-2099-0001","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":3.2e0}}]}}}]}"#;
        let (page, records) = super::nvd_page("nvd-cve", data).unwrap();
        assert_eq!(records[0].external_id, "CVE-2099-0001");
        assert_eq!(
            records[0].normalized["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"],
            3.2
        );
        assert_eq!(page["totalResults"], 1);
        assert!(super::nvd_page("nvd-cve", br#"{"version":"2.0","vulnerabilities":[],"startIndex":1,"resultsPerPage":1,"totalResults":500}"#).is_err());
        let cpe = br#"{"version":"2.0","startIndex":0,"resultsPerPage":1,"totalResults":1,
            "products":[{"cpe":{"cpeNameId":"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"}}]}"#;
        let (_, records) = super::nvd_page("nvd-cpe", cpe).unwrap();
        assert_eq!(
            records[0].external_id,
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        );
    }

    #[test]
    fn cve_program_uses_embedded_draft7_schemas_and_normalizes_containers() {
        let data = br#"{"dataType":"CVE_RECORD","dataVersion":"5.1.1",
            "cveMetadata":{"cveId":"CVE-2099-0001","assignerOrgId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","state":"PUBLISHED"},
            "containers":{"cna":{"providerMetadata":{"orgId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","shortName":"Example"},"descriptions":[{"lang":"en","value":"Synthetic test"}],
                "affected":[{"vendor":"Example","product":"Mock","versions":[{"version":"1","status":"affected"}]}],
                "references":[{"url":"https://example.invalid/advisory"}]}}}"#;
        let record = super::cve(data).unwrap();
        assert_eq!(record.external_id, "CVE-2099-0001");
        assert_eq!(record.normalized["containers"][0]["origin"], "cna");
        assert!(super::cve(br#"{"dataType":"CVE_RECORD","dataVersion":"99.0"}"#).is_err());
        assert!(super::cve(br#"{"dataType":"CVE_RECORD","dataVersion":"5.1.1"}"#).is_err());
    }
}
