//! Wrap in the embedded font's own advance units. Use the same measurements
//! when reserving space for a short section and when drawing it.
use std::cell::Cell;
use ttf_parser::Face;

pub(super) struct Metrics<'a> {
    face: Face<'a>,
    // Basic Latin, common European alphabets and Cyrillic. Do not grow a
    // document-sized cache for arbitrary input.
    widths: Box<[Cell<Option<u16>>]>,
}

impl<'a> Metrics<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Option<Self> {
        let face = Face::parse(bytes, 0).ok()?;
        Some(Self {
            face,
            widths: vec![Cell::new(None); 0x500].into_boxed_slice(),
        })
    }

    fn advance(&self, ch: char) -> u32 {
        let entry = self.widths.get(ch as usize);
        if let Some(width) = entry.and_then(Cell::get) {
            return u32::from(width);
        }
        let width = self
            .face
            .glyph_index(ch)
            .and_then(|id| self.face.glyph_hor_advance(id))
            .unwrap_or_else(|| self.face.units_per_em());
        if let Some(entry) = entry {
            entry.set(Some(width));
        }
        u32::from(width)
    }

    fn limit(&self, mm: f32, points: f32) -> u32 {
        let units = f32::from(self.face.units_per_em());
        (mm * 72.0 / 25.4 * units / points).floor().max(1.) as u32
    }

    pub(super) fn lines(&self, value: &str, mm: f32, points: f32) -> Vec<String> {
        wrap(value, self.limit(mm, points), |ch| self.advance(ch))
    }
}

pub(super) fn wrap(value: &str, limit: u32, width: impl Fn(char) -> u32) -> Vec<String> {
    let mut lines = Vec::new();
    for paragraph in value.split('\n') {
        let initial = lines.len();
        let mut current = String::new();
        let mut used = 0u32;
        let mut last_space = None;
        for ch in paragraph.trim().chars() {
            let ch = if ch.is_whitespace() { ' ' } else { ch };
            if current.is_empty() && ch == ' ' {
                continue;
            }
            let advance = width(ch);
            used = used.saturating_add(advance);
            if ch == ' ' {
                last_space = Some((current.len(), used));
            }
            current.push(ch);
            if used < limit {
                continue;
            }
            if let Some((index, at_break)) = last_space.take() {
                lines.push(current[..index].trim_end().to_owned());
                current = current.split_off(index + 1);
                used -= at_break;
            }
            if used >= limit {
                if used > limit && current.len() > ch.len_utf8() {
                    current.pop();
                    lines.push(std::mem::take(&mut current));
                    current.push(ch);
                    used = advance;
                } else {
                    lines.push(std::mem::take(&mut current));
                    used = 0;
                }
            }
        }
        if !current.is_empty() || lines.len() == initial {
            lines.push(current.trim_end().to_owned());
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn line_breaks_respect_byte_boundaries_and_preserve_content() {
        let even = |text: &str, limit| wrap(text, limit, |_| 1);
        assert_eq!(even("ABC\n\nD", 3), ["ABC", "", "D"]);
        assert_eq!(even(" 🐘🐘🐘 ", 2), ["🐘🐘", "🐘"]);
        assert_eq!(wrap("WЖW", 5, |_| 3), ["W", "Ж", "W"]);
        assert_eq!(wrap("   ", 1, |_| 1), [""]);
        assert_eq!(wrap("Шa", 1, |_| 3), ["Ш", "a"]);
    }

    #[test]
    fn short_sections_reserve_space_and_large_tables_can_still_flow() {
        use super::super::{PdfBlock, PdfStyle, section_space, table_widths};
        let bytes = std::fs::read(super::super::pdf_font_path().unwrap()).unwrap();
        let metrics = Metrics::new(&bytes).unwrap();
        let blocks = [
            PdfBlock::Text(PdfStyle::Body, "source one\nhash\nstamp".into()),
            PdfBlock::Text(PdfStyle::Body, "source two\nhash\nstamp".into()),
            PdfBlock::Text(PdfStyle::Section, "Next".into()),
            PdfBlock::Text(PdfStyle::Body, "irrelevant".repeat(5000)),
        ];
        assert!((section_space(&blocks, &metrics) - 28.8).abs() < 0.01);
        let table = |n: usize| PdfBlock::Table {
            columns: vec!["Узел".into(), "Профиль".into()],
            rows: vec![vec!["Тест".into(), "Запись".into()]; n],
            widths: vec![80., 98.],
        };
        assert!((section_space(&[table(5)], &metrics) - 34.2).abs() < 0.01);
        assert!(section_space(&[table(150)], &metrics) < 20.);
        assert!(table_widths(&[1., f32::INFINITY]).is_none());
        assert!(table_widths(&[0., 1.]).is_none());
    }

    #[test]
    fn measured_width_keeps_full_run_names_and_identifiers_inside_margins() {
        let bytes = std::fs::read(super::super::pdf_font_path().unwrap()).unwrap();
        let metrics = Metrics::new(&bytes).unwrap();
        for name in [
            "Ш".repeat(78) + "Конец",
            "W".repeat(88) + "End",
            "abcdef0123456789".repeat(8),
            "i".repeat(120),
            "Том 1 · ".to_string() + &"Ж".repeat(98) + " 123",
        ] {
            for (mm, pt) in [(177.0, 10.0), (58.0, 8.0), (24.0, 8.0)] {
                let lines = metrics.lines(&name, mm, pt);
                let squash = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
                assert_eq!(squash(&lines.concat()), squash(&name));
                for line in lines {
                    let width: u32 = line.chars().map(|c| metrics.advance(c)).sum();
                    assert!(width <= metrics.limit(mm, pt));
                }
            }
        }
        assert!(metrics.lines(&"Ш".repeat(75), 177.0, 10.0).len() > 1);
        assert_eq!(metrics.lines(&"i".repeat(75), 177.0, 10.0).len(), 1);
    }
}
