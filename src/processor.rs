use std::borrow::Cow;

use crate::patterns::{Patterns, PATTERNS};

pub struct Processor {
    patterns: &'static Patterns,
    in_pem_block: bool,
}

impl Processor {
    pub fn new() -> Self {
        Processor {
            patterns: &PATTERNS,
            in_pem_block: false,
        }
    }

    pub fn process_line<'a>(&mut self, line: &'a str) -> Cow<'a, str> {
        // PEM state machine
        if self.in_pem_block {
            if self.patterns.pem_end.is_match(line) {
                self.in_pem_block = false;
            }
            // Suppress all content lines and the END marker
            return Cow::Borrowed("");
        }
        if self.patterns.pem_begin.is_match(line) {
            self.in_pem_block = true;
            return Cow::Owned("<BLITZ>".into());
        }

        // Inline pattern replacement — avoid allocation on clean lines
        let mut result: Cow<str> = Cow::Borrowed(line);
        for (re, replacement) in &self.patterns.inline {
            match re.replace_all(&result, *replacement) {
                Cow::Borrowed(_) => {}
                Cow::Owned(s) => result = Cow::Owned(s),
            }
        }
        result
    }
}
