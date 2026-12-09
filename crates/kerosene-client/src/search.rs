//! Name search: substring, case- and diacritic-insensitive ("cicek"
//! finds "Çiçek.jpg"), done by the client over its own records.

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

/// The search form of a name: compatibility-decomposed, marks dropped,
/// lowercase. Dotless ı and dotted İ fold to i too.
pub fn fold(s: &str) -> String {
    s.nfkd()
        .filter(|c| !is_combining_mark(*c))
        .flat_map(char::to_lowercase)
        .map(|c| if c == 'ı' { 'i' } else { c })
        .collect()
}

/// True if the folded `name` contains the folded `query`.
pub fn matches(folded_name: &str, folded_query: &str) -> bool {
    folded_name.contains(folded_query)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folding() {
        assert!(matches(&fold("Çiçek Bahçesi.JPG"), &fold("cicek bah")));
        assert!(matches(&fold("ILIK su"), &fold("ılık")));
        assert!(matches(&fold("İstanbul"), &fold("istan")));
        assert!(matches(&fold("re\u{301}sume\u{301}.pdf"), &fold("résumé")));
        assert!(!matches(&fold("notes.txt"), &fold("photo")));
    }
}
