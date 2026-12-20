//! Percent-decoding of a form body for the decision backend (`decode_form_body`).
//!
//! The backend reads the decoded text, so a page of Japanese fits in `inspect_body` in a
//! third of the bytes. Decoding is for reading only: nothing that changes how the body is
//! parsed, or that hides text from a reader, is ever decoded.

/// Decodes the percent-escapes of a form body that are safe to read, and `+` as a space.
///
/// The parameter separators (`&` and `;`) and the `=` that ends a name are never produced
/// by decoding, so the parameters keep their names and values. Escapes that stand for a
/// separator, `%`, `+`, a control character other than TAB, LF and CR, a character a reader
/// does not see, or bytes that are not valid UTF-8 are left as they were written.
/// Consecutive escapes are read together as UTF-8, so only their valid characters are
/// decoded. A decoded hex digit that would complete a `%` written before it stays escaped.
pub(crate) fn decode_form(text: &str) -> String {
    let mut decoded = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let bytes: Vec<u8> = if c == '%' {
            rest.as_bytes()
                .as_chunks::<3>()
                .0
                .iter()
                .copied()
                .map_while(escape_byte)
                .collect()
        } else {
            Vec::new()
        };
        if bytes.is_empty() {
            decoded.push(if c == '+' { ' ' } else { c });
            rest = rest.strip_prefix(c).unwrap_or_default();
            continue;
        }
        let (mut escapes, after) = rest.split_at_checked(bytes.len() * 3).unwrap_or_default();
        for chunk in bytes.utf8_chunks() {
            for c in chunk.valid().chars() {
                let original = take_escapes(&mut escapes, c.len_utf8());
                if keeps_escaped(c) || would_join_percent(&decoded, c) {
                    decoded.push_str(original);
                } else {
                    decoded.push(c);
                }
            }
            decoded.push_str(take_escapes(&mut escapes, chunk.invalid().len()));
        }
        rest = after;
    }
    decoded
}

/// Whether a hex digit appended to `decoded` would complete a `%` into a new escape.
///
/// A `%` in the output is either the start of an escape that was kept, which is always
/// written whole and so ends in two hex digits, or a `%` that did not start an escape.
/// So the output ends in a `%` that is still open when its last character is `%`, or when
/// its last two characters are `%` and a hex digit.
fn would_join_percent(decoded: &str, c: char) -> bool {
    let mut end = decoded.chars().rev();
    c.is_ascii_hexdigit()
        && match (end.next(), end.next()) {
            (Some('%'), _) => true,
            (Some(last), Some('%')) => last.is_ascii_hexdigit(),
            _ => false,
        }
}

/// The byte that a `%XX` escape stands for, or `None` when `chunk` is not an escape.
fn escape_byte(chunk: [u8; 3]) -> Option<u8> {
    match chunk {
        [b'%', high, low] => Some((hex_digit(high)? << 4) | hex_digit(low)?),
        _ => None,
    }
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

/// Removes the escapes of the first `count` bytes from `escapes` and returns their text.
fn take_escapes<'a>(escapes: &mut &'a str, count: usize) -> &'a str {
    let (taken, rest) = escapes
        .split_at_checked(count * 3)
        .unwrap_or((*escapes, ""));
    *escapes = rest;
    taken
}

/// Whether a character stays escaped: it separates or marks parts of a form, it is a
/// control character that is not a line break or TAB, or the reader could not see it.
fn keeps_escaped(c: char) -> bool {
    matches!(c, '&' | ';' | '=' | '%' | '+')
        || (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        || is_invisible(c)
}

/// Whether a character is one that a reader does not see: the Unicode characters that are
/// `Default_Ignorable_Code_Point`, the line and paragraph separators, and the interlinear
/// annotation marks.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;
    use rstest::rstest;

    use super::*;
    use crate::backend::sanitize::test_helpers::finishes_within;

    #[rstest]
    #[case::japanese("content=%E3%81%82%E3%81%84", "content=あい")]
    #[case::plus_is_a_space("a=1+2", "a=1 2")]
    #[case::ascii_punctuation("a=%3Cscript%3E", "a=<script>")]
    #[case::lowercase_hex_ascii("a=%2f%3a", "a=/:")]
    #[case::lowercase_hex_multibyte("a=%e3%81%82", "a=あ")]
    #[case::ampersand_stays("a=1%26b%3D2", "a=1%26b%3D2")]
    #[case::percent_stays("a=100%25", "a=100%25")]
    #[case::plus_sign_stays("a=1%2B1", "a=1%2B1")]
    #[case::semicolon_stays("a=x%3By", "a=x%3By")]
    #[case::equals_keeps_its_case("a=%3d", "a=%3d")]
    #[case::controls_stay("a=%00%07%7F", "a=%00%07%7F")]
    #[case::line_breaks_and_tab_are_decoded("a=l1%0D%0Al2%09t", "a=l1\r\nl2\tt")]
    #[case::c1_control_stays("a=%C2%80", "a=%C2%80")]
    #[case::zero_width_space_stays("a=%E2%80%8B", "a=%E2%80%8B")]
    #[case::right_to_left_override_stays("a=%E2%80%AE", "a=%E2%80%AE")]
    #[case::tag_character_stays("a=%F3%A0%80%81", "a=%F3%A0%80%81")]
    #[case::ideographic_space_is_decoded("a=%E3%80%80", "a=\u{3000}")]
    #[case::invalid_bytes_stay("a=%FF%FE", "a=%FF%FE")]
    #[case::truncated_sequence_stays("a=%E3%81", "a=%E3%81")]
    #[case::overlong_stays("a=%C0%AF", "a=%C0%AF")]
    #[case::surrogate_stays("a=%ED%A0%80", "a=%ED%A0%80")]
    #[case::valid_part_of_a_run_is_decoded("a=%E3%81%82%E3", "a=あ%E3")]
    #[case::delimiter_inside_a_run_stays("a=%E3%81%82%26%E3%81%84", "a=あ%26い")]
    #[case::four_byte_character("a=%F0%9F%98%80", "a=😀")]
    #[case::malformed_escapes_stay("a=%zz%4", "a=%zz%4")]
    #[case::lone_percent_stays("a=%", "a=%")]
    #[case::raw_character_before_a_stray_byte("a=あ%81", "a=あ%81")]
    #[case::bracketed_name("data%5Bwp_autosave%5D%5Bcontent%5D=x", "data[wp_autosave][content]=x")]
    #[case::semicolon_and_bare_name("a=1;b=%E3%81%82&c", "a=1;b=あ&c")]
    #[case::redacted_value_is_kept("password=[REDACTED]&t=%E3%81%82", "password=[REDACTED]&t=あ")]
    #[case::text_without_a_name("%E3%81%82", "あ")]
    #[case::empty("", "")]
    #[case::digit_after_a_stray_percent_stays_escaped("a=%3%34", "a=%3%34")]
    #[case::digit_right_after_a_stray_percent_stays_escaped("a=%%34", "a=%%34")]
    #[case::digit_after_other_text_is_decoded("a=x%34", "a=x4")]
    #[case::digit_after_a_kept_escape_is_decoded("a=%%25%34", "a=%%254")]
    #[case::digit_after_a_stray_percent_and_a_non_digit_is_decoded("a=%x%34", "a=%x4")]
    #[case::digit_after_a_stray_percent_digit_and_a_letter_is_decoded("a=%3x%34", "a=%3x4")]
    #[case::non_digit_letter_after_a_stray_percent_is_decoded("a=%%47", "a=%G")]
    #[case::non_hex_after_a_stray_percent_is_decoded("a=%%3A", "a=%:")]
    fn form_text_is_decoded_for_reading(#[case] text: &str, #[case] expected: &str) {
        assert_eq!(decode_form(text), expected);
    }

    #[rstest]
    #[case::ampersand('&')]
    #[case::semicolon(';')]
    #[case::equals('=')]
    #[case::percent('%')]
    #[case::plus('+')]
    #[case::nul('\u{0}')]
    #[case::unit_separator('\u{1F}')]
    #[case::delete('\u{7F}')]
    #[case::next_line('\u{85}')]
    #[case::soft_hyphen('\u{AD}')]
    #[case::arabic_letter_mark('\u{61C}')]
    #[case::mongolian_vowel_separator('\u{180E}')]
    #[case::zero_width_first('\u{200B}')]
    #[case::right_to_left_mark('\u{200F}')]
    #[case::embedding_first('\u{202A}')]
    #[case::override_last('\u{202E}')]
    #[case::line_separator('\u{2028}')]
    #[case::paragraph_separator('\u{2029}')]
    #[case::word_joiner('\u{2060}')]
    #[case::invisible_times_last('\u{2064}')]
    #[case::isolate_first('\u{2066}')]
    #[case::digit_shape_last('\u{206F}')]
    #[case::byte_order_mark('\u{FEFF}')]
    #[case::annotation_first('\u{FFF9}')]
    #[case::annotation_last('\u{FFFB}')]
    #[case::variation_selector_first('\u{FE00}')]
    #[case::variation_selector_last('\u{FE0F}')]
    #[case::tag_first('\u{E0000}')]
    #[case::tag_last('\u{E007F}')]
    #[case::variation_selector_supplement_first('\u{E0100}')]
    #[case::variation_selector_supplement_last('\u{E01EF}')]
    #[case::combining_grapheme_joiner('\u{034F}')]
    #[case::hangul_choseong_filler('\u{115F}')]
    #[case::hangul_jungseong_filler('\u{1160}')]
    #[case::khmer_inherent_vowel_first('\u{17B4}')]
    #[case::khmer_inherent_vowel_last('\u{17B5}')]
    #[case::mongolian_selector_first('\u{180B}')]
    #[case::mongolian_selector_last('\u{180F}')]
    #[case::reserved_in_the_format_range('\u{2065}')]
    #[case::hangul_filler('\u{3164}')]
    #[case::halfwidth_hangul_filler('\u{FFA0}')]
    #[case::reserved_format_first('\u{FFF0}')]
    #[case::reserved_format_last('\u{FFF8}')]
    #[case::shorthand_format_first('\u{1BCA0}')]
    #[case::shorthand_format_last('\u{1BCA3}')]
    #[case::musical_beam_first('\u{1D173}')]
    #[case::musical_phrase_last('\u{1D17A}')]
    #[case::unassigned_tag_range_start('\u{E0080}')]
    #[case::unassigned_tag_range_gap('\u{E00FF}')]
    #[case::unassigned_after_supplement('\u{E01F0}')]
    #[case::unassigned_tag_range_end('\u{E0FFF}')]
    fn escaped_character_stays_as_written(#[case] c: char) {
        let escaped = escaped(c, false);
        assert_eq!(decode_form(&format!("a={escaped}")), format!("a={escaped}"));
    }

    #[rstest]
    #[case::before_soft_hyphen('\u{AC}')]
    #[case::after_soft_hyphen('\u{AE}')]
    #[case::before_combining_grapheme_joiner('\u{34E}')]
    #[case::after_combining_grapheme_joiner('\u{350}')]
    #[case::before_arabic_letter_mark('\u{61B}')]
    #[case::after_arabic_letter_mark('\u{61D}')]
    #[case::before_hangul_choseong_filler('\u{115E}')]
    #[case::after_hangul_jungseong_filler('\u{1161}')]
    #[case::before_khmer_inherent_vowel('\u{17B3}')]
    #[case::after_khmer_inherent_vowel('\u{17B6}')]
    #[case::before_mongolian_selector('\u{180A}')]
    #[case::after_mongolian_selector('\u{1810}')]
    #[case::before_zero_width_space('\u{200A}')]
    #[case::after_right_to_left_mark('\u{2010}')]
    #[case::before_line_separator('\u{2027}')]
    #[case::after_override('\u{202F}')]
    #[case::before_word_joiner('\u{205F}')]
    #[case::after_digit_shapes('\u{2070}')]
    #[case::before_hangul_filler('\u{3163}')]
    #[case::after_hangul_filler('\u{3165}')]
    #[case::before_variation_selector('\u{FDFF}')]
    #[case::after_variation_selector('\u{FE10}')]
    #[case::before_halfwidth_hangul_filler('\u{FF9F}')]
    #[case::after_halfwidth_hangul_filler('\u{FFA1}')]
    #[case::before_reserved_format('\u{FFEF}')]
    #[case::after_annotations('\u{FFFC}')]
    #[case::before_shorthand_format('\u{1BC9F}')]
    #[case::after_shorthand_format('\u{1BCA4}')]
    #[case::before_musical_beam('\u{1D172}')]
    #[case::after_musical_phrase('\u{1D17B}')]
    #[case::before_tags('\u{DFFFF}')]
    #[case::after_default_ignorable_tags('\u{E1000}')]
    #[case::tab('\t')]
    #[case::ordinary_letter('あ')]
    fn neighbours_of_the_escaped_characters_are_decoded(#[case] c: char) {
        let escaped = escaped(c, true);
        assert_eq!(decode_form(&format!("a={escaped}")), format!("a={c}"));
    }

    /// The `%XX` escapes of the UTF-8 bytes of `c`, in capitals or in lower case.
    fn escaped(c: char, uppercase: bool) -> String {
        let text = percent_encoding::percent_encode(
            c.to_string().as_bytes(),
            percent_encoding::NON_ALPHANUMERIC,
        )
        .to_string();
        if uppercase { text } else { text.to_lowercase() }
    }

    fn form_pairs(text: &str) -> Vec<(String, String)> {
        form_urlencoded::parse(text.as_bytes())
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect()
    }

    fn form_text() -> impl Strategy<Value = String> {
        let piece = prop_oneof![
            "[a-zA-Z0-9 ]{1,4}",
            "%[0-9a-fA-F]{2}",
            Just("%".to_owned()),
            Just("+".to_owned()),
            Just("&".to_owned()),
            Just("=".to_owned()),
            Just(";".to_owned()),
            "[0-9a-fA-F]",
            Just("あ".to_owned()),
            Just("é😀".to_owned()),
            Just("%E3%81%82".to_owned()),
            Just("%E3%85%A4".to_owned()),
            Just("%F0%9F%98%80".to_owned()),
            Just("%E2%80%8B".to_owned()),
            Just("%C2%80".to_owned()),
            Just("%ED%A0%80".to_owned()),
            Just("%E3%81".to_owned()),
        ];
        prop::collection::vec(piece, 0..24).prop_map(|pieces| pieces.concat())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        #[test]
        fn decoding_keeps_the_names_and_values_a_form_parser_reads(text in form_text()) {
            prop_assert_eq!(form_pairs(&decode_form(&text)), form_pairs(&text));
        }

        #[test]
        fn decoding_twice_changes_nothing_more(text in form_text()) {
            let once = decode_form(&text);
            prop_assert_eq!(decode_form(&once), once);
        }

        #[test]
        fn decoding_never_makes_the_text_longer(text in form_text()) {
            prop_assert!(decode_form(&text).len() <= text.len());
        }

        #[test]
        fn any_text_keeps_its_form_pairs_and_length(text in "\\PC{0,64}") {
            let decoded = decode_form(&text);
            prop_assert_eq!(form_pairs(&decoded), form_pairs(&text));
            prop_assert!(decoded.len() <= text.len());
        }
    }

    #[rstest]
    #[case::percent_signs("%".repeat(600_000))]
    #[case::truncated_sequences("%E3".repeat(200_000))]
    #[case::valid_sequences("%E3%81%82".repeat(70_000))]
    #[case::stray_percent_and_digit("%3".repeat(300_000))]
    #[case::stray_percent_before_escapes("%%34".repeat(150_000))]
    fn long_text_is_decoded_in_linear_time(#[case] text: String) {
        let length = text.len();
        let decoded = finishes_within(Duration::from_secs(10), move || decode_form(&text));
        assert!(decoded.len() <= length);
    }
}
