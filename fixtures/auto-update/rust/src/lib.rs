pub fn accepts_label(value: &str) -> bool {
    regex::Regex::new(r"^[a-z]+-[0-9]+$").unwrap().is_match(value)
}

#[test]
fn checks_labels() {
    assert!(accepts_label("guard-42"));
    assert!(!accepts_label("guard"));
}
