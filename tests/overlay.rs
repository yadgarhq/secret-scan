//! SS1: `rules/overlay.toml`, the only place the vendored rule set differs.

use regex::bytes::RegexBuilder;

const GITLEAKS: &str = include_str!("../rules/gitleaks.toml");
const OVERLAY: &str = include_str!("../rules/overlay.toml");

fn compiles(pattern: &str) -> bool {
    RegexBuilder::new(pattern).unicode(false).build().is_ok()
}

fn table(text: &str) -> toml::Table {
    text.parse().expect("TOML parses")
}

fn strings(value: &toml::Value) -> Vec<&str> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|v| v.as_str().expect("string"))
        .collect()
}

/// The allowlist regexes at a patch's place: the global allowlist, or one
/// allowlist of one rule.
fn place_regexes<'a>(file: &'a toml::Table, patch: &toml::Table) -> Vec<&'a str> {
    match patch.get("rule").and_then(toml::Value::as_str) {
        None => strings(&file["allowlist"]["regexes"]),
        Some(id) => {
            let rule = file["rules"]
                .as_array()
                .expect("[[rules]]")
                .iter()
                .find(|r| r["id"].as_str() == Some(id))
                .unwrap_or_else(|| panic!("rule {id} exists"));
            let index = usize::try_from(patch["allowlist"].as_integer().expect("allowlist"))
                .expect("index");
            strings(&rule["allowlists"][index]["regexes"])
        }
    }
}

#[test]
fn four_patches_each_match_once_and_compile_once_patched() {
    let file = table(GITLEAKS);
    let overlay = table(OVERLAY);
    let patches = overlay["patches"].as_array().expect("[[patches]]");
    assert_eq!(patches.len(), 4);

    let mut places = Vec::new();
    for patch in patches {
        let patch = patch.as_table().expect("table");
        let name = patch["name"].as_str().expect("name");
        let original = patch["original"].as_str().expect("original");
        let replacement = patch["replacement"].as_str().expect("replacement");

        let found = place_regexes(&file, patch)
            .iter()
            .filter(|r| **r == original)
            .count();
        assert_eq!(found, 1, "patch {name}: original found {found} times");
        assert!(!compiles(original), "patch {name}: original compiles");
        assert!(compiles(replacement), "patch {name}: replacement fails");
        assert_eq!(
            replacement.replace(r"\{", "{").replace(r"\}", "}"),
            original,
            "patch {name}: replacement differs by more than brace escapes"
        );
        places.push(patch.get("rule").and_then(toml::Value::as_str));
    }
    places.sort_unstable();
    assert_eq!(
        places,
        [None, None, Some("curl-auth-user"), Some("generic-api-key")]
    );
}

#[test]
fn the_uuid_allow_is_for_generic_api_key_and_matches_only_a_whole_uuid() {
    let overlay = table(OVERLAY);
    let allows = overlay["allows"].as_array().expect("[[allows]]");
    assert_eq!(allows.len(), 1);
    let allow = &allows[0];
    assert_eq!(allow["rule"].as_str(), Some("generic-api-key"));
    assert_eq!(allow["regexTarget"].as_str(), Some("secret"));
    let regexes = strings(&allow["regexes"]);
    assert_eq!(regexes.len(), 1);
    let uuid = RegexBuilder::new(regexes[0])
        .unicode(false)
        .build()
        .expect("compiles");

    let canonical = ["01a2a853", "2b42", "7126", "8df3", "74ea9a787ac2"].join("-");
    assert!(uuid.is_match(canonical.as_bytes()));
    assert!(uuid.is_match(canonical.to_uppercase().as_bytes()));
    let sha40 = "83d9cd684c87d95d656c1458ef04895a7f1cbd8e";
    assert!(!uuid.is_match(sha40.as_bytes()));
    assert!(!uuid.is_match(format!("{canonical}0").as_bytes()));
    assert!(!uuid.is_match(format!("x{canonical}").as_bytes()));
    assert!(!uuid.is_match(canonical.replace('-', "").as_bytes()));
}

#[test]
fn the_overlay_rule_is_the_engines_connection_string_rule() {
    let overlay = table(OVERLAY);
    let rules = overlay["rules"].as_array().expect("[[rules]]");
    assert_eq!(rules.len(), 1);
    let rule = &rules[0];
    assert_eq!(rule["id"].as_str(), Some("yadgar-connection-string"));
    assert_eq!(
        rule["regex"].as_str(),
        Some(r"(?i)(?:mysql|postgres|postgresql|mongodb|redis)://(?u:\w)+:[^@\s]+@")
    );
    assert_eq!(strings(&rule["keywords"]), ["://"]);
    assert!(rule.get("entropy").is_none());
    assert!(rule.get("secretGroup").is_none());
}
