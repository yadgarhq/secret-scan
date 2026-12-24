//! SS3: the `fixtures` feature, for the consumers' tests (memory M23, wiki
//! W5, queue QU7 and QU11), and the rule that no flagged literal is stored
//! whole.

mod common;

use std::path::{Path, PathBuf};

use common::{corpus, scanner};
use yadgar_secret_scan::{fixtures, Field, Verdict};

fn scan(text: &str) -> Verdict {
    scanner()
        .scan(&[Field {
            name: "content",
            text,
        }])
        .expect("the scan completes")
}

#[test]
fn flagged_is_a_string_that_scan_flags() {
    let text = fixtures::flagged();
    let Verdict::Flagged(findings) = scan(&text) else {
        panic!("fixtures::flagged() is clean");
    };
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "github-pat");
}

#[test]
fn every_benign_string_is_clean() {
    let strings = fixtures::benign();
    assert!(strings.len() >= 9, "{}", strings.len());
    for text in strings {
        assert_eq!(scan(&text), Verdict::Clean, "{text}");
    }
}

#[test]
fn benign_holds_every_file_of_the_benign_corpus() {
    let mut from_files: Vec<String> = corpus("benign").into_iter().map(|(_, t)| t).collect();
    let mut from_fixtures: Vec<String> = fixtures::benign();
    from_files.sort();
    from_fixtures.sort();
    assert_eq!(from_fixtures, from_files);
}

/// With the feature off, the module is absent. The test reads the gate
/// itself: a compile test would need a second build of the crate.
#[test]
fn the_module_is_behind_the_feature() {
    let lib = include_str!("../src/lib.rs");
    let declared = lib
        .lines()
        .position(|l| l.trim() == "pub mod fixtures;")
        .expect("lib.rs declares `pub mod fixtures;`");
    let before: Vec<&str> = lib.lines().take(declared).collect();
    assert_eq!(
        before.last().map(|l| l.trim()),
        Some(r#"#[cfg(feature = "fixtures")]"#)
    );
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a readable directory") {
        let path = entry.expect("a directory entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name == "target" || name == ".git" {
            continue;
        }
        if path.is_dir() {
            files(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// `grep -rn "ghp_[0-9a-zA-Z]{36}" .` finds nothing: no flagged literal is
/// stored whole. The pattern is built in parts, so this file passes itself.
#[test]
fn no_file_of_the_repository_holds_a_github_token_whole() {
    let pattern = regex::Regex::new(&["gh", "p_[0-9a-zA-Z]{36}"].concat()).unwrap();
    let mut all = Vec::new();
    files(Path::new(env!("CARGO_MANIFEST_DIR")), &mut all);
    assert!(all.len() > 30, "{}", all.len());
    for path in all {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        assert!(!pattern.is_match(&text), "{}", path.display());
    }
}
