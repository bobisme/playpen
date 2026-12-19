//! `observed-native`'s effect coverage table (bn-2rlo; plan 14.17, S07's
//! exit item 1): `coverage.json`, embedded, which the code reads.
//!
//! Each row is one operation path of an effect family: its completion
//! hook, stage, what refuses it in the primary boundary instead, how it is
//! attributed, the `observed_qualify` tests that `playpen qualify
//! --profile observed-native` runs for it against the installed binary
//! and service (`tests`), and the guest suites' cases that are only
//! development evidence (`development`: their own service, a test
//! launcher or a planted sensor).
//!
//! Two consumers read it, so neither can claim more than it says:
//!
//! - the run report ([`Table::claimed`], [`Table::not_assessed`]): a
//!   family is claimed only when it has rows and every one names a
//!   required test; every row without one is listed `not_assessed`, and so
//!   is a family with no row;
//! - `qualify --profile observed-native`, whose `FAMILY-*` rows are the
//!   families here, each required, with the rows' tests as its cases. A
//!   family with no test is reported `not_assessed`, never covered, and
//!   is not claimed by the report; one whose test did not pass fails the
//!   profile.
//!
//! The report cannot see whether a qualification ran: it claims what the
//! table names a required test for, which a release ships only once
//! `qualify` has passed those tests against it (plan 19.2).

use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

/// The table's source.
pub const SOURCE: &str = include_str!("coverage.json");

/// The suite whose tests are the table's required tests.
pub const QUALIFY_SUITE: &str = "observed_qualify";

/// The whole table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Table {
    /// What the table is.
    pub about: String,
    /// The families, in the report's order.
    pub families: Vec<Family>,
    /// The operation paths.
    pub rows: Vec<Row>,
}

/// An effect family of plan 14.17.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Family {
    /// Its id, which the rows name.
    pub id: String,
    /// The report's words for its claim.
    pub claim: String,
    /// Why the family has paths with no qualify case, when it has: what
    /// keeps a detection from being shown against the installed service,
    /// and where it is shown as development evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unassessed: Option<String>,
}

/// One operation path of a family.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    /// The family's id.
    pub family: String,
    /// The operation path.
    pub path: String,
    /// The calls of the path a qualify test must each assert: a passing
    /// test prints `ASSERTED call=CALL` for a call it asserted, and the
    /// row is covered only when every call is (review cr-cfym68).
    #[serde(default)]
    pub calls: Vec<String>,
    /// The sensor's hooks for it.
    pub hooks: Vec<String>,
    /// The semantic stage the record shows.
    pub stage: String,
    /// What refuses it in the primary boundary, if anything.
    pub refusal: String,
    /// How the effect is attributed.
    pub identity: String,
    /// `observed_qualify::CASE`: required, run by `qualify` against the
    /// installed binary and service.
    pub tests: Vec<String>,
    /// `SUITE::CASE` of a guest suite: development evidence only.
    pub development: Vec<String>,
}

static TABLE: LazyLock<Table> = LazyLock::new(|| match serde_json::from_str(SOURCE) {
    Ok(t) => t,
    // The unit tests parse the embedded file; an unparsable one is a build
    // that never passed them. Claim nothing then.
    Err(e) => Table {
        about: format!("the embedded coverage table does not parse: {e}"),
        families: Vec::new(),
        rows: Vec::new(),
    },
});

/// The embedded table.
#[must_use]
pub fn table() -> &'static Table {
    &TABLE
}

impl Table {
    /// The rows of `family`.
    pub fn rows_of<'a>(&'a self, family: &'a str) -> impl Iterator<Item = &'a Row> + 'a {
        self.rows.iter().filter(move |r| r.family == family)
    }

    /// Whether `family` is claimed: it has rows and every one names a
    /// required test.
    #[must_use]
    pub fn family_claimed(&self, family: &str) -> bool {
        let mut rows = self.rows_of(family).peekable();
        rows.peek().is_some() && self.rows_of(family).all(|r| !r.tests.is_empty())
    }

    /// The claims of the claimed families, in order.
    #[must_use]
    pub fn claimed(&self) -> Vec<&str> {
        self.families
            .iter()
            .filter(|f| self.family_claimed(&f.id))
            .map(|f| f.claim.as_str())
            .collect()
    }

    /// What is not assessed: `CLAIM: PATH` for each row with no required
    /// test, and the claim of each family with no row.
    #[must_use]
    pub fn not_assessed(&self) -> Vec<String> {
        let mut out = Vec::new();
        for f in &self.families {
            if self.rows_of(&f.id).next().is_none() {
                out.push(f.claim.clone());
            }
            for r in self.rows_of(&f.id).filter(|r| r.tests.is_empty()) {
                out.push(format!("{}: {}", f.claim, r.path));
            }
        }
        out
    }

    /// The case names of `family`'s required tests, each once, in order.
    #[must_use]
    pub fn family_tests<'a>(&'a self, family: &'a str) -> Vec<&'a str> {
        let mut out: Vec<&'a str> = Vec::new();
        for t in self.rows_of(family).flat_map(|r| &r.tests) {
            let case = t
                .strip_prefix(QUALIFY_SUITE)
                .and_then(|t| t.strip_prefix("::"))
                .unwrap_or(t);
            if !out.contains(&case) {
                out.push(case);
            }
        }
        out
    }

    /// Why the table is not well formed, if it is not: an unknown or
    /// repeated family, a required test outside [`QUALIFY_SUITE`], or a
    /// development entry not of the form `SUITE` or `SUITE::CASE`.
    #[must_use]
    pub fn defects(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.families.is_empty() {
            out.push(self.about.clone());
        }
        for (i, f) in self.families.iter().enumerate() {
            if self.families[..i].iter().any(|g| g.id == f.id) {
                out.push(format!("family {} twice", f.id));
            }
        }
        for f in &self.families {
            let untested = self.rows_of(&f.id).any(|r| r.tests.is_empty());
            if f.unassessed.is_some() && !untested {
                out.push(format!(
                    "family {} gives why it is not assessed, but every path has a test",
                    f.id
                ));
            }
        }
        for r in &self.rows {
            if !r.tests.is_empty() && r.calls.is_empty() {
                out.push(format!("row {:?} has tests but names no call", r.path));
            }
            if !self.families.iter().any(|f| f.id == r.family) {
                out.push(format!("row {:?} names no family", r.path));
            }
            for t in &r.tests {
                let ok = t
                    .strip_prefix(QUALIFY_SUITE)
                    .and_then(|t| t.strip_prefix("::"))
                    .is_some_and(|c| !c.is_empty() && !c.contains(':'));
                if !ok {
                    out.push(format!(
                        "row {:?}: test {t:?} is not {QUALIFY_SUITE}::CASE",
                        r.path
                    ));
                }
            }
            for t in &r.development {
                let suite = t.split("::").next().unwrap_or_default();
                if !suite.starts_with("guest_") || t.split("::").count() > 2 {
                    out.push(format!(
                        "row {:?}: development {t:?} is not guest_SUITE[::CASE]",
                        r.path
                    ));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{QUALIFY_SUITE, Row, Table, table};

    fn row(family: &str, tests: &[&str]) -> Row {
        Row {
            family: family.into(),
            path: format!("{family} path {}", tests.len()),
            calls: if tests.is_empty() {
                vec![]
            } else {
                vec!["call".into()]
            },
            hooks: vec![],
            stage: String::new(),
            refusal: String::new(),
            identity: String::new(),
            tests: tests
                .iter()
                .map(|t| format!("{QUALIFY_SUITE}::{t}"))
                .collect(),
            development: vec![],
        }
    }

    fn small(rows: Vec<Row>) -> Table {
        Table {
            about: String::new(),
            families: ["a", "b", "c"]
                .iter()
                .map(|id| super::Family {
                    id: (*id).into(),
                    claim: format!("claim {id}"),
                    unassessed: None,
                })
                .collect(),
            rows,
        }
    }

    #[test]
    fn the_embedded_table_parses_and_is_well_formed() {
        let t = table();
        assert_eq!(t.defects(), Vec::<String>::new());
        assert!(t.families.len() >= 9, "{:?}", t.families);
        assert_ne!(t.rows.len(), 0);
    }

    #[test]
    fn a_family_is_claimed_only_when_every_row_names_a_test() {
        // a: two rows, both tested; b: one row tested, one not; c: no row.
        let t = small(vec![
            row("a", &["x"]),
            row("a", &["y"]),
            row("b", &["x"]),
            row("b", &[]),
        ]);
        assert_eq!(t.claimed(), ["claim a"]);
        assert_eq!(t.not_assessed(), ["claim b: b path 0", "claim c"]);
        assert!(!t.family_claimed("c"));
        assert_eq!(t.family_tests("a"), ["x", "y"]);
    }

    #[test]
    fn a_row_with_no_test_reads_not_assessed_however_many_development_cases_it_has() {
        let mut r = row("a", &[]);
        r.development = vec!["guest_controls::anything".into(), "guest_effects".into()];
        let t = small(vec![r]);
        assert_eq!(t.claimed(), Vec::<&str>::new());
        assert_eq!(t.not_assessed()[0], "claim a: a path 0");
    }

    #[test]
    fn the_defects_name_a_foreign_test_an_unknown_family_and_a_bad_development_entry() {
        let mut r = row("zz", &[]);
        r.tests = vec!["guest_controls::x".into()];
        r.development = vec!["native::x".into()];
        let d = small(vec![r]).defects();
        assert_eq!(d.len(), 4, "{d:?}");
        assert!(d.iter().any(|m| m.contains("names no call")), "{d:?}");
    }

    /// Each call a row names is spelt as the suite spells it: its quoted
    /// name is in the suite. This catches only a misspelt name, which
    /// could never be asserted; whether a call was asserted is read at
    /// run time from a passing case's `ASSERTED call=` line.
    #[test]
    fn every_named_call_is_spelt_as_in_the_suite() {
        const QUALIFY: &str = include_str!("../../tests/observed_qualify.rs");
        for r in &table().rows {
            for c in &r.calls {
                assert!(
                    QUALIFY.contains(&format!("{c:?}")),
                    "{c:?} ({}) is not in the suite",
                    r.path
                );
            }
        }
    }

    /// Every required test is a test of `tests/observed_qualify.rs`, and
    /// every development case is a case of its guest suite.
    #[test]
    fn every_named_test_exists_in_its_suite() {
        const QUALIFY: &str = include_str!("../../tests/observed_qualify.rs");
        for r in &table().rows {
            for t in &r.tests {
                let case = t.rsplit("::").next().unwrap_or_default();
                let cases = &QUALIFY[QUALIFY.find("const CASES").expect("CASES")..];
                assert!(
                    cases.contains(&format!("\"{case}\"")),
                    "{t} is not a case of tests/observed_qualify.rs"
                );
            }
            for t in &r.development {
                let (suite, case) = t.split_once("::").unwrap_or((t, ""));
                let path = format!("{}/tests/{suite}.rs", env!("CARGO_MANIFEST_DIR"));
                let src = std::fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("{t}: cannot read {path}: {e}"));
                assert!(
                    case.is_empty()
                        || src.contains(&format!("\"{case}\""))
                        || src.contains(&format!("fn {case}(")),
                    "{t} is not a case of {path}"
                );
            }
        }
    }
}
