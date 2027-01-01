//! Issue #172: the builds the project has withdrawn, by measurement (MRENCLAVE). `docs/PRODUCTION.md`, "The version
//! a fix replaces": `init` refuses a withdrawn build, `attest` and `monitor` name it at every run. A build replaced
//! for another reason than a finding is not here.
//!
//! The list is compiled in, so it reaches only an owner who updates this tool; every message says the date of the
//! list it speaks from. The same entries stand in the column "Withdrawn" of `docs/RELEASES.md`; a test holds the two
//! equal in both directions.

/// Which wallets an entry is for. A finding can concern only some of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Every wallet in the build.
    EveryWallet,
    /// Wallets that were not born with the TPM's chain index: without a TPM at all, or bound to the counter alone.
    WithoutChainIndex,
}

impl Scope {
    pub fn text(self) -> &'static str {
        match self {
            Scope::EveryWallet => "every wallet",
            Scope::WithoutChainIndex => "wallets without the chain index",
        }
    }
    fn covers(self, has_chain: bool) -> bool {
        match self {
            Scope::EveryWallet => true,
            Scope::WithoutChainIndex => !has_chain,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Withdrawn {
    /// 64 lower-case hex digits.
    pub mrenclave: &'static str,
    /// The day it was withdrawn, `YYYY-MM-DD`.
    pub date: &'static str,
    pub scope: Scope,
    /// What is open in it, as `docs/RELEASES.md` words it.
    pub reason: &'static str,
}

/// The day this list was last changed. Never older than its newest entry (tested).
pub const LIST_AS_OF: &str = "2027-01-01";

pub const LIST: &[Withdrawn] = &[Withdrawn {
    mrenclave: "4f3722033b6dc934bfa966e5ebd3cf62be6bae3c212f9ed698f1bc3ef26e6aef",
    date: "2026-12-30",
    scope: Scope::EveryWallet,
    reason: "root on the server can spend beyond the policy, through #63 with the TPM counter and through #163, #166 and #171 without a TPM",
}, Withdrawn {
    // the build of 2026-12-27 (`main` at `29113da`), replaced on 2027-01-01 by the build with the fixes of 2026-12-30
    mrenclave: "c5329419be872709e64a37f71b12134eec3170265b08fc5946733838f003dfe2",
    date: "2027-01-01",
    scope: Scope::WithoutChainIndex,
    reason: "root on the server can spend beyond the policy, through #63 with the TPM counter alone and through #163, #166 and #171 without a TPM",
}];

/// The entry that concerns a wallet of this kind in this build, if any.
pub fn lookup_in<'a>(list: &'a [Withdrawn], mrenclave_hex: &str, has_chain: bool) -> Option<&'a Withdrawn> {
    let mr = mrenclave_hex.trim().to_lowercase();
    list.iter().find(|e| e.mrenclave == mr && e.scope.covers(has_chain))
}

pub fn lookup(mrenclave_hex: &str, has_chain: bool) -> Option<&'static Withdrawn> {
    lookup_in(LIST, mrenclave_hex, has_chain)
}

impl Withdrawn {
    /// The cell of the column "Withdrawn" in `docs/RELEASES.md`.
    #[cfg(test)]
    pub fn cell(&self) -> String {
        format!("{}, {}: {}", self.date, self.scope.text(), self.reason)
    }
    /// One sentence for the owner, the same in `init`, `attest` and `monitor`.
    pub fn sentence(&self) -> String {
        format!(
            "the build with MRENCLAVE {} was withdrawn on {} for {}: {} (this tool's list of withdrawn builds is of {LIST_AS_OF}; the record is docs/RELEASES.md)",
            self.mrenclave,
            self.date,
            self.scope.text(),
            self.reason
        )
    }
}

/// `init`: no record is written for a wallet of this kind in a withdrawn build.
pub fn refuse_init(mrenclave_hex: &str, has_chain: bool) -> anyhow::Result<()> {
    match lookup(mrenclave_hex, has_chain) {
        Some(e) => anyhow::bail!(
            "REFUSED: WITHDRAWN_BUILD — {}. Not writing a record: use a build that is not withdrawn (the enclave holds a fresh key set: wipe signerd's state dir; do not fund)",
            e.sentence()
        ),
        None => Ok(()),
    }
}

/// `attest`: a withdrawn build is named at every run. For any other build the line says how old this tool's list is,
/// because an old list is silent about a build withdrawn after it.
pub fn attest_line(mrenclave_hex: &str, has_chain: bool) -> String {
    match lookup(mrenclave_hex, has_chain) {
        Some(e) => format!("WITHDRAWN_BUILD: {} — move the wallet to a build that is not withdrawn", e.sentence()),
        None => format!(
            "this tool's list of withdrawn builds, of {LIST_AS_OF}, does not name this build for this wallet (the record is docs/RELEASES.md)"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11";
    const B: &str = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22";
    /// The build of 2026-12-27.
    const R20: &str = "c5329419be872709e64a37f71b12134eec3170265b08fc5946733838f003dfe2";
    /// The build on the project's node since 2027-01-01.
    const NODE: &str = "21c11dca98c2c47cf974fce5df2bb9546207647cb85b0aecb8b4982da2afe068";
    fn two() -> [Withdrawn; 2] {
        [
            Withdrawn { mrenclave: A, date: "2026-01-01", scope: Scope::EveryWallet, reason: "x" },
            Withdrawn { mrenclave: B, date: "2026-01-02", scope: Scope::WithoutChainIndex, reason: "y" },
        ]
    }

    #[test]
    fn an_entry_for_every_wallet_names_both_kinds_and_a_scoped_one_only_its_own() {
        let l = two();
        assert!(lookup_in(&l, A, true).is_some());
        assert!(lookup_in(&l, A, false).is_some());
        assert!(lookup_in(&l, B, false).is_some(), "no chain index: the entry is for this wallet");
        assert!(lookup_in(&l, B, true).is_none(), "born with the chain index: the entry is not for this wallet");
        assert!(lookup_in(&l, &B.to_uppercase(), false).is_some(), "hex case does not hide a build");
        assert!(lookup_in(&l, &"cc".repeat(32), false).is_none(), "a build that is not listed");
        assert!(lookup_in(&l, "", false).is_none(), "a record without a measurement (T0)");
    }

    #[test]
    fn init_refuses_the_first_release_and_says_which_list_it_speaks_from() {
        let v010 = "4f3722033b6dc934bfa966e5ebd3cf62be6bae3c212f9ed698f1bc3ef26e6aef";
        for has_chain in [false, true] {
            let e = refuse_init(v010, has_chain).unwrap_err().to_string();
            assert!(e.starts_with("REFUSED: WITHDRAWN_BUILD"), "{e}");
            assert!(e.contains(v010) && e.contains("every wallet") && e.contains("#63"), "{e}");
            assert!(e.contains(&format!("list of withdrawn builds is of {LIST_AS_OF}")), "{e}");
        }
        // the build on the test node today is not withdrawn
        assert!(refuse_init(NODE, false).is_ok());
        assert!(refuse_init(NODE, true).is_ok());
    }

    /// The build of 2026-12-27: withdrawn for a wallet without the chain index, not for one born with it.
    #[test]
    fn the_build_of_27_december_is_refused_without_the_chain_index_only() {
        let e = refuse_init(R20, false).unwrap_err().to_string();
        assert!(e.starts_with("REFUSED: WITHDRAWN_BUILD"), "{e}");
        assert!(e.contains(R20) && e.contains("wallets without the chain index"), "{e}");
        assert!(e.contains("#63 with the TPM counter alone") && e.contains("#171 without a TPM"), "{e}");
        assert!(refuse_init(R20, true).is_ok());
        assert!(attest_line(R20, false).starts_with("WITHDRAWN_BUILD: "));
        let l = attest_line(R20, true);
        assert!(!l.contains("WITHDRAWN_BUILD") && l.contains(LIST_AS_OF), "{l}");
    }

    #[test]
    fn attest_names_the_first_release_and_dates_its_list_for_any_other_build() {
        for has_chain in [false, true] {
            let l = attest_line("4f3722033b6dc934bfa966e5ebd3cf62be6bae3c212f9ed698f1bc3ef26e6aef", has_chain);
            assert!(l.starts_with("WITHDRAWN_BUILD: ") && l.contains("every wallet"), "{l}");
        }
        let l = attest_line(NODE, false);
        assert!(!l.contains("WITHDRAWN_BUILD") && l.contains(LIST_AS_OF), "{l}");
    }

    #[test]
    fn the_list_is_well_formed_and_not_older_than_its_entries() {
        for (i, e) in LIST.iter().enumerate() {
            assert!(e.mrenclave.len() == 64 && e.mrenclave.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
            assert!(e.date.len() == 10 && e.date <= LIST_AS_OF, "{}", e.date);
            assert!(!e.reason.is_empty() && !e.reason.contains('|'));
            // one entry per build and scope
            assert!(!LIST.iter().skip(i.saturating_add(1)).any(|o| o.mrenclave == e.mrenclave && o.scope == e.scope));
        }
    }

    /// The rows of every table in `docs/RELEASES.md` that has a column "Withdrawn": (measurement, cell).
    fn column() -> Vec<(String, String)> {
        let page = include_str!("../../../docs/RELEASES.md");
        let cells = |l: &str| l.trim().trim_matches('|').split('|').map(|c| c.trim().to_string()).collect::<Vec<_>>();
        let mut out: Vec<(String, String)> = Vec::new();
        let mut cols: Option<(usize, usize)> = None;
        for l in page.lines() {
            if !l.trim_start().starts_with('|') {
                cols = None;
                continue;
            }
            let c = cells(l);
            if let (Some(m), Some(w)) =
                (c.iter().position(|x| x == "MRENCLAVE"), c.iter().position(|x| x == "Withdrawn"))
            {
                cols = Some((m, w));
                continue;
            }
            let Some((m, w)) = cols else { continue };
            if c.iter().all(|x| x.chars().all(|ch| ch == '-' || ch == ':')) {
                continue;
            }
            let mr = c[m]
                .split('`')
                .find(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
                .unwrap_or_else(|| panic!("a row without a measurement: {l}"))
                .to_string();
            out.push((mr, c[w].clone()));
        }
        out
    }

    #[test]
    fn the_list_and_the_column_in_releases_md_say_the_same() {
        let col = column();
        assert!(!col.is_empty(), "docs/RELEASES.md has no table with the columns MRENCLAVE and Withdrawn");
        for (mr, cell) in &col {
            let mine: Vec<String> = LIST.iter().filter(|e| e.mrenclave == mr).map(Withdrawn::cell).collect();
            if cell == "—" {
                assert!(mine.is_empty(), "{mr}: the tool lists it, the record does not");
            } else {
                assert_eq!(mine.join("; "), *cell, "{mr}: the record and the tool differ");
            }
        }
        for e in LIST {
            assert!(
                col.iter().any(|(mr, _)| mr == e.mrenclave),
                "{}: in the tool, not in docs/RELEASES.md",
                e.mrenclave
            );
        }
    }
}
