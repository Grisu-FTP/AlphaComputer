//! Which **version of the game** a login plays: `a1.1.2`, where [`Port`] is the
//! software and [`Platform`] the console.
//!
//! Two versions play together when the **real game's** did: when they speak the
//! same network protocol, `NETWORKS` below. a1.1.0 joins a1.1.2. A version that is
//! not in that table plays with itself, so a new one needs no change here unless
//! it has company.
//!
//! Like a port it is a label the console reports about itself. What really keeps
//! two versions apart is the consoles' own handshake; doing it here as well
//! saves a player from walking into a world that will turn them away.
//!
//! [`Port`]: super::port::Port
//! [`Platform`]: super::platform_id::Platform

use std::fmt;

use crate::wire::msg::MAX_VERSION;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GameVersion(String);

impl GameVersion {
    /// `None` for what is not a version, an empty string included. **Never a
    /// refusal**: a console that names none logs in, as an unknown port does.
    pub fn read(sent: &str) -> Option<Self> {
        let tag = sent.trim().to_ascii_lowercase();
        let good = tag.len() <= MAX_VERSION
            && tag.bytes().any(|b| b.is_ascii_digit())
            && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        good.then_some(Self(tag))
    }

    pub fn tag(&self) -> &str {
        &self.0
    }

    /// Without a hotfix suffix: `a1.1.2_01` is `a1.1.2` to AlphaCore's own
    /// `core/util/game_version.hpp`, and must not be another game here.
    fn base(&self) -> &str {
        self.0.split_once('_').map_or(&self.0, |(base, _)| base)
    }

    /// The real game's network protocol, `None` for a version not in the table.
    fn network(&self) -> Option<u8> {
        let find = |tag: &str| {
            NETWORKS
                .iter()
                .find(|(letter, _, numbers)| {
                    tag.strip_prefix(letter).is_some_and(|n| numbers.contains(&n))
                })
                .map(|(_, protocol, _)| *protocol)
        };
        // With its hotfix first, for the one that is not its base's.
        find(&self.0).or_else(|| find(self.base()))
    }
}

/// The real game's network protocol of each version, from the protocol table of
/// wiki.vg: the versions from the first tag to the last are one row.
///
/// **The letter counts**: the numbers started again during alpha, so a1.0.16's 14
/// is not b1.7's, and the early ones are left out. A hotfix is its base version's,
/// but for b1.1_02, which already spoke b1.2's.
const NETWORKS: [(&str, u8, &[&str]); 13] = [
    ("a", 1, &["1.0.17"]),
    ("a", 2, &["1.1.0", "1.1.1", "1.1.2"]),
    ("a", 3, &["1.2.0", "1.2.1"]),
    ("a", 4, &["1.2.2"]),
    ("a", 5, &["1.2.3"]),
    ("a", 6, &["1.2.4", "1.2.5", "1.2.6"]),
    ("b", 7, &["1.0", "1.1"]),
    ("b", 8, &["1.1_02", "1.2"]),
    ("b", 9, &["1.3"]),
    ("b", 10, &["1.4"]),
    ("b", 11, &["1.5"]),
    ("b", 13, &["1.6", "1.6.1", "1.6.2", "1.6.3", "1.6.4", "1.6.5", "1.6.6"]),
    ("b", 14, &["1.7", "1.7.1", "1.7.2", "1.7.3"]),
];

/// Whether two consoles may be introduced. **One that names no version plays
/// with everybody**, which is how every console did before protocol 10.
pub fn play_together(a: Option<&GameVersion>, b: Option<&GameVersion>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => {
            a.network() == b.network() && (a.network().is_some() || a.base() == b.base())
        }
        _ => true,
    }
}

/// For a page or a message a person reads: "Alpha 1.1.2".
impl fmt::Display for GameVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (letter, channel) in [('a', "Alpha"), ('b', "Beta")] {
            if let Some(number) = self.0.strip_prefix(letter) {
                if number.starts_with(|c: char| c.is_ascii_digit()) {
                    return write!(f, "{channel} {number}");
                }
            }
        }
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(tag: &str) -> Option<GameVersion> {
        GameVersion::read(tag)
    }

    #[test]
    fn only_the_same_version_plays_together_and_an_unknown_one_plays_with_all() {
        let together = |a: &str, b: &str| play_together(v(a).as_ref(), v(b).as_ref());
        assert!(together("a1.1.2", " A1.1.2 "));
        assert!(together("a1.1.2_01", "a1.1.2"), "a hotfix is the same game");
        assert!(!together("a1.1.2", "a1.2.0"));
        assert!(!together("a1.1.2", "a1.1.20"));
        assert!(together("a9.9_01", "a9.9"), "one the table does not know plays with itself");
        assert!(!together("a9.9", "a9.8"), "and not with another it does not know");
        assert!(together("", "a1.2.0"));
        assert!(together("???", "a1.2.0"));
    }

    #[test]
    fn versions_that_played_together_in_the_real_game_do_here() {
        let together = |a: &str, b: &str| play_together(v(a).as_ref(), v(b).as_ref());
        for (a, b) in [
            ("a1.1.0", "a1.1.2_01"),
            ("a1.2.0_02", "a1.2.1_01"),
            ("a1.2.5", "a1.2.6"),
            ("b1.0", "b1.1_01"),
            ("b1.1_02", "b1.2_02"),
            ("b1.7", "b1.7.3"),
        ] {
            assert!(together(a, b) && together(b, a), "{a} and {b}");
        }
        for (a, b) in [
            ("a1.0.17", "a1.1.0"),
            ("a1.1.2", "a1.2.0"),
            ("a1.2.6", "b1.0"),
            ("b1.1_02", "b1.1"),
            ("b1.6.6", "b1.7"),
            ("a1.0.16", "b1.7"),
        ] {
            assert!(!together(a, b) && !together(b, a), "{a} and {b}");
        }
    }

    #[test]
    fn a_version_that_is_not_one_is_none() {
        for bad in ["", "   ", "???", "alpha", "a1.1.2<b>", "a1 1", &"1".repeat(MAX_VERSION + 1)] {
            assert_eq!(v(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_version_reads_as_a_person_says_it() {
        assert_eq!(v("a1.1.2").unwrap().to_string(), "Alpha 1.1.2");
        assert_eq!(v("b1.7.3").unwrap().to_string(), "Beta 1.7.3");
        assert_eq!(v("1.0").unwrap().to_string(), "1.0");
    }
}
