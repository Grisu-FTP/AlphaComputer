//! Which **port** a login came from: the software, where [`Platform`] is the
//! console.
//!
//! **One namespace, several ports.** The two used to be one thing -- a
//! `switch:` login was AlphaSwitch because nothing else sent one -- until
//! AlphaSwitch² arrived: a separate build for the Switch 2, on the same
//! Nintendo accounts and the same identity shape. Each build runs on one
//! console only (AlphaSwitch crashes on a Switch 2; AlphaSwitch² does not run
//! on a Switch 1), so nothing about the identity needs to change: a Switch and
//! a Switch 2 were already different identities, because the account id behind
//! `switch:u-` is per console. What the identity cannot say is which of the two
//! sent it, and that is this.
//!
//! **A port is a label, never a credential.** Nothing checks it and nothing
//! may depend on it: it files playtime under the right row of the front page
//! and shows a player what they last played on. A console can send any tag it
//! likes and the worst it gets is the wrong label on its own row.
//!
//! **Anything this server does not know is [`Port::Other`]** -- an unknown tag,
//! and a known one claimed from the wrong console (`3ds:` saying it is
//! AlphaSwitch²). That is the counterpart of the `other:` namespace: a new
//! port logs in and is counted on day one, and gets a row of its own when it
//! is added here. Refusing an unknown tag, as an unknown *namespace* is
//! refused, would lock a port out over a label.

use std::fmt;

use super::platform_id::Platform;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Port {
    /// 3DAlpha, on a 3DS.
    ThreeDAlpha,
    /// AlphaU, on a Wii U.
    AlphaU,
    /// Alphax64, the desktop build.
    Alphax64,
    /// AlphaSwitch, on a Switch. It crashes on a Switch 2, so this is the
    /// hardware as well as the build.
    AlphaSwitch,
    /// AlphaSwitch², on a Switch 2, which is the only console it runs on.
    AlphaSwitch2,
    /// AlphaVita, on a PlayStation Vita or PlayStation TV.
    AlphaVita,
    /// Anything not listed above, on any console.
    Other,
}

impl Port {
    /// In [`Platform::ALL`]'s order, so a table grouped by console then port
    /// reads the same every time.
    pub const ALL: [Port; 7] = [
        Port::ThreeDAlpha,
        Port::AlphaU,
        Port::Alphax64,
        Port::AlphaSwitch,
        Port::AlphaSwitch2,
        Port::AlphaVita,
        Port::Other,
    ];

    /// What the wire and the database carry. Lowercase ASCII, so a port does
    /// not have to agree with this server about capitals or a superscript.
    pub const fn tag(self) -> &'static str {
        match self {
            Port::ThreeDAlpha => "3dalpha",
            Port::AlphaU => "alphau",
            Port::Alphax64 => "alphax64",
            Port::AlphaSwitch => "alphaswitch",
            Port::AlphaSwitch2 => "alphaswitch2",
            Port::AlphaVita => "alphavita",
            Port::Other => "other",
        }
    }

    pub fn from_tag(tag: &str) -> Option<Port> {
        Port::ALL.into_iter().find(|p| p.tag() == tag)
    }

    /// The port's name, for a page a person reads.
    pub const fn label(self) -> &'static str {
        match self {
            Port::ThreeDAlpha => "3DAlpha",
            Port::AlphaU => "AlphaU",
            Port::Alphax64 => "Alphax64",
            Port::AlphaSwitch => "AlphaSwitch",
            Port::AlphaSwitch2 => "AlphaSwitch²",
            Port::AlphaVita => "AlphaVita",
            Port::Other => "Other",
        }
    }

    /// The console a login on this port was played on, for a page.
    ///
    /// **A port can say more than its namespace.** AlphaSwitch² runs on a
    /// Switch 2 and nothing else, so a `switch:` login from it is a Switch 2,
    /// where the namespace alone says only "a Switch". Every other port leaves
    /// the namespace's own name -- including `other`, which says nothing.
    pub const fn console_label(self, platform: Platform) -> &'static str {
        match (self, platform) {
            (Port::AlphaSwitch2, Platform::Nx) => "Nintendo Switch 2",
            _ => platform.label(),
        }
    }

    /// [`Port::console_label`] in the short lowercase form a page shows beside
    /// an identity, where the namespace's tag would otherwise go.
    pub const fn console_tag(self, platform: Platform) -> &'static str {
        match (self, platform) {
            (Port::AlphaSwitch2, Platform::Nx) => "switch 2",
            _ => platform.tag(),
        }
    }

    /// The console this port runs on, or `None` for [`Port::Other`], which any
    /// console may be playing.
    pub const fn console(self) -> Option<Platform> {
        match self {
            Port::ThreeDAlpha => Some(Platform::Ctr),
            Port::AlphaU => Some(Platform::Cafe),
            Port::Alphax64 => Some(Platform::Pc),
            Port::AlphaSwitch | Port::AlphaSwitch2 => Some(Platform::Nx),
            Port::AlphaVita => Some(Platform::Vita),
            Port::Other => None,
        }
    }

    /// What a login is filed under. `sent` is the tag from its `Hello`, `None`
    /// for a protocol that had none.
    ///
    /// **Never an error.** A known port on its own console is itself; no tag
    /// at all is the console's default, which is what every login was before
    /// ports were sent; everything else is [`Port::Other`]. Case and the
    /// spaces around a tag are not a reason to file a login elsewhere.
    pub fn for_login(platform: Platform, sent: Option<&str>) -> Port {
        let Some(sent) = sent else {
            return platform.default_port();
        };
        match Port::from_tag(&sent.trim().to_ascii_lowercase()) {
            Some(port) if port.console() == Some(platform) => port,
            _ => Port::Other,
        }
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_port_tag_round_trips() {
        for p in Port::ALL {
            assert_eq!(Port::from_tag(p.tag()), Some(p));
        }
    }

    #[test]
    fn one_namespace_has_two_ports_and_each_keeps_its_own_label() {
        let s1 = Port::for_login(Platform::Nx, Some("alphaswitch"));
        let s2 = Port::for_login(Platform::Nx, Some("alphaswitch2"));
        assert_eq!(s1, Port::AlphaSwitch);
        assert_eq!(s2, Port::AlphaSwitch2);
        assert_eq!(s1.console(), s2.console());
        assert_ne!(s1.label(), s2.label());
    }

    #[test]
    fn a_port_nobody_has_added_is_other_and_still_logs_in() {
        assert_eq!(
            Port::for_login(Platform::Nx, Some("alphaswitch3")),
            Port::Other
        );
        assert_eq!(
            Port::for_login(Platform::Other, Some("someone-elses-port")),
            Port::Other
        );
        assert_eq!(Port::for_login(Platform::Ctr, Some("")), Port::Other);
        assert_eq!(Port::for_login(Platform::Cafe, Some("other")), Port::Other);
    }

    #[test]
    fn a_port_claimed_from_the_wrong_console_is_filed_as_other() {
        // A 3DS cannot be running the Switch 2's build. The label is not
        // trusted across consoles, so it lands on the 3DS's "other" row
        // rather than inflating AlphaSwitch²'s.
        assert_eq!(
            Port::for_login(Platform::Ctr, Some("alphaswitch2")),
            Port::Other
        );
        assert_eq!(
            Port::for_login(Platform::Other, Some("alphaswitch")),
            Port::Other
        );
    }

    #[test]
    fn a_login_that_names_no_port_is_its_consoles_default() {
        for platform in Platform::ALL {
            let port = Port::for_login(platform, None);
            assert_eq!(port, platform.default_port());
            assert!(port.console().is_none_or(|c| c == platform), "{platform}");
        }
        assert_eq!(Port::for_login(Platform::Nx, None), Port::AlphaSwitch);
        assert_eq!(Port::for_login(Platform::Vita, None), Port::AlphaVita);
    }

    /// The Switch 2 is named by its build, and nothing else is renamed: an
    /// unlisted build on a Switch is still just a Switch.
    #[test]
    fn alphaswitch2_names_a_switch_2_and_no_other_port_renames_its_console() {
        assert_eq!(
            Port::AlphaSwitch2.console_label(Platform::Nx),
            "Nintendo Switch 2"
        );
        assert_eq!(Port::AlphaSwitch2.console_tag(Platform::Nx), "switch 2");
        assert_eq!(
            Port::AlphaSwitch.console_label(Platform::Nx),
            "Nintendo Switch"
        );
        assert_eq!(Port::Other.console_label(Platform::Nx), "Nintendo Switch");
        for platform in Platform::ALL {
            for port in Port::ALL {
                if port != Port::AlphaSwitch2 {
                    assert_eq!(port.console_label(platform), platform.label());
                    assert_eq!(port.console_tag(platform), platform.tag());
                }
            }
        }
    }

    #[test]
    fn capitals_and_spaces_do_not_move_a_login() {
        assert_eq!(
            Port::for_login(Platform::Nx, Some(" AlphaSwitch2 ")),
            Port::AlphaSwitch2
        );
    }
}
