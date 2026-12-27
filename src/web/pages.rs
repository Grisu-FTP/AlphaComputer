//! HTML, written by hand.
//!
//! **No template engine and no JavaScript.** The site is five pages of text and
//! three forms; a build-time templating dependency would be more machinery than
//! the thing it renders. Everything interpolated goes through [`escape`].

use crate::db::{ConsoleRow, PlayStats, PlayedOn, Totals};
use crate::friends::Player;
use crate::identity::account::{Account, DisplayName, Identity, MAX_DISPLAY_NAME_LEN};
use crate::identity::platform_id::Platform;
use crate::identity::port::Port;
use crate::rendezvous::server::Presence;
use crate::wire::msg::{Activity, Standing};

/// Escapes text for HTML element and attribute context.
///
/// **Every interpolation uses this**, including names that came from a Mii,
/// which are attacker-controlled: a console reports its own screen name.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

const STYLE: &str = r#"
:root{--bg:#1a1a1a;--panel:#2a2a2a;--ink:#e8e8e8;--dim:#9a9a9a;--line:#3d3d3d;--accent:#7fb069;--warn:#d98a4a}
*{box-sizing:border-box}
body{margin:0;padding:0;background:var(--bg);color:var(--ink);
  font-family:ui-monospace,"Cascadia Code",Menlo,Consolas,monospace;font-size:15px;line-height:1.6}
header{border-bottom:1px solid var(--line);padding:16px}
header a{color:var(--ink);text-decoration:none;margin-right:16px}
header a:hover,button.link:hover{color:var(--accent)}
header form{display:inline;margin:0}
main{max-width:760px;margin:0 auto;padding:24px 16px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px;color:var(--accent)}
h1 .status{color:var(--dim);font-size:13px;font-weight:normal;margin-left:8px}
.sub{color:var(--dim);margin:0 0 24px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:16px;margin:12px 0}
table{width:100%;border-collapse:collapse}
td,th{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
th{color:var(--dim);font-weight:normal;font-size:13px}
.num{text-align:right;font-variant-numeric:tabular-nums}
.tag{color:var(--dim);font-size:13px}
input{background:#111;border:1px solid var(--line);color:var(--ink);padding:8px;border-radius:4px;
  font-family:inherit;font-size:15px;width:100%;max-width:280px}
button{background:var(--accent);border:0;color:#1a1a1a;padding:8px 18px;border-radius:4px;
  font-family:inherit;font-size:15px;cursor:pointer}
button.quiet{background:var(--line);color:var(--ink)}
header button.link{background:none;color:var(--ink);padding:0}
.err{color:var(--warn)}
form{margin:8px 0}
label{display:block;color:var(--dim);font-size:13px;margin-bottom:4px}
code{background:#111;padding:2px 6px;border-radius:3px}
td code{font-size:13px}
.panel{overflow-x:auto}
summary{cursor:pointer}
tbody.console tr.ports{display:none}
tbody.console:has(details[open]) tr.ports{display:table-row}
tr.ports>td{padding:0 8px 10px 30px}
table.ports{width:auto}
table.ports td{border:0;padding:2px 8px;font-size:13px}
@media(prefers-color-scheme:light){
  :root{--bg:#faf9f5;--panel:#fff;--ink:#22201c;--dim:#6b6862;--line:#e0ddd5;--accent:#4a7c3f}
  button{color:#fff}
}
"#;

pub fn shell(title: &str, logged_in: bool, body: &str) -> String {
    let nav = if logged_in {
        r#"<a href="/">Home</a><a href="/me">Profile</a><a href="/friends">Friends</a><a href="/settings">Settings</a><form method="post" action="/logout"><button class="link">Sign out</button></form>"#
    } else {
        r#"<a href="/">Home</a><a href="/login">Sign in</a><a href="/register">Register</a>"#
    };
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{} — AlphaComputer</title><style>{}</style></head>
<body><header>{}</header><main>{}</main>
</body></html>"#,
        escape(title),
        STYLE,
        nav,
        body
    )
}

/// Seconds as hours, to one decimal. One function so the front page and the
/// profile never disagree about what "hours" means.
fn hours(seconds: i64) -> String {
    format!("{:.1}", seconds.max(0) as f64 / 3600.0)
}

pub fn home(
    totals: &Totals,
    by_port: &[(Platform, Port, i64)],
    sessions_open: usize,
    relays_open: usize,
) -> String {
    let total_links = totals.direct_links + totals.relayed_links;
    // The number worth watching: if this falls, the punch strategy is failing
    // and the relay is paying for it.
    let direct_pct = if total_links > 0 {
        format!("{:.0}%", 100.0 * totals.direct_links as f64 / total_links as f64)
    } else {
        "—".into()
    };
    format!(
        r#"<h1>AlphaComputer</h1>
<p class="sub">Matchmaking and NAT traversal for the Minecraft ports. Nobody opens a port.</p>
<div class="panel"><table>
<tr><th>Sessions open now</th><td class="num">{sessions_open}</td></tr>
<tr><th>Relays in use now</th><td class="num">{relays_open}</td></tr>
<tr><th>Consoles known</th><td class="num">{}</td></tr>
<tr><th>Accounts</th><td class="num">{}</td></tr>
<tr><th>Worlds hosted online</th><td class="num">{}</td></tr>
<tr><th>Sessions connected</th><td class="num">{total_links}</td></tr>
<tr><th>Worlds transferred</th><td class="num">{}</td></tr>
<tr><th>Total hours played</th><td class="num">{played}</td></tr>
<tr><th>Connections made directly</th><td class="num">{direct_pct}</td></tr>
</table></div>
{per_platform}"#,
        totals.identities,
        totals.accounts,
        totals.worlds_hosted,
        totals.worlds_transferred,
        played = hours(totals.seconds_played),
        per_platform = port_hours(by_port),
    )
}

/// The port a console is named by: the one it last logged in with, or its
/// namespace's first when it has not logged in since ports were recorded. Each
/// build runs on one console only, so this is what tells a Switch 2 from a
/// Switch.
fn port_of(platform: Platform, last_port: Option<Port>) -> Port {
    last_port.unwrap_or(platform.default_port())
}

/// What a console's row opens to: its hours on each port it has logged in
/// with.
fn port_breakdown(ports: &[(Port, i64)]) -> String {
    if ports.is_empty() {
        return r#"<span class="tag">No hours on any port yet.</span>"#.into();
    }
    let mut out = String::from(r#"<table class="ports">"#);
    for (port, seconds) in ports {
        out.push_str(&format!(
            r#"<tr><td class="tag">{}</td><td class="num">{} h</td></tr>"#,
            escape(port.label()),
            hours(*seconds),
        ));
    }
    out.push_str("</table>");
    out
}

/// The per-port breakdown under the front page's totals: one row per console
/// and port, so the Switch namespace is two rows, AlphaSwitch and AlphaSwitch².
///
/// **Only ports that have logged in appear.** The AlphaSwitch² row shows up the
/// day the first AlphaSwitch² console logs in and not before, so the table is a
/// record of what has happened rather than a list of ports that might exist.
fn port_hours(by_port: &[(Platform, Port, i64)]) -> String {
    if by_port.iter().all(|(_, _, seconds)| *seconds <= 0) {
        return String::new();
    }
    let mut out = String::from(
        r#"<h2>Hours by port</h2><div class="panel"><table>
<tr><th>Platform</th><th>Port</th><th class="num">Hours played</th></tr>"#,
    );
    for (platform, port, seconds) in by_port {
        out.push_str(&format!(
            r#"<tr><td>{}</td><td class="tag">{}</td><td class="num">{}</td></tr>"#,
            escape(port.console_label(*platform)),
            escape(port.label()),
            hours(*seconds),
        ));
    }
    out.push_str("</table></div>");
    out
}

pub fn login(error: Option<&str>) -> String {
    let err = error
        .map(|e| format!(r#"<p class="err">{}</p>"#, escape(e)))
        .unwrap_or_default();
    format!(
        r#"<h1>Sign in</h1>
{err}
<div class="panel">
<h2>With your account</h2>
<form method="post" action="/login">
<label for="username">Username</label>
<input id="username" name="username" autocomplete="username" autocapitalize="none"
       spellcheck="false" required>
<label for="password" style="margin-top:12px">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<p><button type="submit">Sign in</button></p>
</form>
<p class="tag">No account yet? <a href="/register">Register one</a>.</p>
</div>

<div class="panel">
<h2>With a console</h2>
<p class="tag">Get a link code on the console under Multiplayer &rarr; Internet
&rarr; Link this console. A code lasts ten minutes and works once.</p>
<form method="post" action="/login/code">
<label for="code">Link code</label>
<input id="code" name="code" autocomplete="off" autocapitalize="characters"
       spellcheck="false" placeholder="ABCD2345" required>
<p><button class="quiet" type="submit">Sign in with a code</button></p>
</form>
</div>"#
    )
}

/// The register page. `prefill` keeps what the player typed when something else
/// on the form was wrong -- never the password, which is retyped.
pub fn register(error: Option<&str>, username: &str, display: &str, email: &str) -> String {
    let err = error
        .map(|e| format!(r#"<p class="err">{}</p>"#, escape(e)))
        .unwrap_or_default();
    format!(
        r#"<h1>Register</h1>
<p class="sub">An account gives you one name across every console you own.
Link the consoles afterwards.</p>
{err}
<div class="panel">
<form method="post" action="/register">
<label for="username">Username &mdash; unique, letters, digits and underscores, {min}&ndash;{max} characters</label>
<input id="username" name="username" value="{u}" autocomplete="username"
       autocapitalize="none" spellcheck="false" required minlength="{min}" maxlength="{max}">

<label for="display" style="margin-top:12px">Display name &mdash; what other players see</label>
<input id="display" name="display" value="{d}" autocomplete="nickname" required maxlength="{dmax}">

<label for="email" style="margin-top:12px">Email &mdash; optional</label>
<input id="email" name="email" type="email" value="{e}" autocomplete="email" maxlength="254">

<label for="password" style="margin-top:12px">Password</label>
<input id="password" name="password" type="password" autocomplete="new-password" required>

<label for="confirm" style="margin-top:12px">Password again</label>
<input id="confirm" name="confirm" type="password" autocomplete="new-password" required>

<p><button type="submit">Register</button></p>
</form>
</div>
<p class="tag">Nothing is sent to your email address yet &mdash; it is stored so that
password recovery has somewhere to go when it is built. Leave it blank if you
would rather not.</p>"#,
        min = crate::identity::account::MIN_HANDLE_LEN,
        max = crate::identity::account::MAX_HANDLE_LEN,
        dmax = MAX_DISPLAY_NAME_LEN,
        u = escape(username),
        d = escape(display),
        e = escape(email),
    )
}

/// The profile. One page for both kinds of viewer: an account shows every
/// console linked to it with a combined total, a bare console shows itself.
///
/// `played_on` is the *history* -- every console this player has ever played
/// on, which is not the same list as `consoles` because a console that has
/// been unlinked keeps the hours it played. See `migrations/0004_playtime.sql`.
///
/// `shown` is what this player's friends see, and `None` for a bare console,
/// which cannot have any. It is only spelled out where it differs from what the
/// player is really doing, which is while a console hides.
pub fn profile(
    name: &DisplayName,
    account: Option<&Account>,
    consoles: &[ConsoleRow],
    played_on: &[PlayedOn],
    shown: Option<&Presence>,
) -> String {
    let heading = escape(&name.label());
    let own = consoles.iter().map(|row| &row.presence).max_by_key(|p| p.activity);
    let mut doing = status(own.unwrap_or(&Presence::default()));
    if let (Some(own), Some(shown)) = (own, shown) {
        if own != shown {
            doing.push_str(&format!(" (friends see: {})", status(shown)));
        }
    }
    let mut out = titled(&heading, Some(&doing));
    if account.is_none() {
        out.push_str(
            r#"<p class="sub">No account, so this is the name your console's friend list reports.</p>"#,
        );
    }

    if let Some(account) = account {
        out.push_str(&format!(
            r#"<div class="panel"><table>
<tr><th>Username</th><td><code>{}</code></td></tr>
<tr><th>Display name</th><td>{}</td></tr>
<tr><th>Email</th><td>{}</td></tr>
</table></div>"#,
            escape(account.handle.as_str()),
            escape(&account.display_name),
            account
                .email
                .as_deref()
                .map(escape)
                .unwrap_or_else(|| r#"<span class="tag">none</span>"#.into()),
        ));
    }

    out.push_str(&playing_now(&heading, consoles));

    out.push_str(&format!(
        "<h2>{}</h2>",
        if account.is_some() { "Consoles" } else { "Console" }
    ));
    if consoles.is_empty() {
        out.push_str(
            r#"<div class="panel"><p class="tag">No consoles linked yet.
<a href="/settings">Link one</a> to start playing under this name.</p></div>"#,
        );
    } else {
        // **One `tbody` per console**, so opening its `details` can show the
        // row under it (`tbody.console:has(details[open])` in the style): a
        // full-width row of hours per port, with no script and no extra column
        // to push the table out of its panel.
        out.push_str(r#"<div class="panel"><table>
<thead><tr><th>Platform</th><th>Identity</th><th>Friend-list name</th><th class="num">Hosted</th><th class="num">Joined</th></tr></thead>"#);
        for row in consoles {
            let identity = &row.identity;
            let platform = identity.platform_id.platform();
            let port = port_of(platform, identity.last_port);
            out.push_str(&format!(
                r#"<tbody class="console"><tr><td><details><summary>{}</summary></details></td>
<td><code>{}</code></td><td>{}</td>
<td class="num">{}</td><td class="num">{}</td></tr>
<tr class="ports"><td colspan="5">{}</td></tr></tbody>"#,
                escape(port.console_tag(platform)),
                escape(&identity.platform_id.pretty()),
                identity
                    .platform_name
                    .as_deref()
                    .map(escape)
                    .unwrap_or_else(|| r#"<span class="tag">not reported</span>"#.into()),
                row.stats.sessions_hosted,
                row.stats.sessions_joined,
                port_breakdown(&row.ports),
            ));
        }
        out.push_str("</table></div>");
    }

    out.push_str(&plays_on(played_on));

    // Totalled across every console, which is the number an account is for.
    let total: PlayStats = consoles.iter().fold(PlayStats::default(), |mut acc, row| {
        let s = &row.stats;
        acc.sessions_hosted += s.sessions_hosted;
        acc.sessions_joined += s.sessions_joined;
        acc.direct_links += s.direct_links;
        acc.relayed_links += s.relayed_links;
        acc
    });
    // **Hours come from the history, not from the consoles linked today**, so
    // this adds up to exactly what the "Plays on" list above it shows. A
    // console the player has unlinked keeps counting: those hours were played.
    let seconds_played: i64 = played_on.iter().map(|p| p.seconds).sum();
    let links = total.direct_links + total.relayed_links;
    let direct = if links > 0 {
        format!("{} of {}", total.direct_links, links)
    } else {
        "—".into()
    };
    out.push_str(&format!(
        r#"<h2>Play</h2><div class="panel"><table>
<tr><th>Sessions hosted</th><td class="num">{}</td></tr>
<tr><th>Sessions joined</th><td class="num">{}</td></tr>
<tr><th>Connected directly</th><td class="num">{direct}</td></tr>
<tr><th>Hours played</th><td class="num">{hours}</td></tr>
</table></div>"#,
        total.sessions_hosted,
        total.sessions_joined,
        hours = hours(seconds_played),
    ));
    out
}

/// **"Playing now"** -- the consoles that are in a world at this moment, the
/// player signed in on each, and under them whoever plays beside them in split
/// screen. Nothing at all when no console is, which is most of the time.
///
/// `player` is already escaped; it is the page's own heading.
fn playing_now(player: &str, consoles: &[ConsoleRow]) -> String {
    let mut rows = String::new();
    for row in consoles {
        let Some(beside) = &row.playing else { continue };
        let platform = row.identity.platform_id.platform();
        let port = port_of(platform, row.identity.last_port);
        rows.push_str(&format!(
            r#"<tr><td>{}</td><td>{player}</td><td class="tag">{}</td></tr>"#,
            escape(port.console_label(platform)),
            status(&row.presence),
        ));
        for b in beside {
            rows.push_str(&format!(
                r#"<tr><td></td><td>{}{}</td><td></td></tr>"#,
                escape(&b.name),
                if b.guest { r#" <span class="tag">guest</span>"# } else { "" },
            ));
        }
    }
    if rows.is_empty() {
        return rows;
    }
    format!(
        r#"<h2>Playing now</h2><div class="panel"><table>
<tr><th>Console</th><th>Player</th><th></th></tr>{rows}</table></div>"#
    )
}

/// A player's name with what they are doing beside it. Both already escaped.
fn titled(name: &str, doing: Option<&str>) -> String {
    match doing {
        Some(doing) => format!(r#"<h1>{name} <span class="status">{doing}</span></h1>"#),
        None => format!("<h1>{name}</h1>"),
    }
}

/// "Singleplayer &middot; a1.1.2 &middot; 3DAlpha". Escaped.
fn status(p: &Presence) -> String {
    let activity = match p.activity {
        Activity::Offline => return "Offline".into(),
        Activity::Online => "Online",
        Activity::Singleplayer => "Singleplayer",
        Activity::Multiplayer => "Multiplayer",
    };
    let mut parts = vec![activity.to_string()];
    parts.extend(p.version.as_ref().map(|v| escape(v.tag())));
    parts.extend(p.port.map(|port| escape(port.label())));
    parts.join(" &middot; ")
}

/// Who is looking at a player's page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// Nobody with an account.
    Stranger,
    Yourself,
    Other(Standing),
}

/// What a button that changes a friendship says and does.
fn friend_button(action: &str, handle: &str, label: &str, quiet: bool) -> String {
    format!(
        r#"<form method="post" action="/friends/{action}" style="display:inline;margin:0 8px 0 0">
<input type="hidden" name="handle" value="{}">
<button{} type="submit">{label}</button></form>"#,
        escape(handle),
        if quiet { r#" class="quiet""# } else { "" },
    )
}

fn friend_buttons(handle: &str, standing: Standing) -> String {
    match standing {
        Standing::None => friend_button("add", handle, "Add friend", false),
        Standing::Friends => friend_button("remove", handle, "Remove", true),
        Standing::YouAsked => friend_button("remove", handle, "Take back request", true),
        Standing::TheyAsked => {
            friend_button("add", handle, "Accept", false)
                + &friend_button("remove", handle, "Decline", true)
        }
    }
}

/// A player's page, as anybody may see it.
///
/// **No identity, no friend-list name and no guest is on it.** A friend code is
/// enough to take a console's identity (docs/identity.md), a console's own name
/// was given to that console's friends, and so the consoles are only counted
/// here by kind. `presence` is `None` for whoever may not know it.
pub fn player(
    player: &Player,
    relation: Relation,
    presence: Option<&Presence>,
    played_on: &[PlayedOn],
) -> String {
    let mut out = titled(&escape(&player.name), presence.map(status).as_deref());
    out.push_str(&format!(r#"<p class="sub"><code>{}</code></p>"#, escape(&player.handle)));
    out.push_str(&match relation {
        Relation::Stranger => {
            r#"<p class="tag"><a href="/login">Sign in</a> to add friends.</p>"#.to_string()
        }
        Relation::Yourself => {
            r#"<p class="tag">This is you. Only your friends see whether you are online.</p>"#
                .to_string()
        }
        Relation::Other(standing) => friend_buttons(&player.handle, standing),
    });

    let seconds: i64 = played_on.iter().map(|p| p.seconds).sum();
    out.push_str(&format!(
        r#"<h2>Play</h2><div class="panel"><table>
<tr><th>Hours played</th><td class="num">{}</td></tr>"#,
        hours(seconds)
    ));
    for (label, seconds) in hours_per_console(played_on) {
        out.push_str(&format!(
            r#"<tr><td>{}</td><td class="num">{}</td></tr>"#,
            escape(label),
            hours(seconds)
        ));
    }
    out.push_str("</table></div>");
    out
}

/// Several players of one display name, told apart by their usernames.
pub fn players(name: &str, found: &[Player]) -> String {
    let mut out = format!(
        r#"<h1>Players called {}</h1><div class="panel"><table>
<tr><th>Name</th><th>Username</th></tr>"#,
        escape(name)
    );
    for p in found {
        out.push_str(&format!("<tr><td>{}</td><td><code>{}</code></td></tr>", link(p), escape(&p.handle)));
    }
    out.push_str("</table></div>");
    out
}

fn link(p: &Player) -> String {
    format!(r#"<a href="/player/{}">{}</a>"#, escape(&p.handle), escape(&p.name))
}

/// Friends, and the requests that are waiting either way.
pub fn friends(rows: &[(Player, Standing, Presence)], error: Option<&str>) -> String {
    let mut out = String::from("<h1>Friends</h1>");
    if let Some(e) = error {
        out.push_str(&format!(r#"<p class="err">{}</p>"#, escape(e)));
    }
    out.push_str(
        r#"<div class="panel"><form method="get" action="/player">
<label for="name">Find a player by username or display name</label>
<input id="name" name="name" autocomplete="off" autocapitalize="none" spellcheck="false" required>
<p><button type="submit">Find</button></p>
</form></div>"#,
    );
    for (standing, title) in [
        (Standing::TheyAsked, "Asking to be friends"),
        (Standing::Friends, "Your friends"),
        (Standing::YouAsked, "Waiting for an answer"),
    ] {
        let mut group: Vec<_> = rows.iter().filter(|(_, s, _)| *s == standing).collect();
        if group.is_empty() {
            if standing == Standing::Friends {
                out.push_str(r#"<h2>Your friends</h2><p class="tag">Nobody yet.</p>"#);
            }
            continue;
        }
        // Whoever is playing first; by username within that, as they came.
        group.sort_by_key(|(_, _, presence)| std::cmp::Reverse(presence.activity));
        out.push_str(&format!(r#"<h2>{title}</h2><div class="panel"><table>"#));
        for (p, _, presence) in group {
            out.push_str(&format!(
                r#"<tr><td>{}</td><td><code>{}</code></td><td class="tag">{}</td><td>{}</td></tr>"#,
                link(p),
                escape(&p.handle),
                if standing == Standing::Friends { status(presence) } else { String::new() },
                friend_buttons(&p.handle, standing),
            ));
        }
        out.push_str("</table></div>");
    }
    out
}

/// Hours per kind of console rather than per namespace, so a Switch and a
/// Switch 2 are two entries. In namespace order, then by name ("Nintendo
/// Switch" before "Nintendo Switch 2"), so it reads the same whatever was
/// played first.
fn hours_per_console(played_on: &[PlayedOn]) -> Vec<(&'static str, i64)> {
    let mut out: Vec<((Platform, &'static str), i64)> = Vec::new();
    for entry in played_on {
        let key = console_of(entry);
        match out.iter_mut().find(|(k, _)| *k == key) {
            Some((_, seconds)) => *seconds += entry.seconds,
            None => out.push((key, entry.seconds)),
        }
    }
    out.sort_by_key(|(key, _)| *key);
    out.into_iter().map(|((_, label), seconds)| (label, seconds)).collect()
}

fn console_of(p: &PlayedOn) -> (Platform, &'static str) {
    let platform = p.platform_id.platform();
    (platform, port_of(platform, p.port).console_label(platform))
}

/// **"Plays on"** &mdash; every console this player has ever played on, with the
/// hours on each and a per-platform total above them.
///
/// A console that has since been unlinked still appears, tagged as such: the
/// hours were played and the list would be a lie without them. A console that
/// is linked but has never been played shows zero rather than being hidden,
/// because a player who has just linked one wants to see it land here.
fn plays_on(played_on: &[PlayedOn]) -> String {
    if played_on.is_empty() {
        return String::from(
            r#"<h2>Plays on</h2><div class="panel"><p class="tag">Nothing yet &mdash;
this player has not been online on a console.</p></div>"#,
        );
    }

    let summary: Vec<String> = hours_per_console(played_on)
        .into_iter()
        .map(|(label, seconds)| format!("{} ({} h)", escape(label), hours(seconds)))
        .collect();

    let mut out = format!(
        r#"<h2>Plays on</h2><p class="sub">{}</p><div class="panel"><table>
<tr><th>Platform</th><th>Console</th><th>Name</th><th class="num">Hours</th><th></th></tr>"#,
        summary.join(" &middot; ")
    );
    for entry in played_on {
        let (_, label) = console_of(entry);
        let note = if entry.still_linked {
            String::new()
        } else {
            r#"<span class="tag">unlinked</span>"#.to_string()
        };
        out.push_str(&format!(
            r#"<tr><td>{}</td><td><code>{}</code></td><td>{}</td>
<td class="num">{}</td><td>{note}</td></tr>"#,
            escape(label),
            escape(&entry.platform_id.pretty()),
            entry
                .platform_name
                .as_deref()
                .map(escape)
                .unwrap_or_else(|| r#"<span class="tag">not reported</span>"#.into()),
            hours(entry.seconds),
        ));
    }
    out.push_str("</table></div>");
    out
}

/// Settings. Reached only with an account; a console-only session is sent to
/// register or sign in first, because there is nothing here it could change.
pub fn settings(
    account: &Account,
    linked: &[Identity],
    error: Option<&str>,
    notice: Option<&str>,
) -> String {
    let mut out = String::from("<h1>Settings</h1>");
    if let Some(e) = error {
        out.push_str(&format!(r#"<p class="err">{}</p>"#, escape(e)));
    }
    if let Some(n) = notice {
        out.push_str(&format!(r#"<p style="color:var(--accent)">{}</p>"#, escape(n)));
    }

    out.push_str(&format!(
        r#"<div class="panel"><h2>Name</h2>
<p class="tag">Username <code>{}</code> &mdash; permanent.</p>
<form method="post" action="/settings/name">
<label for="display">Display name</label>
<input id="display" name="display" value="{}" required maxlength="{}">
<p><button type="submit">Save</button></p>
</form></div>

<div class="panel"><h2>Email</h2>
<p class="tag">Optional, and nothing is sent to it yet. Clear the box to remove it.</p>
<form method="post" action="/settings/email">
<label for="email">Email address</label>
<input id="email" name="email" type="email" value="{}" maxlength="254">
<p><button type="submit">Save</button></p>
</form></div>

<div class="panel"><h2>Password</h2>
<form method="post" action="/settings/password">
<label for="current">Current password</label>
<input id="current" name="current" type="password" autocomplete="current-password" required>
<label for="fresh" style="margin-top:12px">New password</label>
<input id="fresh" name="fresh" type="password" autocomplete="new-password" required>
<label for="confirm" style="margin-top:12px">New password again</label>
<input id="confirm" name="confirm" type="password" autocomplete="new-password" required>
<p><button type="submit">Change password</button></p>
</form></div>"#,
        escape(account.handle.as_str()),
        escape(&account.display_name),
        MAX_DISPLAY_NAME_LEN,
        account.email.as_deref().map(escape).unwrap_or_default(),
    ));

    out.push_str(r#"<div class="panel"><h2>Linked consoles</h2><table>
<tr><th>Platform</th><th>Identity</th><th>Name</th><th></th></tr>"#);
    if linked.is_empty() {
        out.push_str(r#"<tr><td colspan="4" class="tag">None yet.</td></tr>"#);
    }
    for identity in linked {
        let action = format!(
            r#"<form method="post" action="/settings/unlink" style="margin:0">
<input type="hidden" name="identity" value="{}">
<button class="quiet" type="submit">Unlink</button></form>"#,
            escape(&identity.platform_id.canonical())
        );
        out.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{action}</td></tr>",
            escape(
                port_of(identity.platform_id.platform(), identity.last_port)
                    .console_tag(identity.platform_id.platform())
            ),
            escape(&identity.platform_id.pretty()),
            identity
                .platform_name
                .as_deref()
                .map(escape)
                .unwrap_or_else(|| "—".into()),
        ));
    }
    out.push_str("</table></div>");

    out.push_str(
        r#"<div class="panel"><h2>Link a console</h2>
<p class="tag">On the console, open Multiplayer &rarr; Internet &rarr; Link this
console. It shows an eight-character code; type it here. The console then plays
under this account's name.</p>
<form method="post" action="/settings/link">
<label for="code">Link code</label>
<input id="code" name="code" autocomplete="off" autocapitalize="characters"
       spellcheck="false" placeholder="ABCD2345" required>
<p><button type="submit">Link</button></p>
</form></div>"#,
    );
    out
}

pub fn message(title: &str, body: &str) -> String {
    format!("<h1>{}</h1><p class=\"sub\">{}</p>", escape(title), escape(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::msg::Beside;

    /// A Mii name is attacker-controlled and reaches this page directly.
    #[test]
    fn interpolated_text_is_escaped() {
        let nasty = r#"<script>alert('x')</script>&"#;
        let out = escape(nasty);
        assert!(!out.contains('<'), "{out}");
        assert!(!out.contains('>'));
        assert!(!out.contains('\''));
        assert_eq!(
            out,
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;"
        );
    }

    #[test]
    fn escaping_leaves_ordinary_text_alone() {
        assert_eq!(escape("Grisu the Builder"), "Grisu the Builder");
        assert_eq!(escape(""), "");
    }

    /// A hostile screen name must not break out through any page that shows it.
    #[test]
    fn a_hostile_console_name_cannot_inject_into_a_profile() {
        use crate::identity::platform_id::{friend_code_for, Platform, PlatformId};
        let code = format!("{:012}", friend_code_for(0x1111_1111));
        let identity = Identity {
            platform_id: PlatformId::new(Platform::Ctr, &code).unwrap(),
            platform_name: Some("<img src=x onerror=alert(1)>".into()),
            account: None,
            last_port: None,
        };
        let name = crate::identity::account::resolve_display_name(&identity, None);
        let played_on = vec![PlayedOn {
            platform_id: identity.platform_id.clone(),
            platform_name: identity.platform_name.clone(),
            port: None,
            seconds: 3600,
            first_played: 0,
            last_played: 0,
            still_linked: false,
        }];
        let row = ConsoleRow {
            identity,
            stats: PlayStats::default(),
            ports: Vec::new(),
            // A guest's name is typed by whoever holds the gamepad.
            playing: Some(vec![Beside { name: "<b>Guest</b>".into(), guest: true }]),
            presence: Presence::default(),
        };
        let html = profile(&name, None, &[row], &played_on, None);
        assert!(!html.contains("<img src=x"), "{html}");
        assert!(html.contains("&lt;img src=x"));
        assert!(!html.contains("<b>Guest"), "{html}");
        assert!(html.contains("&lt;b&gt;Guest&lt;/b&gt;"), "{html}");
        // The "Plays on" list shows the same name again, so it gets its own
        // assertion rather than riding on the console table's.
        let (_, plays_on) = html.split_once("Plays on").expect("the section renders");
        assert!(!plays_on.contains("<img src=x"), "{plays_on}");
        assert!(plays_on.contains("&lt;img src=x"), "{plays_on}");
    }

    /// Both names on these pages are chosen by their player.
    #[test]
    fn a_hostile_display_name_cannot_inject_into_a_friends_pages() {
        let p = Player {
            id: crate::identity::account::AccountId(1),
            handle: "mallory".into(),
            name: r#""><script>x</script>"#.into(),
        };
        let other = Relation::Other(Standing::TheyAsked);
        for html in [
            player(&p, other, Some(&Presence::default()), &[]),
            players(&p.name, &[p.clone(), p.clone()]),
            friends(&[(p.clone(), Standing::Friends, Presence::default())], Some(&p.name)),
        ] {
            assert!(!html.contains("<script"), "{html}");
            assert!(html.contains("&lt;script&gt;"), "{html}");
        }
    }

    #[test]
    fn the_shell_switches_its_nav_on_sign_in() {
        assert!(shell("T", false, "").contains("/login"));
        assert!(shell("T", false, "").contains("/register"));
        assert!(!shell("T", false, "").contains("/settings"));
        assert!(shell("T", true, "").contains("/settings"));
        assert!(shell("T", true, "").contains("/logout"));
    }

    #[test]
    fn the_home_page_reports_a_dash_before_any_connections() {
        let html = home(&Totals::default(), &[], 0, 0);
        assert!(html.contains("—"));
        let busy = home(
            &Totals {
                identities: 4,
                accounts: 2,
                direct_links: 3,
                relayed_links: 1,
                worlds_hosted: 7,
                worlds_transferred: 5,
                seconds_played: 9000,
            },
            &[(Platform::Ctr, Port::ThreeDAlpha, 5400), (Platform::Cafe, Port::AlphaU, 3600)],
            2,
            1,
        );
        assert!(busy.contains("75%"), "{busy}");
        assert!(busy.contains(r#"Sessions connected</th><td class="num">4<"#), "{busy}");
        assert!(busy.contains(r#"Worlds hosted online</th><td class="num">7<"#), "{busy}");
        assert!(busy.contains(r#"Worlds transferred</th><td class="num">5<"#), "{busy}");
        assert!(busy.contains(r#"Total hours played</th><td class="num">2.5<"#), "{busy}");
    }

    /// The front page's breakdown is per port, and a port nobody has played
    /// on is absent rather than a row of zeroes.
    #[test]
    fn the_home_page_breaks_hours_down_by_port() {
        let totals = Totals { seconds_played: 3600, ..Totals::default() };
        let only_3ds = home(&totals, &[(Platform::Ctr, Port::ThreeDAlpha, 3600)], 0, 0);
        assert!(only_3ds.contains("Nintendo 3DS"), "{only_3ds}");
        assert!(!only_3ds.contains("Wii U"), "no Wii U row before AlphaU: {only_3ds}");

        let both = home(
            &Totals { seconds_played: 7200, ..Totals::default() },
            &[(Platform::Ctr, Port::ThreeDAlpha, 3600), (Platform::Cafe, Port::AlphaU, 3600)],
            0,
            0,
        );
        assert!(both.contains("Wii U"), "{both}");
        assert!(both.contains("AlphaU"), "{both}");

        // Nothing played anywhere: no table at all rather than an empty one.
        assert!(!home(&Totals::default(), &[(Platform::Ctr, Port::ThreeDAlpha, 0)], 0, 0)
            .contains("Hours by port"));
    }

    /// One namespace, two ports, two consoles: the AlphaSwitch² row is a
    /// Switch 2, and an unlisted build on a Switch is still a Switch.
    #[test]
    fn the_switch_and_the_switch_2_are_two_rows() {
        let html = home(
            &Totals { seconds_played: 5400, ..Totals::default() },
            &[
                (Platform::Nx, Port::AlphaSwitch, 3600),
                (Platform::Nx, Port::AlphaSwitch2, 1800),
                (Platform::Nx, Port::Other, 0),
            ],
            0,
            0,
        );
        assert!(html.contains(
            r#"<tr><td>Nintendo Switch</td><td class="tag">AlphaSwitch</td><td class="num">1.0<"#
        ), "{html}");
        assert!(html.contains(
            r#"<tr><td>Nintendo Switch 2</td><td class="tag">AlphaSwitch²</td><td class="num">0.5<"#
        ), "{html}");
        assert!(html.contains(r#"<tr><td>Nintendo Switch</td><td class="tag">Other</td>"#), "{html}");
    }

    /// The list the player asked for: every console they have ever played on,
    /// including one they have since unlinked.
    #[test]
    fn plays_on_keeps_a_console_that_has_been_unlinked() {
        use crate::identity::platform_id::{friend_code_for, principal_id_string, PlatformId};
        let ctr = PlatformId::new(
            Platform::Ctr,
            &format!("{:012}", friend_code_for(0x1111_1111)),
        )
        .unwrap();
        let wiiu = PlatformId::new(Platform::Cafe, &principal_id_string(0x2222_2222)).unwrap();
        let played_on = vec![
            PlayedOn {
                platform_id: ctr,
                platform_name: Some("Grisu".into()),
                port: Some(Port::ThreeDAlpha),
                seconds: 7200,
                first_played: 1,
                last_played: 2,
                still_linked: true,
            },
            PlayedOn {
                platform_id: wiiu,
                platform_name: Some("Grisu".into()),
                port: None,
                seconds: 1800,
                first_played: 1,
                last_played: 2,
                still_linked: false,
            },
        ];
        let html = plays_on(&played_on);
        assert!(html.contains("Plays on"), "{html}");
        assert!(html.contains("Nintendo 3DS (2.0 h)"), "{html}");
        assert!(html.contains("Wii U (0.5 h)"), "{html}");
        assert_eq!(html.matches("unlinked").count(), 1, "only the Wii U: {html}");
    }

    /// A Switch and a Switch 2 on one account are two consoles in the list and
    /// two entries in the summary, told apart by the build each logged in with.
    /// One that has not logged in since ports were recorded is a Switch.
    #[test]
    fn plays_on_tells_a_switch_2_from_a_switch() {
        use crate::identity::platform_id::{wii_u_user_id, PlatformId};
        let switch = |tag: u8| PlatformId::new(Platform::Nx, &wii_u_user_id(&[tag; 16])).unwrap();
        let entry = |id, port, seconds| PlayedOn {
            platform_id: id,
            platform_name: Some("Grisu".into()),
            port,
            seconds,
            first_played: 1,
            last_played: 2,
            still_linked: true,
        };
        // The Switch 2 first, so the summary's order is not the list's.
        let html = plays_on(&[
            entry(switch(2), Some(Port::AlphaSwitch2), 1800),
            entry(switch(1), Some(Port::AlphaSwitch), 3600),
            entry(switch(3), None, 3600),
        ]);
        assert!(
            html.contains("Nintendo Switch (2.0 h) &middot; Nintendo Switch 2 (0.5 h)"),
            "{html}"
        );
        assert_eq!(html.matches("<tr><td>Nintendo Switch 2</td>").count(), 1, "{html}");
        assert_eq!(html.matches("<tr><td>Nintendo Switch</td>").count(), 2, "{html}");
    }

    /// The console list names a Switch 2 as one, has no port column, and opens
    /// each console to its hours per port -- a full-width row of its own, so
    /// the table keeps the width it had before ports.
    #[test]
    fn a_console_opens_to_its_hours_on_each_port() {
        use crate::identity::platform_id::{wii_u_user_id, PlatformId};
        let identity = Identity {
            platform_id: PlatformId::new(Platform::Nx, &wii_u_user_id(&[7; 16])).unwrap(),
            platform_name: Some("Grisu".into()),
            account: None,
            last_port: Some(Port::AlphaSwitch2),
        };
        let name = crate::identity::account::resolve_display_name(&identity, None);
        let row = ConsoleRow {
            identity,
            stats: PlayStats::default(),
            ports: vec![(Port::AlphaSwitch2, 5400), (Port::Other, 360)],
            playing: None,
            presence: Presence::default(),
        };
        let html = profile(&name, None, &[row], &[], None);
        assert!(!html.contains("Last port"), "{html}");
        assert!(!html.contains("Playing now"), "in no world: {html}");
        assert!(html.contains("<details><summary>switch 2</summary></details>"), "{html}");
        let (_, ports) = html.split_once(r#"<tr class="ports"><td colspan="5">"#).unwrap();
        assert!(ports.contains(r#"<td class="tag">AlphaSwitch²</td><td class="num">1.5 h<"#), "{ports}");
        assert!(ports.contains(r#"<td class="tag">Other</td><td class="num">0.1 h<"#), "{ports}");
        // Hidden until the console is opened; the style is what shows it.
        assert!(STYLE.contains("tbody.console:has(details[open]) tr.ports{display:table-row}"));

        // A console with nothing played says so rather than opening to nothing.
        assert!(port_breakdown(&[]).contains("No hours"));
    }
}
