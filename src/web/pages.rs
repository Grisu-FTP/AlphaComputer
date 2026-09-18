//! HTML, written by hand.
//!
//! **No template engine and no JavaScript.** The site is five pages of text and
//! three forms; a build-time templating dependency would be more machinery than
//! the thing it renders. Everything interpolated goes through [`escape`].

use crate::db::{PlayStats, Totals};
use crate::identity::account::{Account, DisplayName, Identity};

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
header a:hover{color:var(--accent)}
main{max-width:760px;margin:0 auto;padding:24px 16px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px;color:var(--accent)}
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
.err{color:var(--warn)}
form{margin:8px 0}
label{display:block;color:var(--dim);font-size:13px;margin-bottom:4px}
footer{color:var(--dim);font-size:13px;border-top:1px solid var(--line);padding:16px;margin-top:40px;text-align:center}
code{background:#111;padding:2px 6px;border-radius:3px}
@media(prefers-color-scheme:light){
  :root{--bg:#faf9f5;--panel:#fff;--ink:#22201c;--dim:#6b6862;--line:#e0ddd5;--accent:#4a7c3f}
  button{color:#fff}
}
"#;

pub fn shell(title: &str, logged_in: bool, body: &str) -> String {
    let nav = if logged_in {
        r#"<a href="/">Home</a><a href="/me">Profile</a><a href="/settings">Settings</a><a href="/logout">Sign out</a>"#
    } else {
        r#"<a href="/">Home</a><a href="/login">Sign in</a>"#
    };
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{} — AlphaComputer</title><style>{}</style></head>
<body><header>{}</header><main>{}</main>
<footer>AlphaComputer — it matches players up. It does not run your world.</footer>
</body></html>"#,
        escape(title),
        STYLE,
        nav,
        body
    )
}

pub fn home(totals: &Totals, sessions_open: usize, relays_open: usize) -> String {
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
<tr><th>Connections made directly</th><td class="num">{direct_pct}</td></tr>
</table></div>
<h2>Getting in</h2>
<p>On your console, open <strong>Multiplayer &rarr; Internet &rarr; Link this console</strong>.
It shows an eight-character code. <a href="/login">Type it here</a>.</p>"#,
        totals.identities, totals.accounts
    )
}

pub fn login(error: Option<&str>) -> String {
    let err = error
        .map(|e| format!(r#"<p class="err">{}</p>"#, escape(e)))
        .unwrap_or_default();
    format!(
        r#"<h1>Sign in</h1>
<p class="sub">There is no password. Your console is the credential.</p>
{err}
<div class="panel">
<form method="post" action="/login">
<label for="code">Link code from your console</label>
<input id="code" name="code" autocomplete="off" autocapitalize="characters"
       spellcheck="false" placeholder="ABCD2345" required>
<p><button type="submit">Sign in</button></p>
</form>
</div>
<p class="tag">Ask for a code on the console under
Multiplayer &rarr; Internet &rarr; Link this console. A code lasts ten minutes
and works once.</p>"#
    )
}

pub fn profile(
    name: &DisplayName,
    identity: &Identity,
    account: Option<&Account>,
    stats: &PlayStats,
) -> String {
    let heading = escape(&name.label());
    let account_row = match account {
        Some(a) => format!(
            r#"<tr><th>Account</th><td>{} <span class="tag">handle</span></td></tr>"#,
            escape(a.handle.as_str())
        ),
        None => r#"<tr><th>Account</th><td class="tag">none — <a href="/settings">create one</a>
            to use the same name on every console</td></tr>"#
            .to_string(),
    };
    let total = stats.direct_links + stats.relayed_links;
    let direct = if total > 0 {
        format!("{} of {}", stats.direct_links, total)
    } else {
        "—".into()
    };
    format!(
        r#"<h1>{heading}</h1>
<p class="sub">{}</p>
<div class="panel"><table>
<tr><th>Console</th><td><code>{}</code></td></tr>
{account_row}
<tr><th>Friend-list name</th><td>{}</td></tr>
</table></div>
<h2>Play</h2>
<div class="panel"><table>
<tr><th>Sessions hosted</th><td class="num">{}</td></tr>
<tr><th>Sessions joined</th><td class="num">{}</td></tr>
<tr><th>Connected directly</th><td class="num">{direct}</td></tr>
<tr><th>Hours online</th><td class="num">{:.1}</td></tr>
</table></div>"#,
        if name.is_account() {
            "Signed in with an account, so this name is used on every linked console."
        } else {
            "No account yet, so this is the name your console's friend list reports."
        },
        escape(&identity.platform_id.pretty()),
        identity
            .platform_name
            .as_deref()
            .map(escape)
            .unwrap_or_else(|| r#"<span class="tag">not reported</span>"#.into()),
        stats.sessions_hosted,
        stats.sessions_joined,
        stats.seconds_online as f64 / 3600.0,
    )
}

pub fn settings(
    account: Option<&Account>,
    linked: &[Identity],
    current: &Identity,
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

    match account {
        None => {
            out.push_str(
                r#"<p class="sub">You do not have an account yet. Your consoles work without
one; an account gives you a single name across all of them.</p>
<div class="panel"><h2>Create an account</h2>
<form method="post" action="/settings/create">
<label for="handle">Handle — unique, letters, digits and underscores</label>
<input id="handle" name="handle" required minlength="3" maxlength="20" autocomplete="off">
<label for="display" style="margin-top:12px">Display name — what other players see</label>
<input id="display" name="display" required maxlength="32" autocomplete="off">
<p><button type="submit">Create</button></p>
</form></div>"#,
            );
        }
        Some(a) => {
            out.push_str(&format!(
                r#"<div class="panel"><h2>Name</h2>
<p class="tag">Handle <code>{}</code> — permanent.</p>
<form method="post" action="/settings/name">
<label for="display">Display name</label>
<input id="display" name="display" value="{}" required maxlength="32">
<p><button type="submit">Save</button></p>
</form></div>"#,
                escape(a.handle.as_str()),
                escape(&a.display_name)
            ));

            out.push_str(r#"<div class="panel"><h2>Linked consoles</h2><table>
<tr><th>Platform</th><th>Identity</th><th>Name</th><th></th></tr>"#);
            for identity in linked {
                let is_current = identity.platform_id == current.platform_id;
                let action = if linked.len() > 1 && !is_current {
                    format!(
                        r#"<form method="post" action="/settings/unlink" style="margin:0">
<input type="hidden" name="identity" value="{}">
<button class="quiet" type="submit">Unlink</button></form>"#,
                        escape(&identity.platform_id.canonical())
                    )
                } else if is_current {
                    r#"<span class="tag">this one</span>"#.to_string()
                } else {
                    r#"<span class="tag">last one</span>"#.to_string()
                };
                out.push_str(&format!(
                    "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{action}</td></tr>",
                    escape(identity.platform_id.platform().tag()),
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
                r#"<div class="panel"><h2>Link another console</h2>
<p class="tag">Get a link code on the other console, then type it here. It joins
this account and starts using this name.</p>
<form method="post" action="/settings/link">
<label for="code">Link code</label>
<input id="code" name="code" autocomplete="off" placeholder="ABCD2345" required>
<p><button type="submit">Link</button></p>
</form></div>"#,
            );
        }
    }
    out
}

pub fn message(title: &str, body: &str) -> String {
    format!("<h1>{}</h1><p class=\"sub\">{}</p>", escape(title), escape(body))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        };
        let name = crate::identity::account::resolve_display_name(&identity, None);
        let html = profile(&name, &identity, None, &PlayStats::default());
        assert!(!html.contains("<img src=x"), "{html}");
        assert!(html.contains("&lt;img src=x"));
    }

    #[test]
    fn the_shell_switches_its_nav_on_sign_in() {
        assert!(shell("T", false, "").contains("/login"));
        assert!(!shell("T", false, "").contains("/settings"));
        assert!(shell("T", true, "").contains("/settings"));
        assert!(shell("T", true, "").contains("/logout"));
    }

    #[test]
    fn the_home_page_reports_a_dash_before_any_connections() {
        let html = home(&Totals::default(), 0, 0);
        assert!(html.contains("—"));
        let busy = home(
            &Totals { identities: 4, accounts: 2, direct_links: 3, relayed_links: 1 },
            2,
            1,
        );
        assert!(busy.contains("75%"), "{busy}");
    }
}
