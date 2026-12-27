//! The website flow the player actually walks: register, sign in, link a
//! console. Driven through the real router, so the forms, the redirects and the
//! cookie are all exercised rather than only the functions behind them.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use tower::ServiceExt;

use alphacomputer::db::Db;
use alphacomputer::identity::auth::PublicKey;
use alphacomputer::identity::port::Port;
use alphacomputer::identity::platform_id::{
    friend_code_for, principal_id_string, wii_u_user_id, Platform, PlatformId,
};
use alphacomputer::rendezvous::server::Rendezvous;
use alphacomputer::web::linkcode;
use alphacomputer::web::routes::{router, WebState};
use alphacomputer::wire::msg::{Beside, ClientMsg, ServerMsg, WorldKind};
use alphacomputer::identity::sealed;

struct Site {
    app: Router,
    db: Arc<Db>,
    /// The control plane the pages read, for tests that also play.
    rendezvous: Arc<Mutex<Rendezvous>>,
}

impl Site {
    fn new() -> Self {
        let db = Arc::new(Db::in_memory().unwrap());
        let rendezvous = Arc::new(Mutex::new(Rendezvous::new(
            Arc::clone(&db),
            16,
            4,
            true,
            None,
        )));
        let app =
            router(WebState { db: Arc::clone(&db), rendezvous: Arc::clone(&rendezvous) });
        Self { app, db, rendezvous }
    }

    async fn get(&self, uri: &str, cookie: Option<&str>) -> (StatusCode, String, Option<String>) {
        let mut req = Request::builder().uri(uri);
        if let Some(cookie) = cookie {
            req = req.header(header::COOKIE, format!("ac_session={cookie}"));
        }
        self.send(req.body(Body::empty()).unwrap()).await
    }

    async fn post(
        &self,
        uri: &str,
        form: &str,
        cookie: Option<&str>,
    ) -> (StatusCode, String, Option<String>) {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(cookie) = cookie {
            req = req.header(header::COOKIE, format!("ac_session={cookie}"));
        }
        self.send(req.body(Body::from(form.to_string())).unwrap()).await
    }

    /// Returns the status, the body, and the session token the response set.
    async fn send(&self, req: Request<Body>) -> (StatusCode, String, Option<String>) {
        let response = self.app.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let token = response
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("ac_session="))
            .map(|v| v.split(';').next().unwrap_or("").to_string())
            .filter(|t| !t.is_empty());
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).to_string(), token)
    }

    /// A console that has logged in over UDP and asked for a link code.
    fn console_code(&self, principal: u32, name: &str) -> (PlatformId, String) {
        let code = format!("{:012}", friend_code_for(principal));
        self.code_for(PlatformId::new(Platform::Ctr, &code).unwrap(), principal, name)
    }

    /// The same, for a Wii U running AlphaU.
    fn wii_u_code(&self, principal: u32, name: &str) -> (PlatformId, String) {
        let id = PlatformId::new(Platform::Cafe, &principal_id_string(principal)).unwrap();
        self.code_for(id, principal, name)
    }

    /// A Switch user, on whichever of the two builds `port` says.
    fn switch_code(&self, tag: u8, port: Port, name: &str) -> (PlatformId, String) {
        let id = PlatformId::new(Platform::Nx, &wii_u_user_id(&[tag; 16])).unwrap();
        self.code_on(id, u32::from(tag), name, port)
    }

    fn code_for(&self, id: PlatformId, principal: u32, name: &str) -> (PlatformId, String) {
        let port = id.platform().default_port();
        self.code_on(id, principal, name, port)
    }

    fn code_on(&self, id: PlatformId, principal: u32, name: &str, port: Port) -> (PlatformId, String) {
        use ed25519_dalek::SigningKey;
        let signing = SigningKey::from_bytes(&[(principal & 0xFF) as u8; 32]);
        let key = PublicKey::from_bytes(signing.verifying_key().as_bytes()).unwrap();
        self.db.record_login(&id, &key, Some(name), true, port).unwrap();
        let (code, _) = linkcode::issue(&self.db, &id).unwrap();
        (id, code)
    }
}

const GOOD: &str =
    "username=Grisu&display=Grisu+the+Builder&email=grisu%40example.com\
     &password=a+good+long+password&confirm=a+good+long+password";

#[tokio::test]
async fn register_then_sign_in_then_link_a_console() {
    let site = Site::new();

    // Register. A new account is sent to settings, because a console is the
    // next thing it needs.
    let (status, _, token) = site.post("/register", GOOD, None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let token = token.expect("registering signs you in");

    let (status, body, _) = site.get("/settings", Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Link a console"), "settings should offer linking");
    assert!(body.contains("None yet."), "no consoles linked at first");

    // The profile shows the account name, not a console's.
    let (_, body, _) = site.get("/me", Some(&token)).await;
    assert!(body.contains("Grisu the Builder"));
    assert!(body.contains("grisu@example.com"));

    // Link a console with the code it printed.
    let (console, code) = site.console_code(0x1111_1111, "MiiName");
    let (status, body, _) = site
        .post("/settings/link", &format!("code={code}"), Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Console linked."), "{body}");
    assert!(body.contains("MiiName"), "the linked console is listed");

    let linked = site.db.identity(&console).unwrap().unwrap();
    assert!(linked.account.is_some(), "the console now belongs to the account");

    // And the console's own stats appear on the account's profile.
    let (_, body, _) = site.get("/me", Some(&token)).await;
    assert!(body.contains(&console.pretty()), "{body}");
}

#[tokio::test]
async fn signing_in_with_a_username_and_password_works_and_wrong_ones_do_not() {
    let site = Site::new();
    site.post("/register", GOOD, None).await;

    let (status, _, token) = site
        .post("/login", "username=Grisu&password=a+good+long+password", None)
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(token.is_some());

    // The username is case-insensitive.
    let (status, _, _) = site
        .post("/login", "username=GRISU&password=a+good+long+password", None)
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // **One message for a bad password and for a username that does not exist**,
    // so the form is not a username oracle.
    let (wrong_status, wrong_body, wrong_token) = site
        .post("/login", "username=Grisu&password=not+the+password", None)
        .await;
    let (missing_status, missing_body, _) = site
        .post("/login", "username=Nobody&password=not+the+password", None)
        .await;
    assert_eq!(wrong_status, StatusCode::UNAUTHORIZED);
    assert_eq!(missing_status, StatusCode::UNAUTHORIZED);
    assert!(wrong_token.is_none(), "a failed sign-in sets no cookie");
    assert_eq!(
        wrong_body.contains("do not match"),
        missing_body.contains("do not match"),
        "the two failures must read the same"
    );
}

#[tokio::test]
async fn registration_refuses_bad_input_and_keeps_what_was_typed() {
    let site = Site::new();

    let cases = [
        ("username=ab&display=D&email=&password=a+good+long+password&confirm=a+good+long+password",
         "3-20 characters"),
        ("username=Grisu&display=D&email=&password=&confirm=", "enter a password"),
        ("username=Grisu&display=D&email=&password=a+good+long+password&confirm=different",
         "do not match"),
        ("username=Grisu&display=D&email=nonsense&password=a+good+long+password&confirm=a+good+long+password",
         "does not look like an email"),
        ("username=Grisu&display=&email=&password=a+good+long+password&confirm=a+good+long+password",
         "display name"),
        ("username=admin&display=D&email=&password=a+good+long+password&confirm=a+good+long+password",
         "reserved"),
    ];
    for (form, expected) in cases {
        let (status, body, token) = site.post("/register", form, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{form}");
        assert!(body.contains(expected), "expected {expected:?} in:\n{body}");
        assert!(token.is_none(), "a refused registration signs nobody in");
    }

    // What was typed comes back; the password never does.
    let (_, body, _) = site
        .post(
            "/register",
            "username=ab&display=Grisu&email=a%40b.com&password=hunter2&confirm=hunter2",
            None,
        )
        .await;
    assert!(body.contains(r#"value="Grisu""#));
    assert!(body.contains(r#"value="a@b.com""#));
    assert!(!body.contains("hunter2"), "a password must not be echoed into the page");
}

/// **There are no strength rules.** A password a checker would reject is a
/// password this server accepts, and it works for signing in afterwards.
#[tokio::test]
async fn a_weak_password_is_accepted_and_works() {
    let site = Site::new();
    for (i, weak) in ["a", "1234", "password", "12345678"].iter().enumerate() {
        let user = format!("User{i}");
        let (status, body, token) = site
            .post(
                "/register",
                &format!("username={user}&display=D&email=&password={weak}&confirm={weak}"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{weak:?} refused: {body}");
        assert!(token.is_some());

        // And it signs in.
        let (status, _, _) = site
            .post("/login", &format!("username={user}&password={weak}"), None)
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{weak:?} would not sign in");
    }

    // The register form carries no minimum for the browser to enforce either.
    let (_, body, _) = site.get("/register", None).await;
    assert!(!body.contains("minlength=\"8\""), "no client-side minimum");
    assert!(!body.contains("at least"), "no strength copy: {body}");
}

#[tokio::test]
async fn a_taken_username_is_refused() {
    let site = Site::new();
    site.post("/register", GOOD, None).await;
    let (status, body, _) = site
        .post(
            "/register",
            "username=GRISU&display=Someone+Else&email=&password=another+long+password\
             &confirm=another+long+password",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("taken"), "{body}");
}

#[tokio::test]
async fn a_console_can_sign_in_with_a_code_and_link_afterwards() {
    let site = Site::new();
    let (console, code) = site.console_code(0x2222_2222, "Steve");

    // A console with no account signs in and sees its own profile.
    let (status, _, token) = site.post("/login/code", &format!("code={code}"), None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let console_token = token.expect("a code signs the console in");

    let (_, body, _) = site.get("/me", Some(&console_token)).await;
    assert!(body.contains("Steve#"), "an unlinked console shows a tagged name: {body}");

    // Settings tells it to get an account rather than offering nothing.
    let (_, body, _) = site.get("/settings", Some(&console_token)).await;
    assert!(body.contains("no account"), "{body}");

    // It registers, links itself with a fresh code, and the name changes.
    let (_, _, account_token) = site.post("/register", GOOD, None).await;
    let account_token = account_token.unwrap();
    let (_, fresh) = {
        let (_, code) = site.console_code(0x2222_2222, "Steve");
        (0, code)
    };
    let (_, body, _) = site
        .post("/settings/link", &format!("code={fresh}"), Some(&account_token))
        .await;
    assert!(body.contains("Console linked."), "{body}");

    // **The console's own open session is upgraded without a re-login.**
    let (_, body, _) = site.get("/me", Some(&console_token)).await;
    assert!(body.contains("Grisu the Builder"), "{body}");
    assert!(!body.contains("Steve#"), "the account name replaces the console's");
    assert!(site.db.identity(&console).unwrap().unwrap().account.is_some());
}

#[tokio::test]
async fn changing_a_password_needs_the_current_one() {
    let site = Site::new();
    let (_, _, token) = site.post("/register", GOOD, None).await;
    let token = token.unwrap();

    // A valid session is not enough on its own.
    let (_, body, _) = site
        .post(
            "/settings/password",
            "current=wrong&fresh=a+brand+new+password&confirm=a+brand+new+password",
            Some(&token),
        )
        .await;
    assert!(body.contains("not your current password"), "{body}");

    let (_, body, _) = site
        .post(
            "/settings/password",
            "current=a+good+long+password&fresh=a+brand+new+password\
             &confirm=a+brand+new+password",
            Some(&token),
        )
        .await;
    assert!(body.contains("Password changed."), "{body}");

    // The old one stops working and the new one starts.
    let (status, _, _) = site
        .post("/login", "username=Grisu&password=a+good+long+password", None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = site
        .post("/login", "username=Grisu&password=a+brand+new+password", None)
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn signed_out_visitors_are_sent_to_sign_in() {
    let site = Site::new();
    for uri in ["/me", "/settings"] {
        let (status, _, _) = site.get(uri, None).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{uri}");
    }
    // A forged cookie is not a session.
    let (status, _, _) = site.get("/me", Some("deadbeef")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // The public pages still work.
    let (status, body, _) = site.get("/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("/register"), "the nav offers registration");
}

#[tokio::test]
async fn signing_out_ends_the_session() {
    let site = Site::new();
    let (_, _, token) = site.post("/register", GOOD, None).await;
    let token = token.unwrap();
    assert_eq!(site.get("/me", Some(&token)).await.0, StatusCode::OK);

    site.post("/logout", "", Some(&token)).await;
    assert_eq!(
        site.get("/me", Some(&token)).await.0,
        StatusCode::SEE_OTHER,
        "the token must stop working"
    );
}

/// A link code belongs to one console and is spent once.
#[tokio::test]
async fn a_link_code_cannot_be_reused_to_link_a_second_account() {
    let site = Site::new();
    let (_, code) = site.console_code(0x3333_3333, "Steve");

    let (_, _, first) = site.post("/register", GOOD, None).await;
    let first = first.unwrap();
    let (_, body, _) = site
        .post("/settings/link", &format!("code={code}"), Some(&first))
        .await;
    assert!(body.contains("Console linked."));

    let (_, _, second) = site
        .post(
            "/register",
            "username=Other&display=Other&email=&password=another+long+password\
             &confirm=another+long+password",
            None,
        )
        .await;
    let second = second.unwrap();
    let (_, body, _) = site
        .post("/settings/link", &format!("code={code}"), Some(&second))
        .await;
    assert!(body.contains("already been used"), "{body}");
}

/// **"Plays on", through the real router.** Two consoles on one account, one of
/// them a Wii U, and the list still names the one that has been unlinked --
/// which is what "every console they have ever played on" has to mean.
#[tokio::test]
async fn a_profile_lists_every_console_the_player_has_played_on() {
    let site = Site::new();
    let (_, _, token) = site.post("/register", GOOD, None).await;
    let token = token.expect("registering signs you in");

    let (ctr, ctr_code) = site.console_code(0x1111_1111, "Grisu");
    let (wiiu, wiiu_code) = site.wii_u_code(0x2222_2222, "GrisuOnU");
    for code in [&ctr_code, &wiiu_code] {
        let (status, body, _) = site
            .post("/settings/link", &format!("code={code}"), Some(&token))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    // Playtime as the server would have credited it: two hours and half an hour.
    site.db.add_playtime(&ctr, ctr.platform().default_port(), 7200).unwrap();
    site.db.add_playtime(&wiiu, wiiu.platform().default_port(), 1800).unwrap();

    let (_, body, _) = site.get("/me", Some(&token)).await;
    assert!(body.contains("Plays on"), "{body}");
    assert!(body.contains("Nintendo 3DS (2.0 h)"), "{body}");
    assert!(body.contains("Wii U (0.5 h)"), "{body}");
    assert!(body.contains(&ctr.pretty()), "{body}");
    assert!(body.contains(&wiiu.pretty()), "{body}");
    assert!(body.contains(r#"Hours played</th><td class="num">2.5<"#), "{body}");

    // Unlink the Wii U. It stops playing under this account and keeps its hours.
    let (status, body, _) = site
        .post(
            "/settings/unlink",
            &format!("identity={}", wiiu.canonical().replace(':', "%3A")),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Console unlinked."), "{body}");

    let (_, body, _) = site.get("/me", Some(&token)).await;
    assert!(body.contains(&wiiu.pretty()), "still listed: {body}");
    assert!(body.contains("unlinked"), "and marked as gone: {body}");
    assert!(body.contains("Wii U (0.5 h)"), "with its hours: {body}");
    // **And the total still counts them.** It has to add up to the list above
    // it: taking an old console off your account is not un-playing its hours.
    assert!(body.contains(r#"Hours played</th><td class="num">2.5<"#), "{body}");
}

/// A `pc` identity is the account's own handle, not a console bound to it --
/// see docs/identity.md -- so the website's unlink button must refuse one
/// rather than doing something its next password login would just undo.
#[tokio::test]
async fn a_pc_login_cannot_be_unlinked_from_the_website() {
    let site = Site::new();
    let (_, _, token) = site.post("/register", GOOD, None).await;
    let token = token.expect("registering signs you in");
    let account = site.db.account_by_handle("Grisu").unwrap().unwrap();

    let pc = PlatformId::new(Platform::Pc, "grisu").unwrap();
    site.db.record_password_login(&pc, account.id, Port::Alphax64).unwrap();

    let (status, body, _) = site
        .post("/settings/unlink", &format!("identity={}", pc.canonical().replace(':', "%3A")), Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("no binding to unlink"), "{body}");
    assert!(
        site.db.identity(&pc).unwrap().unwrap().account.is_some(),
        "still linked -- nothing was undone"
    );
}

/// The front page counts the hours, and splits them by console and port once
/// there is more than one to split.
#[tokio::test]
async fn the_front_page_reports_hours_played_per_port() {
    let site = Site::new();

    let (status, body, _) = site.get("/", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(r#"Total hours played</th><td class="num">0.0<"#), "{body}");
    assert!(!body.contains("Hours by port"), "nothing played yet: {body}");

    let (ctr, _) = site.console_code(0x1111_1111, "Grisu");
    let (wiiu, _) = site.wii_u_code(0x2222_2222, "GrisuOnU");
    site.db.add_playtime(&ctr, ctr.platform().default_port(), 3600).unwrap();
    site.db.add_playtime(&wiiu, wiiu.platform().default_port(), 1800).unwrap();

    let (_, body, _) = site.get("/", None).await;
    assert!(body.contains(r#"Total hours played</th><td class="num">1.5<"#), "{body}");
    assert!(body.contains("Hours by port"), "{body}");
    assert!(body.contains("3DAlpha"), "{body}");
    assert!(body.contains("AlphaU"), "{body}");
    assert!(!body.contains("AlphaSwitch"), "no Switch row before a Switch plays: {body}");
}

/// A Switch and a Switch 2 on one account, through the real router. Each is
/// named for what it is in "Plays on" and in the console list, the console
/// list opens to each one's hours on its own build, and the front page puts the
/// two builds on two consoles' rows.
#[tokio::test]
async fn a_switch_and_a_switch_2_are_told_apart_on_the_profile_and_the_front_page() {
    let site = Site::new();
    let (_, _, token) = site.post("/register", GOOD, None).await;
    let token = token.expect("registering signs you in");

    let (s1, s1_code) = site.switch_code(1, Port::AlphaSwitch, "Grisu");
    let (s2, s2_code) = site.switch_code(2, Port::AlphaSwitch2, "Grisu");
    for code in [&s1_code, &s2_code] {
        let (status, body, _) = site
            .post("/settings/link", &format!("code={code}"), Some(&token))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    site.db.add_playtime(&s1, Port::AlphaSwitch, 3600).unwrap();
    site.db.add_playtime(&s2, Port::AlphaSwitch2, 1800).unwrap();

    let (_, body, _) = site.get("/me", Some(&token)).await;
    assert!(
        body.contains("Nintendo Switch (1.0 h) &middot; Nintendo Switch 2 (0.5 h)"),
        "{body}"
    );
    assert!(body.contains("<summary>switch</summary>"), "{body}");
    assert!(body.contains("<summary>switch 2</summary>"), "{body}");
    assert!(body.contains(r#"<td class="tag">AlphaSwitch</td><td class="num">1.0 h<"#), "{body}");
    assert!(body.contains(r#"<td class="tag">AlphaSwitch²</td><td class="num">0.5 h<"#), "{body}");
    assert!(!body.contains("Last port"), "{body}");

    let (_, home, _) = site.get("/", None).await;
    assert!(
        home.contains(r#"<tr><td>Nintendo Switch 2</td><td class="tag">AlphaSwitch²</td>"#),
        "{home}"
    );
    assert!(home.contains(r#"<tr><td>Nintendo Switch</td><td class="tag">AlphaSwitch</td>"#), "{home}");
}

/// Who is playing beside a player, from the datagram to their own page -- and
/// not to anybody else's.
#[tokio::test]
async fn a_profile_shows_who_is_playing_beside_the_player_while_they_do() {
    let site = Site::new();
    let (_, _, token) = site.post("/register", GOOD, None).await;
    let owner = token.expect("registering signs you in");
    let (_, _, token) = site
        .post(
            "/register",
            "username=Steve&display=Steve&email=&password=another+long+password\
             &confirm=another+long+password",
            None,
        )
        .await;
    let other = token.expect("registering signs you in");

    let from = "198.51.100.10:50000".parse().unwrap();
    let send = |msg: ClientMsg| {
        let now = std::time::Instant::now();
        site.rendezvous.lock().unwrap().handle(from, &msg.encode().unwrap(), now).remove(0).msg
    };
    let key = send(sealed::ask(&[7; 32]));
    let hello = sealed::answer(&[7; 32], &key, "Grisu", "a good long password", "alphax64", "a1.1.2");
    let ServerMsg::AuthOk { token, .. } = send(hello.unwrap()) else { panic!("the login is good") };
    let (_, body, _) = site.get("/me", Some(&owner)).await;
    assert!(!body.contains("Playing now"), "logged in is not playing: {body}");

    send(ClientMsg::StillPlayingWith {
        token,
        beside: vec![Beside { name: "Guest <1>".into(), guest: true }],
    });
    let (_, body, _) = site.get("/me", Some(&owner)).await;
    assert!(body.contains("Playing now"), "{body}");
    assert!(body.contains(r#"Guest &lt;1&gt; <span class="tag">guest</span>"#), "{body}");
    let (_, body, _) = site.get("/me", Some(&other)).await;
    assert!(!body.contains("Guest &lt;1&gt;"), "{body}");

    send(ClientMsg::StillPlaying { token });
    let (_, body, _) = site.get("/me", Some(&owner)).await;
    assert!(body.contains("Playing now"), "{body}");
    assert!(!body.contains("Guest &lt;1&gt;"), "{body}");
}

impl Site {
    /// Registers somebody and returns their session.
    async fn registered(&self, handle: &str, display: &str) -> String {
        let form = format!("username={handle}&display={display}&email={handle}%40example.com&password=pw&confirm=pw");
        self.post("/register", &form, None).await.2.expect("registering signs you in")
    }

    /// `Location`, for the pages that lead to another.
    async fn leads_to(&self, uri: &str) -> Option<String> {
        let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let response = self.app.clone().oneshot(req).await.unwrap();
        response.headers().get(header::LOCATION).map(|v| v.to_str().unwrap().to_string())
    }
}

#[tokio::test]
async fn a_player_is_found_by_either_name_and_several_are_listed() {
    let site = Site::new();
    site.registered("Grisu", "Grisu+the+Builder").await;
    site.registered("faker", "Grisu").await;

    assert_eq!(site.leads_to("/player/grisu%20the%20builder").await.unwrap(), "/player/Grisu");
    assert_eq!(site.leads_to("/player?name=Grisu+the+Builder").await.unwrap(), "/player/Grisu");
    // A username is its owner's, whoever wears it as a display name.
    assert_eq!(site.leads_to("/player?name=GRISU").await.unwrap(), "/player/Grisu");
    assert_eq!(site.get("/player/Grisu", None).await.0, StatusCode::OK);
    assert_eq!(site.get("/player/nobody", None).await.0, StatusCode::NOT_FOUND);

    site.registered("another", "Grisu+the+Builder").await;
    let (status, body, _) = site.get("/player/Grisu%20the%20Builder", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("/player/Grisu") && body.contains("/player/another"), "{body}");
}

/// The whole way on the website, and who sees what on the page at each step.
#[tokio::test]
async fn a_players_page_shows_friends_what_they_play_and_nobody_their_console() {
    let site = Site::new();
    let anna = site.registered("anna", "Anna").await;
    let bert = site.registered("bert", "Bert").await;
    let (console, code) = site.console_code(0x1111_1111, "MiiName");
    site.post("/settings/link", &format!("code={code}"), Some(&anna)).await;

    // Anna plays alone, on her desktop.
    let from = "198.51.100.10:50000".parse().unwrap();
    let send = |msg: ClientMsg| {
        let now = std::time::Instant::now();
        site.rendezvous.lock().unwrap().handle(from, &msg.encode().unwrap(), now).remove(0).msg
    };
    let key = send(sealed::ask(&[7; 32]));
    let login = sealed::answer(&[7; 32], &key, "anna", "pw", "alphax64", "a1.1.2").unwrap();
    let ServerMsg::AuthOk { token, .. } = send(login) else { panic!("the login is good") };
    send(ClientMsg::StillPlayingIn { token, world: WorldKind::Singleplayer, beside: vec![] });
    let playing = "Singleplayer &middot; a1.1.2 &middot; Alphax64";
    assert!(site.get("/me", Some(&anna)).await.1.contains(playing));

    for stranger in [None, Some(bert.as_str())] {
        let body = site.get("/player/anna", stranger).await.1;
        assert!(body.contains("Hours played"), "{body}");
        assert!(!body.contains("Singleplayer"), "{body}");
    }

    // Asked, which shows nothing yet; then accepted, which does.
    site.post("/friends/add", "handle=anna", Some(&bert)).await;
    assert!(!site.get("/player/anna", Some(&bert)).await.1.contains("Singleplayer"));
    assert!(!site.get("/friends", Some(&bert)).await.1.contains("Singleplayer"));
    assert!(site.get("/friends", Some(&anna)).await.1.contains("Accept"));
    site.post("/friends/add", "handle=bert", Some(&anna)).await;
    for page in ["/player/anna", "/friends"] {
        assert!(site.get(page, Some(&bert)).await.1.contains(playing), "{page}");
    }

    // Beside the name, on both pages; and while she hides, her own page still
    // says what she is doing, and what her friends are told instead.
    let title = |doing: &str| format!(r#"<h1>Anna <span class="status">{doing}</span></h1>"#);
    assert!(site.get("/me", Some(&anna)).await.1.contains(&title(playing)));
    assert!(site.get("/player/anna", Some(&bert)).await.1.contains(&title(playing)));
    send(ClientMsg::SetStatus { token, shown: false });
    let hiding = title(&format!("{playing} (friends see: Offline)"));
    assert!(site.get("/me", Some(&anna)).await.1.contains(&hiding));
    assert!(site.get("/player/anna", Some(&bert)).await.1.contains(&title("Offline")));
    send(ClientMsg::SetStatus { token, shown: true });

    for viewer in [None, Some(bert.as_str()), Some(anna.as_str())] {
        let body = site.get("/player/anna", viewer).await.1;
        for secret in [console.id(), &console.pretty(), "MiiName", "example.com"] {
            assert!(!body.contains(secret), "{secret}: {body}");
        }
    }

    site.post("/friends/remove", "handle=anna", Some(&bert)).await;
    assert!(!site.get("/player/anna", Some(&bert)).await.1.contains("Singleplayer"));
    assert_eq!(site.post("/friends/add", "handle=anna", None).await.0, StatusCode::SEE_OTHER);
    let (_, body, _) = site.post("/friends/add", "handle=anna", Some(&anna)).await;
    assert!(body.contains("that is you"), "{body}");
}
