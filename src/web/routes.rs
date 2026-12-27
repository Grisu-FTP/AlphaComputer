//! The website: register, sign in, see your stats, link your consoles.
//!
//! **Two ways in, one session type.** A username and password give an account
//! session; a link code from a console gives a console session, which is also
//! an account session once that console has been linked. Either way the handler
//! asks [`linkcode::whoami`] and gets a [`Viewer`].

use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use serde::Deserialize;

use crate::db::{ConsoleRow, Db, PlayedOn};
use crate::friends::{self, FriendError, Player};
use crate::identity::account::{
    clean_display_name, resolve_display_name, Account, AccountId, DisplayName, Handle,
};
use crate::identity::password;
use crate::identity::platform_id::{Platform, PlatformId};
use crate::rendezvous::server::Rendezvous;
use crate::web::linkcode::{self, Viewer};
use crate::web::pages;
use crate::wire::msg::Standing;

const COOKIE: &str = "ac_session";

#[derive(Clone)]
pub struct WebState {
    pub db: Arc<Db>,
    pub rendezvous: Arc<Mutex<Rendezvous>>,
}

pub fn router(state: WebState) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/register", get(register_page).post(register_submit))
        .route("/login", get(login_page).post(login_password))
        .route("/login/code", post(login_code))
        .route("/logout", post(logout))
        .route("/me", get(profile))
        .route("/player", get(search_player))
        .route("/player/{name}", get(player_page))
        .route("/friends", get(friends_page))
        .route("/friends/add", post(add_friend))
        .route("/friends/remove", post(remove_friend))
        .route("/settings", get(settings))
        .route("/settings/name", post(set_name))
        .route("/settings/email", post(set_email))
        .route("/settings/password", post(set_password))
        .route("/settings/link", post(link_console))
        .route("/settings/unlink", post(unlink_console))
        .route("/healthz", get(|| async { "ok" }))
        .layer(middleware::from_fn(only_from_our_own_pages))
        .with_state(state)
}

/// **Every form here is submitted by a page here.** `SameSite=Lax` keeps another
/// site from using a visitor's cookie, and does nothing about the forms that
/// need none: signing a visitor in to the attacker's account, so that the
/// console they link next is linked to it.
///
/// A browser says where a form came from and a page cannot change it.
/// **Neither header at all is let through**: that is a console's browser or no
/// browser, and every one that could be used for this sends one.
async fn only_from_our_own_pages(request: Request, next: Next) -> Response {
    if request.method() == Method::POST && is_foreign(request.headers()) {
        return (
            StatusCode::FORBIDDEN,
            page(
                "Not from here",
                false,
                pages::message("That form came from another site", "Open the page here and try again."),
            ),
        )
            .into_response();
    }
    next.run(request).await
}

fn is_foreign(headers: &HeaderMap) -> bool {
    // A header that is there and is not text is not one of our pages' either.
    let read = |name: &str| headers.get(name).map(|v| v.to_str().unwrap_or(""));
    if let Some(site) = read("sec-fetch-site") {
        return !matches!(site, "same-origin" | "none");
    }
    let Some(origin) = read("origin") else {
        return false;
    };
    // The scheme is the proxy's and the port may be dropped by it, so it is the
    // names that are compared.
    let ours = read("host").and_then(host_name);
    let theirs = origin.split_once("://").and_then(|(_, rest)| host_name(rest));
    theirs.is_none() || theirs != ours
}

fn host_name(authority: &str) -> Option<String> {
    let authority: axum::http::uri::Authority = authority.parse().ok()?;
    Some(authority.host().to_ascii_lowercase())
}

/// Reads our cookie out of the header. Written by hand rather than pulling in a
/// cookie crate for one name.
fn session_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE)
        .map(|(_, value)| value.to_string())
}

fn viewer(state: &WebState, headers: &HeaderMap) -> Option<Viewer> {
    let token = session_token(headers)?;
    linkcode::whoami(&state.db, &token).ok().flatten()
}

fn page(title: &str, signed_in: bool, body: String) -> Response {
    Html(pages::shell(title, signed_in, &body)).into_response()
}

/// More passwords are waiting to be checked than this server will hold.
fn busy() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        page("Busy", false, pages::message("Too many people at once", "Try again in a moment.")),
    )
        .into_response()
}

/// Runs a password check or hash where it cannot hold anything else up.
async fn off_the_server<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Box<Response>> {
    let place = password::WEBSITE.enter().ok_or_else(|| Box::new(busy()))?;
    place.run(work).await.ok_or_else(|| Box::new(internal_error()))
}

fn internal_error() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        page("Error", false, pages::message("Something broke", "Try again in a moment.")),
    )
        .into_response()
}

/// Sets the session cookie and sends the browser on.
///
/// `HttpOnly` because no script here needs it; `SameSite=Lax` because every
/// state change is a same-site POST. `Secure` is not set: the server may be
/// reached over plain HTTP on a LAN, and a reverse proxy doing TLS adds it.
fn sign_in_and_redirect(token: &str, to: &str) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::SET_COOKIE,
        format!(
            "{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
            linkcode::SESSION_TTL_SECONDS
        )
        .parse()
        .expect("a header we built ourselves"),
    );
    (headers, Redirect::to(to)).into_response()
}

async fn home(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let totals = state.db.totals().unwrap_or_default();
    let by_port = state.db.playtime_by_port().unwrap_or_default();
    let (sessions, relays) = {
        let r = state.rendezvous.lock().expect("rendezvous mutex poisoned");
        (r.directory.len(), r.relay.len())
    };
    page(
        "Home",
        viewer(&state, &headers).is_some(),
        pages::home(&totals, &by_port, sessions, relays),
    )
}

// ---------------------------------------------------------------- registering

#[derive(Deserialize)]
struct RegisterForm {
    username: String,
    display: String,
    #[serde(default)]
    email: String,
    password: String,
    confirm: String,
}

async fn register_page(State(state): State<WebState>, headers: HeaderMap) -> Response {
    if viewer(&state, &headers).is_some() {
        return Redirect::to("/me").into_response();
    }
    page("Register", false, pages::register(None, "", "", ""))
}

async fn register_submit(
    State(state): State<WebState>,
    Form(form): Form<RegisterForm>,
) -> Response {
    // Everything the player typed is kept on a re-render except the passwords,
    // which are retyped -- putting a password back into HTML would print it in
    // the page source and in any proxy's logs.
    let refill = |error: String| -> Response {
        (
            StatusCode::BAD_REQUEST,
            page(
                "Register",
                false,
                pages::register(Some(&error), &form.username, &form.display, &form.email),
            ),
        )
            .into_response()
    };

    let handle = match Handle::new(&form.username) {
        Ok(handle) => handle,
        Err(e) => return refill(e.to_string()),
    };
    let display = match clean_display_name(&form.display) {
        Ok(name) => name,
        Err(e) => return refill(e.to_string()),
    };
    let email = match password::clean_email(&form.email) {
        Ok(email) => email,
        Err(e) => return refill(e.to_string()),
    };
    let (fresh, confirm) = (form.password.clone(), form.confirm.clone());
    let hash = match off_the_server(move || password::prepare(&fresh, &confirm)).await {
        Ok(Ok(hash)) => hash,
        Ok(Err(e)) => return refill(e.to_string()),
        Err(response) => return *response,
    };

    let account = match state
        .db
        .register_account(&handle, &display, &hash, email.as_deref())
    {
        Ok(account) => account,
        Err(e) => return refill(e.to_string()),
    };
    match linkcode::open_account_session(&state.db, account.id) {
        // Straight to settings: the next thing a new account needs is a console.
        Ok(token) => sign_in_and_redirect(&token, "/settings"),
        Err(e) => {
            tracing::error!(error = %e, "opening a session after registration");
            internal_error()
        }
    }
}

// ------------------------------------------------------------------ signing in

#[derive(Deserialize)]
struct PasswordForm {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct CodeForm {
    code: String,
}

async fn login_page(State(state): State<WebState>, headers: HeaderMap) -> Response {
    if viewer(&state, &headers).is_some() {
        return Redirect::to("/me").into_response();
    }
    page("Sign in", false, pages::login(None))
}

fn login_failed() -> Response {
    // **One message for both halves.** Saying which of the username and the
    // password was wrong would turn this form into a username oracle.
    (
        StatusCode::UNAUTHORIZED,
        page(
            "Sign in",
            false,
            pages::login(Some("That username and password do not match.")),
        ),
    )
        .into_response()
}

async fn login_password(
    State(state): State<WebState>,
    Form(form): Form<PasswordForm>,
) -> Response {
    let db = Arc::clone(&state.db);
    let checked =
        off_the_server(move || db.verify_password_login(&form.username, &form.password)).await;
    let checked = match checked {
        Ok(checked) => checked,
        Err(response) => return *response,
    };
    match checked {
        Ok(Some(account)) => match linkcode::open_account_session(&state.db, account.id) {
            Ok(token) => sign_in_and_redirect(&token, "/me"),
            Err(e) => {
                tracing::error!(error = %e, "opening a session after sign-in");
                internal_error()
            }
        },
        Ok(None) => login_failed(),
        Err(e) => {
            tracing::error!(error = %e, "verifying a password");
            internal_error()
        }
    }
}

async fn login_code(State(state): State<WebState>, Form(form): Form<CodeForm>) -> Response {
    let identity = match linkcode::redeem(&state.db, &form.code) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                page("Sign in", false, pages::login(Some(&e.to_string()))),
            )
                .into_response()
        }
    };
    match linkcode::open_console_session(&state.db, &identity) {
        Ok(token) => sign_in_and_redirect(&token, "/me"),
        Err(e) => {
            tracing::error!(error = %e, "opening a console session");
            internal_error()
        }
    }
}

async fn logout(State(state): State<WebState>, headers: HeaderMap) -> Response {
    if let Some(token) = session_token(&headers) {
        let _ = linkcode::end_web_session(&state.db, &token);
    }
    let mut out = HeaderMap::new();
    out.insert(
        header::SET_COOKIE,
        format!("{COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
            .parse()
            .expect("a header we built ourselves"),
    );
    (out, Redirect::to("/")).into_response()
}

// --------------------------------------------------------------------- pages

/// Any signed-in viewer, account or bare console.
fn require_viewer(state: &WebState, headers: &HeaderMap) -> Result<Viewer, Box<Response>> {
    match viewer(state, headers) {
        Some(v) if v.is_signed_in() => Ok(v),
        _ => Err(Box::new(Redirect::to("/login").into_response())),
    }
}

/// A viewer that has an account. Everything on the settings page needs one.
fn require_account(state: &WebState, headers: &HeaderMap) -> Result<Account, Box<Response>> {
    let viewer = require_viewer(state, headers)?;
    let Some(id) = viewer.account else {
        return Err(Box::new(
            page(
                "Settings",
                true,
                pages::message(
                    "This console has no account",
                    "Register an account or sign in to one, then link this console to it.",
                ),
            )
            .into_response(),
        ));
    };
    match state.db.account(id) {
        Ok(Some(account)) => Ok(account),
        Ok(None) => Err(Box::new(Redirect::to("/login").into_response())),
        Err(e) => {
            tracing::error!(error = %e, "reading an account");
            Err(Box::new(internal_error()))
        }
    }
}

/// The consoles a viewer's profile should show, with their counters.
fn consoles_for(state: &WebState, viewer: &Viewer) -> Vec<ConsoleRow> {
    let identities = match viewer.account {
        Some(account) => state.db.identities_for(account).unwrap_or_default(),
        None => viewer
            .console
            .as_ref()
            .and_then(|id| state.db.identity(id).ok().flatten())
            .into_iter()
            .collect(),
    };
    identities
        .into_iter()
        .map(|identity| {
            let stats = state
                .db
                .stats_for(&identity.platform_id)
                .unwrap_or_default();
            let ports = state
                .db
                .playtime_by_port_for(&identity.platform_id)
                .unwrap_or_default();
            let (playing, presence) = {
                let r = state.rendezvous.lock().expect("rendezvous mutex poisoned");
                (
                    r.playing_with(&identity.platform_id).map(<[_]>::to_vec),
                    r.own_presence(&identity.platform_id),
                )
            };
            ConsoleRow { identity, stats, ports, playing, presence }
        })
        .collect()
}

/// "Plays on", for whichever kind of viewer this is.
///
/// An account reads its history table, which outlives a link. A bare console
/// has no history to read and is its own single entry -- it cannot have played
/// anywhere else, because without an account there is nothing tying two
/// consoles together.
fn played_on_for(state: &WebState, viewer: &Viewer, consoles: &[ConsoleRow]) -> Vec<PlayedOn> {
    if let Some(account) = viewer.account {
        return state.db.consoles_played_on(account).unwrap_or_default();
    }
    consoles
        .iter()
        .map(|row| PlayedOn {
            platform_id: row.identity.platform_id.clone(),
            platform_name: row.identity.platform_name.clone(),
            port: row.identity.last_port,
            seconds: row.stats.seconds_online,
            first_played: 0,
            last_played: 0,
            still_linked: false,
        })
        .collect()
}

async fn profile(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let viewer = match require_viewer(&state, &headers) {
        Ok(viewer) => viewer,
        Err(response) => return *response,
    };
    let account = viewer.account.and_then(|id| state.db.account(id).ok().flatten());
    let consoles = consoles_for(&state, &viewer);
    let played_on = played_on_for(&state, &viewer, &consoles);
    let shown = account.is_some().then(|| {
        let r = state.rendezvous.lock().expect("rendezvous mutex poisoned");
        r.presence(consoles.iter().map(|row| &row.identity.platform_id))
    });

    // With an account the name is the account's; without one it comes from
    // whichever console is signed in.
    let name = match (&account, consoles.first()) {
        (Some(account), _) => DisplayName::Account {
            handle: account.handle.as_str().to_string(),
            name: account.display_name.clone(),
        },
        (None, Some(row)) => resolve_display_name(&row.identity, None),
        (None, None) => return Redirect::to("/login").into_response(),
    };
    page(
        "Profile",
        true,
        pages::profile(&name, account.as_ref(), &consoles, &played_on, shown.as_ref()),
    )
}

// ------------------------------------------------------------------- players

#[derive(Deserialize)]
struct NameQuery {
    #[serde(default)]
    name: String,
}

/// The search box, which cannot put what was typed in the path itself.
async fn search_player(
    State(state): State<WebState>,
    headers: HeaderMap,
    Query(query): Query<NameQuery>,
) -> Response {
    show_player(&state, &headers, &query.name, false)
}

async fn player_page(
    State(state): State<WebState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    show_player(&state, &headers, &name, true)
}

/// **A player's page is at their username**, and a display name leads there.
/// A display name may be several players', and then the visitor is shown them.
fn show_player(state: &WebState, headers: &HeaderMap, name: &str, in_path: bool) -> Response {
    let viewer = viewer(state, headers);
    let signed_in = viewer.is_some();
    let mut found = match friends::find(&state.db, name) {
        Ok(found) => found,
        Err(e) => {
            tracing::error!(error = %e, "looking up a player");
            return internal_error();
        }
    };
    let player = match found.len() {
        0 => {
            return (
                StatusCode::NOT_FOUND,
                page(
                    "No such player",
                    signed_in,
                    pages::message("No such player", &FriendError::Nobody.to_string()),
                ),
            )
                .into_response()
        }
        1 => found.remove(0),
        _ => return page("Players", signed_in, pages::players(name, &found)),
    };
    if !in_path || player.handle != name {
        // A username is letters, digits and underscores, so it needs no
        // encoding here.
        return Redirect::to(&format!("/player/{}", player.handle)).into_response();
    }

    let me = viewer.and_then(|v| v.account);
    let relation = match me {
        None => pages::Relation::Stranger,
        Some(me) if me == player.id => pages::Relation::Yourself,
        Some(me) => match friends::standing(&state.db, me, player.id) {
            Ok(standing) => pages::Relation::Other(standing),
            Err(e) => {
                tracing::error!(error = %e, "reading a friendship");
                return internal_error();
            }
        },
    };
    // **Only a friend is told whether somebody is online**, and the page does
    // not have it to show otherwise.
    let may_see = matches!(
        relation,
        pages::Relation::Yourself | pages::Relation::Other(Standing::Friends)
    );
    let presence = may_see.then(|| {
        let consoles: Vec<PlatformId> = state
            .db
            .identities_for(player.id)
            .unwrap_or_default()
            .into_iter()
            .map(|i| i.platform_id)
            .collect();
        state.rendezvous.lock().expect("rendezvous mutex poisoned").presence(&consoles)
    });
    let played_on = state.db.consoles_played_on(player.id).unwrap_or_default();
    page(&player.name, signed_in, pages::player(&player, relation, presence.as_ref(), &played_on))
}

fn friends_list(state: &WebState, me: AccountId, error: Option<&str>) -> Response {
    let list = match friends::list(&state.db, me) {
        Ok(list) => list,
        Err(e) => {
            tracing::error!(error = %e, "reading a friend list");
            return internal_error();
        }
    };
    let rows: Vec<_> = {
        let r = state.rendezvous.lock().expect("rendezvous mutex poisoned");
        list.into_iter()
            .map(|f| {
                let presence = r.presence(&f.consoles);
                (f.player, f.standing, presence)
            })
            .collect()
    };
    page("Friends", true, pages::friends(&rows, error))
}

async fn friends_page(State(state): State<WebState>, headers: HeaderMap) -> Response {
    match require_account(&state, &headers) {
        Ok(account) => friends_list(&state, account.id, None),
        Err(response) => *response,
    }
}

#[derive(Deserialize)]
struct FriendForm {
    handle: String,
}

async fn add_friend(
    State(state): State<WebState>,
    headers: HeaderMap,
    Form(form): Form<FriendForm>,
) -> Response {
    change_friend(&state, &headers, &form.handle, |me, other| {
        friends::add(&state.db, me, other.id).map(|_| ())
    })
}

async fn remove_friend(
    State(state): State<WebState>,
    headers: HeaderMap,
    Form(form): Form<FriendForm>,
) -> Response {
    change_friend(&state, &headers, &form.handle, |me, other| {
        friends::remove(&state.db, me, other.id)
    })
}

/// Both buttons are beside a player who is already found, so only a username
/// will do.
fn change_friend(
    state: &WebState,
    headers: &HeaderMap,
    handle: &str,
    change: impl FnOnce(AccountId, Player) -> anyhow::Result<()>,
) -> Response {
    let me = match require_account(state, headers) {
        Ok(account) => account.id,
        Err(response) => return *response,
    };
    let changed = friends::by_handle(&state.db, handle)
        .and_then(|p| p.ok_or_else(|| FriendError::Nobody.into()))
        .and_then(|other| change(me, other));
    match changed {
        Ok(()) => Redirect::to("/friends").into_response(),
        Err(e) => friends_list(state, me, Some(&friends::reason(&e))),
    }
}

fn settings_page(
    state: &WebState,
    account: &Account,
    error: Option<&str>,
    notice: Option<&str>,
) -> Response {
    let linked = state.db.identities_for(account.id).unwrap_or_default();
    page("Settings", true, pages::settings(account, &linked, error, notice))
}

/// Re-reads the account so a page rendered after a change shows the new value.
fn settings_after(state: &WebState, id: AccountId, notice: &str) -> Response {
    match state.db.account(id) {
        Ok(Some(account)) => settings_page(state, &account, None, Some(notice)),
        _ => internal_error(),
    }
}

async fn settings(State(state): State<WebState>, headers: HeaderMap) -> Response {
    match require_account(&state, &headers) {
        Ok(account) => settings_page(&state, &account, None, None),
        Err(response) => *response,
    }
}

#[derive(Deserialize)]
struct NameForm {
    display: String,
}

async fn set_name(
    State(state): State<WebState>,
    headers: HeaderMap,
    Form(form): Form<NameForm>,
) -> Response {
    let account = match require_account(&state, &headers) {
        Ok(account) => account,
        Err(response) => return *response,
    };
    match clean_display_name(&form.display) {
        Ok(name) => match state.db.set_display_name(account.id, &name) {
            Ok(()) => settings_after(&state, account.id, "Saved."),
            Err(e) => settings_page(&state, &account, Some(&e.to_string()), None),
        },
        Err(e) => settings_page(&state, &account, Some(&e.to_string()), None),
    }
}

#[derive(Deserialize)]
struct EmailForm {
    #[serde(default)]
    email: String,
}

async fn set_email(
    State(state): State<WebState>,
    headers: HeaderMap,
    Form(form): Form<EmailForm>,
) -> Response {
    let account = match require_account(&state, &headers) {
        Ok(account) => account,
        Err(response) => return *response,
    };
    match password::clean_email(&form.email) {
        Ok(email) => match state.db.set_email(account.id, email.as_deref()) {
            Ok(()) => settings_after(
                &state,
                account.id,
                if email.is_some() { "Email saved." } else { "Email removed." },
            ),
            Err(e) => settings_page(&state, &account, Some(&e.to_string()), None),
        },
        Err(e) => settings_page(&state, &account, Some(&e.to_string()), None),
    }
}

#[derive(Deserialize)]
struct ChangePasswordForm {
    current: String,
    fresh: String,
    confirm: String,
}

async fn set_password(
    State(state): State<WebState>,
    headers: HeaderMap,
    Form(form): Form<ChangePasswordForm>,
) -> Response {
    let account = match require_account(&state, &headers) {
        Ok(account) => account,
        Err(response) => return *response,
    };
    // **The current password is checked even though the session is valid.** A
    // browser left open should not be enough to lock its owner out.
    let stored = match state.db.password_hash(account.id) {
        Ok(Some(stored)) => stored,
        _ => return internal_error(),
    };
    let hashed = off_the_server(move || {
        password::verify(&form.current, &stored)
            .then(|| password::prepare(&form.fresh, &form.confirm))
    })
    .await;
    let hashed = match hashed {
        Ok(Some(hashed)) => hashed,
        Ok(None) => {
            return settings_page(&state, &account, Some("That is not your current password."), None)
        }
        Err(response) => return *response,
    };
    match hashed {
        Ok(hash) => match state.db.set_password_hash(account.id, &hash) {
            Ok(()) => {
                sign_out_everybody_else(&state, &account, &headers);
                settings_after(
                    &state,
                    account.id,
                    "Password changed. Every other browser and desktop login was signed out.",
                )
            }
            Err(e) => settings_page(&state, &account, Some(&e.to_string()), None),
        },
        Err(e) => settings_page(&state, &account, Some(&e.to_string()), None),
    }
}

/// **The reason to change a password is that somebody else has it**, so nothing
/// it opened may outlive it: the other browsers, and the desktop login, whose
/// whole credential it was. Consoles have keys of their own and stay.
fn sign_out_everybody_else(state: &WebState, account: &Account, headers: &HeaderMap) {
    let keep = session_token(headers).unwrap_or_default();
    if let Err(e) = linkcode::end_other_sessions(&state.db, account.id, &keep) {
        tracing::error!(error = %e, "ending the other sessions after a password change");
    }
    if let Ok(desktop) = PlatformId::new(Platform::Pc, account.handle.folded()) {
        state.rendezvous.lock().expect("rendezvous mutex poisoned").end_login(&desktop);
    }
}

// ------------------------------------------------------------------- linking

async fn link_console(
    State(state): State<WebState>,
    headers: HeaderMap,
    Form(form): Form<CodeForm>,
) -> Response {
    let account = match require_account(&state, &headers) {
        Ok(account) => account,
        Err(response) => return *response,
    };
    let other = match linkcode::redeem(&state.db, &form.code) {
        Ok(other) => other,
        Err(e) => return settings_page(&state, &account, Some(&e.to_string()), None),
    };
    match state.db.link_identity(&other, account.id) {
        Ok(()) => settings_after(&state, account.id, "Console linked."),
        Err(e) => settings_page(&state, &account, Some(&e.to_string()), None),
    }
}

#[derive(Deserialize)]
struct IdentityForm {
    identity: String,
}

async fn unlink_console(
    State(state): State<WebState>,
    headers: HeaderMap,
    Form(form): Form<IdentityForm>,
) -> Response {
    let account = match require_account(&state, &headers) {
        Ok(account) => account,
        Err(response) => return *response,
    };
    let target = match form.identity.parse::<PlatformId>() {
        Ok(target) => target,
        Err(e) => return settings_page(&state, &account, Some(&e.to_string()), None),
    };
    // **Only a console this account actually holds may be unlinked**, checked
    // here rather than trusting the form's hidden field.
    let owned = state
        .db
        .identities_for(account.id)
        .unwrap_or_default()
        .iter()
        .any(|i| i.platform_id == target);
    if !owned {
        return settings_page(&state, &account, Some("That console is not yours."), None);
    }
    // A `pc` identity is the account's own handle -- unlinking it would only
    // be undone by its next password login, which is confusing rather than
    // useful. See docs/identity.md.
    if target.platform() == Platform::Pc {
        return settings_page(
            &state,
            &account,
            Some("A desktop login is this account, not a console -- there is no binding to unlink."),
            None,
        );
    }
    match state.db.unlink_identity(&target, account.id) {
        Ok(()) => settings_after(&state, account.id, "Console unlinked."),
        Err(e) => settings_page(&state, &account, Some(&e.to_string()), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_with(cookie: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, cookie.parse().unwrap());
        h
    }

    #[test]
    fn the_session_cookie_is_found_among_others() {
        assert_eq!(
            session_token(&headers_with("theme=dark; ac_session=abc123; other=1")),
            Some("abc123".into())
        );
        assert_eq!(session_token(&headers_with("ac_session=abc123")), Some("abc123".into()));
        assert_eq!(session_token(&headers_with("theme=dark")), None);
        assert_eq!(session_token(&HeaderMap::new()), None);
    }

    /// A cookie whose name merely contains ours must not be mistaken for it.
    #[test]
    fn a_similarly_named_cookie_is_not_ours() {
        assert_eq!(session_token(&headers_with("xac_session=nope")), None);
        assert_eq!(session_token(&headers_with("ac_session_other=nope")), None);
    }
}
