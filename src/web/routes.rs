//! The website: sign in with a link code, see your stats, manage your account.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use serde::Deserialize;

use crate::db::Db;
use crate::identity::account::{clean_display_name, resolve_display_name, Handle, Identity};
use crate::identity::platform_id::PlatformId;
use crate::rendezvous::server::Rendezvous;
use crate::web::linkcode;
use crate::web::pages;

const COOKIE: &str = "ac_session";

#[derive(Clone)]
pub struct WebState {
    pub db: Arc<Db>,
    pub rendezvous: Arc<Mutex<Rendezvous>>,
}

pub fn router(state: WebState) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", get(logout))
        .route("/me", get(profile))
        .route("/settings", get(settings))
        .route("/settings/create", post(create_account))
        .route("/settings/name", post(set_name))
        .route("/settings/link", post(link_console))
        .route("/settings/unlink", post(unlink_console))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state)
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

fn signed_in(state: &WebState, headers: &HeaderMap) -> Option<PlatformId> {
    let token = session_token(headers)?;
    linkcode::whoami(&state.db, &token).ok().flatten()
}

fn page(title: &str, signed_in: bool, body: String) -> Response {
    Html(pages::shell(title, signed_in, &body)).into_response()
}

async fn home(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let totals = state.db.totals().unwrap_or_default();
    let (sessions, relays) = {
        let r = state.rendezvous.lock().expect("rendezvous mutex poisoned");
        (r.directory.len(), r.relay.len())
    };
    page(
        "Home",
        signed_in(&state, &headers).is_some(),
        pages::home(&totals, sessions, relays),
    )
}

async fn login_page(State(state): State<WebState>, headers: HeaderMap) -> Response {
    if signed_in(&state, &headers).is_some() {
        return Redirect::to("/me").into_response();
    }
    page("Sign in", false, pages::login(None))
}

#[derive(Deserialize)]
struct CodeForm {
    code: String,
}

async fn login_submit(
    State(state): State<WebState>,
    Form(form): Form<CodeForm>,
) -> Response {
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
    let token = match linkcode::open_web_session(&state.db, &identity) {
        Ok(token) => token,
        Err(e) => {
            tracing::error!(error = %e, "opening a web session");
            return internal_error();
        }
    };
    let mut headers = HeaderMap::new();
    // `HttpOnly` because no script here needs it; `SameSite=Lax` because every
    // state change is a same-site POST. `Secure` is not set: the server may be
    // reached over plain HTTP on a LAN, and a reverse proxy doing TLS can add it.
    headers.insert(
        header::SET_COOKIE,
        format!(
            "{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
            linkcode::SESSION_TTL_SECONDS
        )
        .parse()
        .expect("a header we built ourselves"),
    );
    (headers, Redirect::to("/me")).into_response()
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

fn internal_error() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        page("Error", false, pages::message("Something broke", "Try again in a moment.")),
    )
        .into_response()
}

/// The `Err` side is boxed: a `Response` is large and this `Result` is returned
/// from every page handler, so an unboxed one would widen each of their frames.
fn require_identity(
    state: &WebState,
    headers: &HeaderMap,
) -> Result<Identity, Box<Response>> {
    let Some(platform_id) = signed_in(state, headers) else {
        return Err(Box::new(Redirect::to("/login").into_response()));
    };
    match state.db.identity(&platform_id) {
        Ok(Some(identity)) => Ok(identity),
        Ok(None) => Err(Box::new(Redirect::to("/login").into_response())),
        Err(e) => {
            tracing::error!(error = %e, "reading an identity");
            Err(Box::new(internal_error()))
        }
    }
}

async fn profile(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let identity = match require_identity(&state, &headers) {
        Ok(identity) => identity,
        Err(response) => return *response,
    };
    let account = identity
        .account
        .and_then(|id| state.db.account(id).ok().flatten());
    let stats = state.db.stats_for(&identity.platform_id).unwrap_or_default();
    let name = resolve_display_name(&identity, account.as_ref());
    page(
        "Profile",
        true,
        pages::profile(&name, &identity, account.as_ref(), &stats),
    )
}

fn settings_page(
    state: &WebState,
    identity: &Identity,
    error: Option<&str>,
    notice: Option<&str>,
) -> Response {
    let account = identity
        .account
        .and_then(|id| state.db.account(id).ok().flatten());
    let linked = match identity.account {
        Some(id) => state.db.identities_for(id).unwrap_or_default(),
        None => Vec::new(),
    };
    page(
        "Settings",
        true,
        pages::settings(account.as_ref(), &linked, identity, error, notice),
    )
}

async fn settings(State(state): State<WebState>, headers: HeaderMap) -> Response {
    match require_identity(&state, &headers) {
        Ok(identity) => settings_page(&state, &identity, None, None),
        Err(response) => *response,
    }
}

#[derive(Deserialize)]
struct CreateForm {
    handle: String,
    display: String,
}

async fn create_account(
    State(state): State<WebState>,
    headers: HeaderMap,
    Form(form): Form<CreateForm>,
) -> Response {
    let identity = match require_identity(&state, &headers) {
        Ok(identity) => identity,
        Err(response) => return *response,
    };
    if identity.account.is_some() {
        return settings_page(&state, &identity, Some("You already have an account."), None);
    }
    let handle = match Handle::new(&form.handle) {
        Ok(handle) => handle,
        Err(e) => return settings_page(&state, &identity, Some(&e.to_string()), None),
    };
    let display = match clean_display_name(&form.display) {
        Ok(name) => name,
        Err(e) => return settings_page(&state, &identity, Some(&e.to_string()), None),
    };
    match state
        .db
        .create_account(&handle, &display, &identity.platform_id)
    {
        Ok(_) => Redirect::to("/settings").into_response(),
        Err(e) => settings_page(&state, &identity, Some(&e.to_string()), None),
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
    let identity = match require_identity(&state, &headers) {
        Ok(identity) => identity,
        Err(response) => return *response,
    };
    let Some(account) = identity.account else {
        return settings_page(&state, &identity, Some("Create an account first."), None);
    };
    match clean_display_name(&form.display) {
        Ok(name) => {
            let _ = state.db.set_display_name(account, &name);
            settings_page(&state, &identity, None, Some("Saved."))
        }
        Err(e) => settings_page(&state, &identity, Some(&e.to_string()), None),
    }
}

async fn link_console(
    State(state): State<WebState>,
    headers: HeaderMap,
    Form(form): Form<CodeForm>,
) -> Response {
    let identity = match require_identity(&state, &headers) {
        Ok(identity) => identity,
        Err(response) => return *response,
    };
    let Some(account) = identity.account else {
        return settings_page(&state, &identity, Some("Create an account first."), None);
    };
    let other = match linkcode::redeem(&state.db, &form.code) {
        Ok(other) => other,
        Err(e) => return settings_page(&state, &identity, Some(&e.to_string()), None),
    };
    match state.db.link_identity(&other, account) {
        Ok(()) => settings_page(&state, &identity, None, Some("Console linked.")),
        Err(e) => settings_page(&state, &identity, Some(&e.to_string()), None),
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
    let identity = match require_identity(&state, &headers) {
        Ok(identity) => identity,
        Err(response) => return *response,
    };
    let Some(account) = identity.account else {
        return settings_page(&state, &identity, Some("Create an account first."), None);
    };
    let target = match form.identity.parse::<PlatformId>() {
        Ok(target) => target,
        Err(e) => return settings_page(&state, &identity, Some(&e.to_string()), None),
    };
    // **Only a console this account actually holds may be unlinked**, checked
    // here rather than trusting the form's hidden field.
    let owned = state
        .db
        .identities_for(account)
        .unwrap_or_default()
        .iter()
        .any(|i| i.platform_id == target);
    if !owned {
        return settings_page(&state, &identity, Some("That console is not yours."), None);
    }
    match state.db.unlink_identity(&target, account) {
        Ok(()) => settings_page(&state, &identity, None, Some("Console unlinked.")),
        Err(e) => settings_page(&state, &identity, Some(&e.to_string()), None),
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
