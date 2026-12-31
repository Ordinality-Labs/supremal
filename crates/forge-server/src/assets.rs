//! Embedded static Preact web UI assets compiled from `web/dist/`.

/// Placeholder in `web/console.html` replaced with the loopback session token.
pub const TOKEN_PLACEHOLDER: &str = "__SUPREMAL_SESSION_TOKEN__";

pub const INDEX_HTML: &str = include_str!("../../../web/dist/console.html");
pub const APP_JS: &str = include_str!("../../../web/dist/assets/app.js");
pub const APP_CSS: &str = include_str!("../../../web/dist/assets/app.css");

/// Render `index.html` with the per-process loopback session token embedded.
pub fn render_index_html(session_token: &str) -> String {
    INDEX_HTML.replace(TOKEN_PLACEHOLDER, session_token)
}
