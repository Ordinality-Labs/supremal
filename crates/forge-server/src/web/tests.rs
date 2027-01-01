use std::io::Read;
use std::time::Instant;

use super::*;

fn snapshot() -> Value {
    serde_json::from_str(include_str!("../../../../fixtures/ui-view.json")).unwrap()
}

#[test]
fn every_snapshot_route_redacts_credentials_before_serving_json() {
    let secret = concat!("ghp_", "seededUiSnapshotCredential0123456789");
    let mut input = snapshot();
    input["landing"]["groups"][0]["changes"][0]["reason"] = json!(secret);
    input["trunk"]["checks"][0]["history"][0]["commit"] = json!(secret);
    input["diff"] = json!({
        "base_rev": "base", "head_rev": "head",
        "files": [{"path": secret, "hunks": [{"lines": [{"text": secret}]}]}],
        "comments": [{"body": format!("Bearer {secret}")}],
        "metadata": {secret: "retained metadata"},
    });
    let views = Views::from_json(&input).unwrap();
    for value in [
        views.to_json(),
        views.landing.to_json(),
        views.trunk.to_json(),
    ] {
        let rendered = value.to_string();
        assert!(!rendered.contains(secret));
        assert!(rendered.contains("[REDACTED]"));
    }
    let server = WebServer::bind(0, &views).unwrap();
    let auth = format!("Authorization: Bearer {}\r\n", server.session_token());
    for path in [
        "/api/v1/views/landing",
        "/api/v1/views/trunk",
        "/api/v1/views/reviews",
        "/api/diff",
        "/api/views",
    ] {
        let response = request(&server, path, &auth);
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(!response.contains(secret), "{path}");
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        let value: Value = serde_json::from_str(body).unwrap();
        assert!(value.to_string().contains("[REDACTED]"), "{path}");
    }
    // Serialization must not destroy the operator's source snapshot.
    assert_eq!(
        input["landing"]["groups"][0]["changes"][0]["reason"],
        secret
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssetKind {
    Html,
    Css,
    Js,
}

fn asset_kind(content_type: &str) -> AssetKind {
    let mime = content_type.split(';').next().unwrap_or_default().trim();
    match mime {
        "text/html" => AssetKind::Html,
        "text/css" => AssetKind::Css,
        "text/javascript" => AssetKind::Js,
        other => panic!("unexpected static asset MIME type: {other}"),
    }
}

fn has_uri_scheme(value: &str) -> bool {
    let Some((scheme, _)) = value.split_once(':') else {
        return false;
    };
    !scheme.is_empty()
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn extract_html_attributes(html: &str) -> Vec<(String, String, String)> {
    let bytes = html.as_bytes();
    let mut attrs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if html[i..].starts_with("<!--") {
            i = html[i + 4..]
                .find("-->")
                .map_or(bytes.len(), |end| i + 4 + end + 3);
            continue;
        }
        i += 1;
        if i >= bytes.len() || !bytes[i].is_ascii_alphabetic() {
            continue;
        }
        let tag_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b':'))
        {
            i += 1;
        }
        let tag = html[tag_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i] != b'>' {
            while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] == b'>' {
                break;
            }
            let attr_start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'=' | b'>' | b'/')
            {
                i += 1;
            }
            let attr = html[attr_start..i].to_ascii_lowercase();
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'=' {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() {
                    break;
                }
                let value = if matches!(bytes[i], b'"' | b'\'') {
                    let quote = bytes[i];
                    i += 1;
                    let val_start = i;
                    while i < bytes.len() && bytes[i] != quote {
                        i += 1;
                    }
                    let val = html[val_start..i].to_string();
                    if i < bytes.len() {
                        i += 1;
                    }
                    val
                } else {
                    let val_start = i;
                    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                        i += 1;
                    }
                    html[val_start..i].to_string()
                };
                attrs.push((tag.clone(), attr, value));
            }
        }
        if i < bytes.len() && bytes[i] == b'>' {
            i += 1;
        }
    }
    attrs
}

fn validate_html_offline(name: &str, html: &str) -> Result<(), String> {
    for (tag, attr, value) in extract_html_attributes(html) {
        if value.trim_start().starts_with("//") {
            return Err(format!(
                "{name}: protocol-relative URL in <{tag} {attr}=\"{value}\">"
            ));
        }
    }
    Ok(())
}

fn validate_css_offline(name: &str, css: &str) -> Result<(), String> {
    let bytes = css.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if css[i..].starts_with("/*") {
            i = css[i + 2..]
                .find("*/")
                .map_or(bytes.len(), |end| i + 2 + end + 2);
            continue;
        }
        if matches!(bytes[i], b'"' | b'\'') {
            let quote = bytes[i];
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let value = &css[start..i];
            if value.trim_start().starts_with("//") {
                return Err(format!("{name}: protocol-relative URL in CSS string"));
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'@' {
            let rest = &css[i + 1..];
            if rest.len() >= 6 && rest[..6].eq_ignore_ascii_case("import") {
                let next = rest.as_bytes().get(6).copied();
                if next.is_none_or(|b| !b.is_ascii_alphanumeric() && b != b'-' && b != b'_') {
                    return Err(format!("{name}: forbidden CSS @import rule"));
                }
            }
        }
        let prev_is_ident =
            i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'-' | b'_'));
        if !prev_is_ident && css[i..].len() >= 4 && css[i..i + 4].eq_ignore_ascii_case("url(") {
            i += 4;
            let start = i;
            let mut in_quote = None;
            while i < bytes.len() {
                if let Some(q) = in_quote {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == q {
                        in_quote = None;
                    }
                    i += 1;
                } else if matches!(bytes[i], b'"' | b'\'') {
                    in_quote = Some(bytes[i]);
                    i += 1;
                } else if bytes[i] == b')' {
                    break;
                } else {
                    i += 1;
                }
            }
            let raw = css[start..i].trim();
            let unquoted = if (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
                || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2)
            {
                raw[1..raw.len() - 1].trim()
            } else {
                raw
            };
            let lower = unquoted.to_ascii_lowercase();
            if lower.starts_with("//") {
                return Err(format!("{name}: protocol-relative CSS url({raw})"));
            }
            if !lower.starts_with("data:") && !lower.starts_with('#') && has_uri_scheme(&lower) {
                return Err(format!("{name}: external CSS url({raw})"));
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    Ok(())
}

fn scan_template_chunk(bytes: &[u8], js: &str, i: &mut usize) -> (String, bool) {
    let mut chunk = String::new();
    while *i < bytes.len() {
        if bytes[*i] == b'\\' && *i + 1 < bytes.len() {
            chunk.push(bytes[*i] as char);
            chunk.push(bytes[*i + 1] as char);
            *i += 2;
        } else if bytes[*i] == b'`' {
            *i += 1;
            return (chunk, false);
        } else if bytes[*i] == b'$' && *i + 1 < bytes.len() && bytes[*i + 1] == b'{' {
            *i += 2;
            return (chunk, true);
        } else {
            let ch = js[*i..].chars().next().unwrap();
            chunk.push(ch);
            *i += ch.len_utf8();
        }
    }
    (chunk, false)
}

fn extract_js_strings(js: &str) -> Vec<String> {
    let bytes = js.as_bytes();
    let mut strings = Vec::new();
    let mut template_braces: Vec<usize> = Vec::new();
    let mut can_start_regex = true;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if js[i..].starts_with("//") {
            i = js[i + 2..]
                .find('\n')
                .map_or(bytes.len(), |end| i + 2 + end + 1);
            continue;
        }
        if js[i..].starts_with("/*") {
            i = js[i + 2..]
                .find("*/")
                .map_or(bytes.len(), |end| i + 2 + end + 2);
            continue;
        }
        if matches!(bytes[i], b'"' | b'\'') {
            let quote = bytes[i];
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            strings.push(js[start..i].to_string());
            if i < bytes.len() {
                i += 1;
            }
            can_start_regex = false;
            continue;
        }
        if bytes[i] == b'`' {
            i += 1;
            let (chunk, entered_expr) = scan_template_chunk(bytes, js, &mut i);
            strings.push(chunk);
            if entered_expr {
                template_braces.push(0);
                can_start_regex = true;
            } else {
                can_start_regex = false;
            }
            continue;
        }
        if bytes[i] == b'/' && can_start_regex {
            i += 1;
            let mut in_class = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'[' {
                    in_class = true;
                    i += 1;
                } else if bytes[i] == b']' {
                    in_class = false;
                    i += 1;
                } else if bytes[i] == b'/' && !in_class {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            can_start_regex = false;
            continue;
        }
        if bytes[i] == b'{' {
            if let Some(depth) = template_braces.last_mut() {
                *depth += 1;
            }
            can_start_regex = true;
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            if let Some(depth) = template_braces.last_mut() {
                if *depth == 0 {
                    template_braces.pop();
                    i += 1;
                    let (chunk, entered_expr) = scan_template_chunk(bytes, js, &mut i);
                    strings.push(chunk);
                    if entered_expr {
                        template_braces.push(0);
                        can_start_regex = true;
                    } else {
                        can_start_regex = false;
                    }
                    continue;
                }
                *depth -= 1;
            }
            can_start_regex = false;
            i += 1;
            continue;
        }
        if bytes[i].is_ascii_alphabetic() || matches!(bytes[i], b'_' | b'$') {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'$'))
            {
                i += 1;
            }
            let ident = &js[start..i];
            can_start_regex = matches!(
                ident,
                "return"
                    | "case"
                    | "in"
                    | "of"
                    | "typeof"
                    | "void"
                    | "delete"
                    | "throw"
                    | "new"
                    | "yield"
                    | "await"
                    | "else"
                    | "do"
            );
            continue;
        }
        if bytes[i].is_ascii_digit() {
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'.' | b'_'))
            {
                i += 1;
            }
            can_start_regex = false;
            continue;
        }
        can_start_regex = !matches!(bytes[i], b')' | b']');
        let ch = js[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    strings
}

fn validate_js_offline(name: &str, js: &str) -> Result<(), String> {
    for literal in extract_js_strings(js) {
        if literal.trim_start().starts_with("//") {
            return Err(format!(
                "{name}: protocol-relative URL in JS string `{literal}`"
            ));
        }
    }
    Ok(())
}

fn validate_offline_asset(name: &str, kind: AssetKind, body: &str) -> Result<(), String> {
    if body.trim().is_empty() {
        return Err(format!("{name}: embedded asset must not be empty"));
    }
    let lower = body.to_ascii_lowercase();
    for scheme in ["http://", "https://", "ws://", "wss://"] {
        if lower.contains(scheme) {
            return Err(format!("{name}: forbidden remote scheme `{scheme}`"));
        }
    }
    match kind {
        AssetKind::Html => validate_html_offline(name, body),
        AssetKind::Css => validate_css_offline(name, body),
        AssetKind::Js => validate_js_offline(name, body),
    }
}

fn validate_index_routes(html: &str, served_paths: &[&str]) -> Result<(), String> {
    let mut script_paths = Vec::new();
    for (tag, attr, value) in extract_html_attributes(html) {
        if (tag == "link" && attr == "href") || (tag == "script" && attr == "src") {
            if !served_paths.contains(&value.as_str()) {
                return Err(format!(
                    "index references unserved static route `<{tag} {attr}=\"{value}\">`"
                ));
            }
            if tag == "script" {
                script_paths.push(value);
            }
        }
    }
    let messages_pos = script_paths
        .iter()
        .position(|path| path == "/messages.js")
        .ok_or_else(|| "index must load /messages.js".to_string())?;
    let app_pos = script_paths
        .iter()
        .position(|path| path == "/app.js")
        .ok_or_else(|| "index must load /app.js".to_string())?;
    if messages_pos >= app_pos {
        return Err("index must load /messages.js before /app.js".to_string());
    }
    Ok(())
}

#[test]
fn embedded_assets_are_local() {
    let served_paths: Vec<&str> = STATIC_ASSETS.iter().map(|asset| asset.path).collect();
    for asset in STATIC_ASSETS {
        let kind = asset_kind(asset.content_type);
        validate_offline_asset(asset.path, kind, asset.body).unwrap_or_else(|err| panic!("{err}"));
    }
    validate_index_routes(INDEX, &served_paths).unwrap_or_else(|err| panic!("{err}"));
}

#[test]
fn offline_asset_validator_rejects_remote_schemes_protocol_relative_urls_and_unserved_routes() {
    let served_paths: Vec<&str> = STATIC_ASSETS.iter().map(|asset| asset.path).collect();

    assert!(
        validate_offline_asset(
            "upper-https.js",
            AssetKind::Js,
            r#"const api = "HTTPS://cdn.example.com/a.js";"#
        )
        .is_err()
    );
    assert!(
        validate_offline_asset(
            "wss.js",
            AssetKind::Js,
            r#"const sock = new WebSocket("wss://live.example.com/events");"#
        )
        .is_err()
    );
    assert!(
        validate_offline_asset(
            "proto-html.html",
            AssetKind::Html,
            r#"<script src="//cdn.example.com/app.js"></script>"#
        )
        .is_err()
    );
    assert!(
        validate_offline_asset(
            "proto-css.css",
            AssetKind::Css,
            r#"body { background: url("//cdn.example.com/bg.png"); }"#
        )
        .is_err()
    );
    assert!(
        validate_offline_asset(
            "proto-js.js",
            AssetKind::Js,
            r#"const url = "//cdn.example.com/lib.js";"#
        )
        .is_err()
    );
    assert!(
        validate_offline_asset(
            "proto-js-template.js",
            AssetKind::Js,
            "const url = `//cdn.example.com/${path}`;"
        )
        .is_err()
    );
    assert!(
        validate_offline_asset(
            "import.css",
            AssetKind::Css,
            r#"@IMPORT url("/tokens.css");"#
        )
        .is_err()
    );
    assert!(
        validate_offline_asset(
            "external-url.css",
            AssetKind::Css,
            r#"body { background-image: url(ftp://example.com/bg.png); }"#
        )
        .is_err()
    );
    assert!(
        validate_index_routes(
            r#"<script src="/messages.js"></script><script src="/app.js"></script><script src="/unserved.js"></script>"#,
            &served_paths
        )
        .is_err()
    );
    assert!(
        validate_index_routes(
            r#"<script src="/app.js"></script><script src="/messages.js"></script>"#,
            &served_paths
        )
        .is_err()
    );

    // JS line comments and inline data: URIs remain permitted.
    assert!(
        validate_offline_asset(
            "allowed.js",
            AssetKind::Js,
            "// local comment\nconst img = `data:image/png;base64,${raw}`;\nconst re = /[&<>\"']/g;"
        )
        .is_ok()
    );
    assert!(
        validate_offline_asset(
            "allowed.css",
            AssetKind::Css,
            r#"body { background: url("data:image/svg+xml,<svg/>"); }"#
        )
        .is_ok()
    );
}

#[test]
fn loopback_serves_assets_and_views() {
    let views = Views::from_json(&snapshot()).unwrap();
    let server = WebServer::bind(0, &views).unwrap();
    let address = server.listener.local_addr().unwrap();
    assert_eq!(address.ip(), Ipv4Addr::LOCALHOST);
    let paths = [
        ("/", "text/html; charset=utf-8", INDEX),
        ("/index.html", "text/html; charset=utf-8", INDEX),
        ("/tokens.css", "text/css; charset=utf-8", TOKENS),
        ("/app.css", "text/css; charset=utf-8", CSS),
        ("/messages.js", "text/javascript; charset=utf-8", MESSAGES),
        ("/app.js", "text/javascript; charset=utf-8", SCRIPT),
        ("/api/v1/views/landing", "application/json", &server.landing),
        ("/api/v1/views/trunk", "application/json", &server.trunk),
        ("/api/v1/views/reviews", "application/json", "null"),
        ("/api/diff", "application/json", "null"),
        ("/api/views", "application/json", &server.views),
        ("/nonexistent", TEXT, "Not found."),
    ];
    for (path, content_type, body) in paths {
        let headers = format!("Authorization: Bearer {}\r\n", server.session_token());
        let response = request(&server, path, &headers);
        let (head, actual_body) = response.split_once("\r\n\r\n").unwrap();
        let status = if path == "/nonexistent" {
            "404 Not Found"
        } else {
            "200 OK"
        };
        assert!(head.starts_with(&format!("HTTP/1.1 {status}\r\n")));
        assert!(head.contains(&format!("\r\nContent-Type: {content_type}\r\n")));
        assert!(head.contains(&format!("\r\nContent-Length: {}\r\n", body.len())));
        assert!(head.contains(&format!("\r\nContent-Security-Policy: {CSP}\r\n")));
        assert_eq!(actual_body, body);
        assert!(request(&server, path, "").starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    }
}

#[test]
fn review_diff_round_trips_and_uses_the_same_authenticated_views_and_csp() {
    let mut view = snapshot();
    let diff = json!({
        "base_rev": "trunk",
        "head_rev": "head",
        "compared_against_rev": "reviewed",
        "trunk_changes_removed": true,
        "files": [{"path": "<svg onload=alert(1)>", "hunks": []}],
        "comments": [],
    });
    view["diff"] = diff.clone();
    let parsed = Views::from_json(&view).unwrap();
    assert_eq!(parsed.to_json(), view);
    let server = WebServer::bind(0, &parsed).unwrap();
    let headers = format!("Authorization: Bearer {}\r\n", server.session_token());
    for (path, expected) in [
        ("/api/views", &view),
        ("/api/diff", &diff),
        ("/api/v1/views/reviews", &diff),
    ] {
        assert!(request(&server, path, "").starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        let response = request(&server, path, &headers);
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(headers.contains(&format!("\r\nContent-Security-Policy: {CSP}\r\n")));
        assert_eq!(&serde_json::from_str::<Value>(body).unwrap(), expected);
    }
    view["diff"]["files"] = json!("not an array");
    assert_eq!(
        Views::from_json(&view).unwrap_err(),
        "expected a review diff with revisions and files"
    );
}

fn request(server: &WebServer, path: &str, headers: &str) -> String {
    web_request(server, "GET", path, headers, "")
}

fn web_request(server: &WebServer, method: &str, path: &str, headers: &str, body: &str) -> String {
    let address = server.listener.local_addr().unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            server.handle(server.listener.accept().unwrap().0).unwrap();
        });
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{headers}\r\n{body}"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        worker.join().unwrap();
        response
    })
}

#[test]
fn repository_routes_use_web_session_and_origin_checks() {
    let directory = std::env::temp_dir().join(format!("sup-web-repository-{}", std::process::id()));
    let database = directory.join("supremal.db");
    let server = WebServer::bind_with_repositories(0, &Views::default(), &database).unwrap();
    let auth = format!(
        "Cookie: {}={}\r\n",
        server.session_cookie_name,
        server.session_token()
    );
    let list = request(&server, "/api/repos", &auth);
    assert!(list.starts_with("HTTP/1.1 200 OK\r\n"));
    let (_, body) = list.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap()["data"]["items"],
        json!([])
    );
    assert!(!database.exists());
    let body = r#"{"name":"Test"}"#;
    let headers = format!(
        "{auth}Content-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    let bad_origin = format!("{headers}Origin: http://other.invalid\r\n");
    assert!(
        web_request(&server, "POST", "/api/repos", &bad_origin, "").starts_with("HTTP/1.1 403")
    );
    assert!(!database.exists());
    assert!(web_request(&server, "POST", "/api/repos", &headers, body).starts_with("HTTP/1.1 201"));
    assert!(request(&server, "/api/repos/local/Test", &auth).starts_with("HTTP/1.1 200"));
    assert!(request(&server, "/api/repos/local/Test", "").starts_with("HTTP/1.1 401"));
    let current = request(&server, "/api/repos/local/Test", &auth);
    let (_, data) = current.split_once("\r\n\r\n").unwrap();
    let original: Value = serde_json::from_str(data).unwrap();
    let original_id = original["data"]["repo"]["id"].as_str().unwrap();
    assert!(
        web_request(&server, "DELETE", "/api/repos/local/Test", &auth, "")
            .starts_with("HTTP/1.1 200")
    );
    assert!(web_request(&server, "POST", "/api/repos", &headers, body).starts_with("HTTP/1.1 201"));
    for (method, target) in [
        ("DELETE", "/api/repos/local/Test"),
        ("POST", "/api/repos/local/Test/archive"),
    ] {
        let path = format!("{target}?expected_id={original_id}");
        assert!(web_request(&server, method, &path, &auth, "").starts_with("HTTP/1.1 404"));
    }
    let replacement = request(&server, "/api/repos/local/Test", &auth);
    let (_, data) = replacement.split_once("\r\n\r\n").unwrap();
    let replacement: Value = serde_json::from_str(data).unwrap();
    assert_ne!(replacement["data"]["repo"]["id"], original_id);
    assert_eq!(replacement["data"]["repo"]["state"], "active");
    forge_store::SqliteStore::open(&database)
        .unwrap()
        .create_hosted_repo(
            "alice",
            forge_store::hosted_repo::NewHostedRepo {
                owner: "alice",
                name: "Test",
                visibility: Default::default(),
                description: "",
            },
            Default::default(),
            crate::claims::now_ms(),
        )
        .unwrap();
    let spoof = format!("{auth}X-Supremal-Actor: alice\r\n");
    let missing = request(&server, "/api/repos/alice/Missing", &auth);
    assert!(missing.starts_with("HTTP/1.1 404"));
    assert_eq!(
        request(&server, "/api/repos/alice/Test?actor=alice", &spoof),
        missing
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn session_url_bootstraps_a_private_cookie_for_one_launch() {
    let server = WebServer::bind(0, &Views::default()).unwrap();
    let other = WebServer::bind(0, &Views::default()).unwrap();
    let token = server.session_token();
    assert_eq!(token.len(), 64);
    assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(token != other.session_token());

    let url = server.url();
    let path = url.strip_prefix(&server.origin).unwrap();
    let redirect = request(&server, path, "");
    assert!(redirect.starts_with("HTTP/1.1 303 See Other\r\n"));
    assert!(redirect.contains("\r\nLocation: /\r\n"));
    assert!(redirect.contains("\r\nReferrer-Policy: no-referrer\r\n"));
    assert!(redirect.contains(&format!(
        "\r\nSet-Cookie: sup_session_{}={token}; HttpOnly; SameSite=Strict; Path=/\r\n",
        server.port
    )));
    let cookie = format!(
        "Cookie: unrelated=1; sup_session_{}={token}\r\n",
        server.port
    );
    for path in [
        "/",
        "/messages.js",
        "/app.js",
        "/api/v1/views/landing",
        "/api/v1/views/trunk",
    ] {
        assert!(request(&server, path, &cookie).starts_with("HTTP/1.1 200 OK\r\n"));
    }
    assert!(request(&other, "/", &cookie).starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    let shared_cookie_jar = format!(
        "Cookie: sup_session_{}={token}; sup_session_{}={}\r\n",
        server.port,
        other.port,
        other.session_token()
    );
    for instance in [&server, &other] {
        assert!(
            request(instance, "/api/v1/views/landing", &shared_cookie_jar)
                .starts_with("HTTP/1.1 200 OK\r\n")
        );
    }
    let wrong_name = format!("Cookie: sup_session_{}={token}\r\n", other.port);
    assert!(request(&server, "/", &wrong_name).starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    let bearer = format!("Authorization: Bearer {}\r\n", other.session_token());
    assert!(request(&server, "/", &bearer).starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    for path in ["/?token=wrong", "/api/v1/views/trunk?token=wrong"] {
        let response = request(&server, path, "");
        assert!(response.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(!response.contains("Set-Cookie:"));
    }
}

#[test]
fn rejects_other_hosts_and_origins_and_non_read_requests() {
    let server = WebServer::bind(0, &Views::default()).unwrap();
    let host = &server.host;
    let origin = &server.origin;
    let auth = format!("Authorization: Bearer {}", server.session_token());
    assert_eq!(
        server
            .route(&format!(
                "GET / HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n{auth}"
            ))
            .0,
        "200 OK"
    );
    for headers in [
        "Accept: */*".into(),
        "Host: another.invalid".into(),
        format!("Host: {host}\r\nOrigin: http://another.invalid"),
        format!("Host: {host}\r\nHost: {host}"),
        format!("Host: {host}\r\nSec-Fetch-Site: cross-site"),
    ] {
        assert_eq!(
            server.route(&format!("GET / HTTP/1.1\r\n{headers}\r\n{auth}")),
            FORBIDDEN,
            "{headers}"
        );
    }
    assert_eq!(
        server
            .route(&format!("POST / HTTP/1.1\r\nHost: {host}\r\n{auth}"))
            .0,
        "405 Method Not Allowed"
    );
    assert_eq!(server.route("MALFORMED"), BAD_REQUEST);
}

#[test]
fn port_80_accepts_default_port_forms_only_for_matching_loopback_hosts() {
    let mut server = WebServer::bind(0, &Views::default()).unwrap();
    server.port = 80;
    let auth = format!("Authorization: Bearer {}", server.session_token());
    let status = |host: &str, origin: &str| {
        server
            .route(&format!(
                "GET / HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n{auth}"
            ))
            .0
    };
    for (bare, explicit) in [
        ("127.0.0.1", "127.0.0.1:80"),
        ("localhost", "localhost:80"),
        ("[::1]", "[::1]:80"),
    ] {
        for host in [bare, explicit] {
            for authority in [bare, explicit] {
                assert_eq!(status(host, &format!("http://{authority}")), "200 OK");
            }
        }
    }
    for (host, origin) in [
        ("127.0.0.1:8080", "http://127.0.0.1"),
        ("127.0.0.1", "http://127.0.0.1:8080"),
        ("localhost", "http://127.0.0.1"),
        (
            "localhost.attacker.invalid",
            "http://localhost.attacker.invalid:80",
        ),
        ("[::1]", "https://[::1]"),
    ] {
        assert_eq!(status(host, origin), "403 Forbidden");
    }
}

#[test]
fn landing_prioritizes_groups_and_retains_required_row_data() {
    let mut fixture = snapshot();
    fixture["landing"]["groups"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let view = Views::from_json(&fixture).unwrap().landing.to_json();
    let groups = view["groups"].as_array().unwrap();
    let names: Vec<_> = groups
        .iter()
        .map(|group| group["bucket"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["decide", "repair", "wait", "unknown"]);
    for group in groups {
        assert_eq!(group["count"], 1);
        for field in ["change", "account", "repository", "reason", "age"] {
            assert!(group["changes"][0].get(field).is_some(), "{field}");
        }
    }
    assert_eq!(groups[0]["changes"][0]["account"], "工程 & QA");
    assert_eq!(view["trunk"]["verdict"], "broken");
    assert_eq!(view["open_incident"]["id"], "INC-42");
    assert_eq!(view["open_incident"]["batch_ran_check"], false);
}

#[test]
fn trunk_preserves_verdict_history_breakages_and_exposure() {
    let fixture = snapshot();
    let view = Views::from_json(&fixture).unwrap().trunk.to_json();
    assert_eq!(view, fixture["trunk"]);
    assert_eq!(view["checks"][0]["verdict"], "fail");
    assert_eq!(view["checks"][0]["history"][2]["verdict"], "not_evaluated");
    assert_eq!(view["breakages"][0]["repairing_change"], "PR #206");
    assert_eq!(view["exposure"][0]["skipped_paths"][0], "docs/**");
}

#[test]
fn distinguishes_empty_partial_offline_and_invalid_data() {
    let empty = Views::default().to_json();
    assert_eq!(empty["landing"]["data_status"], "empty");
    assert_eq!(empty["trunk"]["data_status"], "empty");
    assert_eq!(empty["landing"]["trunk"], Value::Null);
    assert_eq!(empty["landing"]["groups"][0]["count"], 0);
    assert_eq!(empty["trunk"]["checks"], json!([]));
    assert_eq!(Views::from_json(&empty).unwrap().to_json(), empty);
    let mut fixture = snapshot();
    fixture["landing"]["data_status"] = json!("partial");
    fixture["landing"]["missing_sources"] = json!(["queue"]);
    fixture["trunk"]["data_status"] = json!("offline");
    assert_eq!(Views::from_json(&fixture).unwrap().to_json(), fixture);
    fixture["trunk"]["data_status"] = json!("typo");
    assert_eq!(
        Views::from_json(&fixture).unwrap_err(),
        "invalid data status"
    );
}

#[test]
fn builds_and_serializes_200_rows_under_budget() {
    let mut fixture = snapshot();
    let groups = fixture["landing"]["groups"].as_array_mut().unwrap();
    for group in groups {
        let row = group["changes"][0].clone();
        group["changes"] = json!(vec![row; 50]);
    }
    let mut times = Vec::new();
    for _ in 0..20 {
        let start = Instant::now();
        let view = Views::from_json(&fixture).unwrap().landing.to_json();
        let body = view.to_string();
        times.push(start.elapsed());
        assert_eq!(body.matches("\"account\"").count(), 200);
    }
    times.sort_unstable();
    let p95 = times[18];
    assert!(
        p95 < Duration::from_secs(1),
        "200-row build and serialization p95: {p95:?}"
    );
}
