use serde_json::Value;

use crate::http::{Fault, Result};

const CONTRACT: &str = include_str!("../../../../docs/schemas/openapi.json");

pub fn openapi_document() -> Value {
    serde_json::from_str(CONTRACT).expect("valid embedded OpenAPI document")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Route<'a> {
    Trunk,
    Next,
    Why,
    Incidents,
    Doctor,
    Landing,
    Claims,
    Reviews,
    ReviewDrafts,
    SaveReviewDraft,
    DeleteReviewDraft,
    Actions,
    SubmitAction,
    Events,
    OpenApi,
    Repos(crate::hosted_repo::Route<'a>),
}

pub(super) fn route<'a>(method: &str, path: &'a str) -> Result<Route<'a>> {
    use Route::*;
    if let Some(route) = crate::hosted_repo::route(method, path) {
        return route.map(Repos);
    }
    let route = match path {
        "/api/v1/trunk" => Trunk,
        "/api/v1/next" => Next,
        "/api/v1/incidents" => Incidents,
        "/api/v1/doctor" => Doctor,
        "/api/v1/report/landing" => Landing,
        "/api/v1/claims" => Claims,
        "/api/v1/reviews" => Reviews,
        "/api/v1/reviews/drafts" if method == "POST" => return Ok(SaveReviewDraft),
        "/api/v1/reviews/drafts" if method == "DELETE" => return Ok(DeleteReviewDraft),
        "/api/v1/reviews/drafts" => ReviewDrafts,
        "/api/v1/actions" if method == "POST" => return Ok(SubmitAction),
        "/api/v1/actions" => Actions,
        "/api/v1/events" => Events,
        "/api/v1/openapi.json" => OpenApi,
        path if path
            .strip_prefix("/api/v1/why/")
            .is_some_and(|segment| !segment.is_empty() && !segment.contains('/')) =>
        {
            Why
        }
        _ => return Err(Fault::new(404, "not_found", "unknown API path")),
    };
    if method != "GET" {
        return Err(Fault::new(
            405,
            "method_not_allowed",
            "method not supported on this path",
        ));
    }
    Ok(route)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_document_parses_with_expected_paths() {
        let doc = openapi_document();
        assert!(doc["openapi"].is_string());
        assert!(doc["paths"].is_object());
        assert!(doc["paths"]["/api/v1/trunk"].is_object());
        assert!(doc["paths"]["/api/v1/actions"].is_object());
    }

    #[test]
    fn route_dispatches_all_supported_endpoints_and_methods() {
        for (method, path, expected) in [
            ("GET", "/api/v1/trunk", Route::Trunk),
            ("GET", "/api/v1/next", Route::Next),
            ("GET", "/api/v1/why/pr-42", Route::Why),
            ("GET", "/api/v1/incidents", Route::Incidents),
            ("GET", "/api/v1/doctor", Route::Doctor),
            ("GET", "/api/v1/report/landing", Route::Landing),
            ("GET", "/api/v1/claims", Route::Claims),
            ("GET", "/api/v1/reviews", Route::Reviews),
            ("GET", "/api/v1/reviews/drafts", Route::ReviewDrafts),
            ("POST", "/api/v1/reviews/drafts", Route::SaveReviewDraft),
            ("DELETE", "/api/v1/reviews/drafts", Route::DeleteReviewDraft),
            ("GET", "/api/v1/actions", Route::Actions),
            ("POST", "/api/v1/actions", Route::SubmitAction),
            ("GET", "/api/v1/events", Route::Events),
            ("GET", "/api/v1/openapi.json", Route::OpenApi),
        ] {
            assert!(route(method, path).unwrap() == expected, "{method} {path}");
        }

        assert!(matches!(
            route("GET", "/v1/repos").unwrap(),
            Route::Repos(_)
        ));
    }

    #[test]
    fn route_rejects_unknown_paths_and_disallowed_methods() {
        for path in [
            "/api/v1/unknown",
            "/api/v1/why/",
            "/api/v1/why/a/b",
            "/api/v2/trunk",
        ] {
            assert_eq!(route("GET", path).err().unwrap().status, 404, "{path}");
        }

        for (method, path) in [
            ("POST", "/api/v1/trunk"),
            ("DELETE", "/api/v1/actions"),
            ("PUT", "/api/v1/reviews/drafts"),
            ("POST", "/api/v1/events"),
        ] {
            assert_eq!(
                route(method, path).err().unwrap().status,
                405,
                "{method} {path}"
            );
        }
    }
}
