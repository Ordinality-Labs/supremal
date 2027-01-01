use serde_json::Value;

use super::http::{Fault, Result};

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
        _ => {
            return Err(Fault::new(
                404,
                "not_found",
                "unknown API path",
                format!("no API endpoint is registered for path '{path}'"),
                "http_router",
                "check GET /api/v1/openapi.json for supported API paths",
            ));
        }
    };
    if method != "GET" {
        return Err(Fault::new(
            405,
            "method_not_allowed",
            "method not supported on this path",
            format!("HTTP method '{method}' is not allowed for path '{path}'"),
            "http_router",
            "use a supported HTTP method for this path as listed in GET /api/v1/openapi.json",
        ));
    }
    Ok(route)
}
