use serde_json::Value;

use super::http::{Fault, Result};

const CONTRACT: &str = include_str!("../../../../docs/schemas/openapi.json");

pub fn openapi_document() -> Value {
    serde_json::from_str(CONTRACT).expect("valid embedded OpenAPI document")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Route<'a> {
    Health,
    Trunk,
    Next,
    Why,
    Incidents,
    Doctor,
    Landing,
    Claims,
    SubmitClaim,
    Reviews,
    ReviewDrafts,
    SaveReviewDraft,
    DeleteReviewDraft,
    Actions,
    SubmitAction,
    AuthWrite,
    ProfileWrite,
    RehearsalCacheWrite,
    ResultsWrite,
    RunnerWrite,
    RunnerReportWrite,
    BudgetWrite,
    StopWrite,
    ResumeWrite,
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
        "/api/v1/health" => Health,
        "/api/v1/trunk" => Trunk,
        "/api/v1/next" => Next,
        "/api/v1/incidents" => Incidents,
        "/api/v1/doctor" => Doctor,
        "/api/v1/report/landing" => Landing,
        "/api/v1/claims" if method == "POST" => return Ok(SubmitClaim),
        "/api/v1/claims" => Claims,
        "/api/v1/reviews" => Reviews,
        "/api/v1/reviews/drafts" if method == "POST" => return Ok(SaveReviewDraft),
        "/api/v1/reviews/drafts" if method == "DELETE" => return Ok(DeleteReviewDraft),
        "/api/v1/reviews/drafts" => ReviewDrafts,
        "/api/v1/actions" if method == "POST" => return Ok(SubmitAction),
        "/api/v1/actions" => Actions,
        "/api/v1/auth" if method == "POST" => return Ok(AuthWrite),
        "/api/v1/profile" if method == "POST" => return Ok(ProfileWrite),
        "/api/v1/rehearsal/cache" if method == "POST" => return Ok(RehearsalCacheWrite),
        "/api/v1/results" if method == "POST" => return Ok(ResultsWrite),
        "/api/v1/runner" if method == "POST" => return Ok(RunnerWrite),
        "/api/v1/runner/report" if method == "POST" => return Ok(RunnerReportWrite),
        "/api/v1/budget" if method == "POST" => return Ok(BudgetWrite),
        "/api/v1/stop" if method == "POST" => return Ok(StopWrite),
        "/api/v1/resume" if method == "POST" => return Ok(ResumeWrite),
        "/api/v1/auth"
        | "/api/v1/profile"
        | "/api/v1/rehearsal/cache"
        | "/api/v1/results"
        | "/api/v1/runner"
        | "/api/v1/runner/report"
        | "/api/v1/budget"
        | "/api/v1/stop"
        | "/api/v1/resume" => {
            return Err(Fault::new(
                405,
                "method_not_allowed",
                "method not supported on this path",
            ));
        }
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
