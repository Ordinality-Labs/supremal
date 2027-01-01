use std::path::Path;

use forge_git::GitError;
use forge_git::suggestion::{
    SuggestionPreview, SuggestionRequest, apply_local_suggestion, preview_local_suggestion,
};
use serde_json::{Value, json};

use super::http::{Fault, Result};
use crate::views;

fn parse_request(value: Value) -> Result<(SuggestionRequest, bool)> {
    let invalid = || Fault::bad_request("invalid suggestion fields");
    let Value::Object(mut fields) = value else {
        return Err(invalid());
    };
    let path = match fields.remove("path") {
        Some(Value::String(path)) if !path.trim().is_empty() => path,
        _ => return Err(invalid()),
    };
    let expected_revision = match fields.remove("expected_revision") {
        Some(Value::String(rev)) if !rev.trim().is_empty() => rev,
        _ => return Err(invalid()),
    };
    let replacement = match fields.remove("replacement") {
        Some(Value::String(replacement)) => replacement,
        _ => return Err(invalid()),
    };
    let start_line = match fields.remove("start_line") {
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(invalid)?,
        _ => return Err(invalid()),
    };
    let end_line = match fields.remove("end_line") {
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(invalid)?,
        _ => return Err(invalid()),
    };
    let confirmed = match fields.remove("confirmed") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(confirmed)) => confirmed,
        _ => return Err(invalid()),
    };
    if !fields.is_empty() {
        return Err(invalid());
    }
    Ok((
        SuggestionRequest {
            path,
            start_line,
            end_line,
            expected_revision,
            replacement,
        },
        confirmed,
    ))
}

fn map_error(error: GitError) -> Fault {
    match error {
        GitError::InvalidArg(message) => {
            if message.contains("stale") || message.contains("HEAD") {
                Fault::new(
                    409,
                    "stale_revision",
                    "local checkout HEAD does not match expected review revision",
                )
            } else if message.contains("confirmation") {
                Fault::new(
                    400,
                    "confirmation_required",
                    "explicit confirmation is required before applying a suggestion locally",
                )
            } else if message.contains("line") || message.contains("range") {
                Fault::new(400, "invalid_range", "suggestion line range is invalid")
            } else {
                Fault::new(400, "invalid_path", "suggestion target path is invalid")
            }
        }
        GitError::CommandFailed { .. } => Fault::new(
            409,
            "stale_revision",
            "expected review revision is not present or does not match checkout HEAD",
        ),
        GitError::Io(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Fault::new(404, "not_found", "suggestion target file does not exist")
        }
        _ => Fault::new(
            500,
            "suggestion_failed",
            "could not process local suggestion",
        ),
    }
}

fn preview_json(preview: &SuggestionPreview, applied: bool) -> Value {
    json!({
        "path": preview.path,
        "revision": preview.revision,
        "start_line": preview.start_line,
        "end_line": preview.end_line,
        "original_lines": preview.original_lines,
        "replacement_lines": preview.replacement_lines,
        "unified_diff": preview.unified_diff,
        "applied": applied,
        "confirm_required": !applied,
    })
}

pub(crate) fn preview(repo: Option<&Path>, body: Value) -> Result<(u16, Value)> {
    let repo = repo.ok_or_else(|| {
        Fault::new(
            503,
            "repo_unavailable",
            "no local git checkout configured for suggestion preview",
        )
    })?;
    let (req, _) = parse_request(body)?;
    let result = preview_local_suggestion(repo, &req).map_err(map_error)?;
    Ok((
        200,
        views::envelope(
            "reviews suggestion preview",
            true,
            preview_json(&result, false),
        ),
    ))
}

pub(crate) fn apply(repo: Option<&Path>, body: Value) -> Result<(u16, Value)> {
    let repo = repo.ok_or_else(|| {
        Fault::new(
            503,
            "repo_unavailable",
            "no local git checkout configured for suggestion apply",
        )
    })?;
    let (req, confirmed) = parse_request(body)?;
    let result = apply_local_suggestion(repo, &req, confirmed).map_err(map_error)?;
    Ok((
        200,
        views::envelope(
            "reviews suggestion apply",
            true,
            preview_json(&result, true),
        ),
    ))
}
