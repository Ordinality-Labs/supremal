use std::cell::RefCell;

use forge_core::action::{ActionKind, ActionPreview};

use crate::TransportError;
use crate::mergify::{
    HostPause, MergifyHttpTransport, MergifyQueuePauseTransport, QUEUE_PAUSE_API_VERSION,
    parse_queue_pause,
};
use crate::queue_control::valid_repository;

use super::{ActionTransport, Dispatch};

pub const MERGIFY_QUEUE_ACCOUNT: &str = "Mergify queue application";

/// Mergify merge-queue transport for `PauseQueue` and `ResumeQueue` actions.
pub struct MergifyQueueActionTransport<R, W> {
    read: RefCell<R>,
    write: RefCell<W>,
    account: String,
    observed_paused_at: RefCell<Option<String>>,
}

impl<R, W> MergifyQueueActionTransport<R, W> {
    pub fn new(read: R, write: W) -> Self {
        Self {
            read: RefCell::new(read),
            write: RefCell::new(write),
            account: MERGIFY_QUEUE_ACCOUNT.to_owned(),
            observed_paused_at: RefCell::new(None),
        }
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub fn observed_paused_at(&self) -> Option<String> {
        self.observed_paused_at.borrow().clone()
    }
}

impl<R: MergifyHttpTransport, W> MergifyQueueActionTransport<R, W> {
    pub(crate) fn read_pause(&self, repository: &str) -> Result<HostPause, TransportError> {
        let url = pause_url(repository)?;
        let raw = self.read.borrow_mut().get(&url, QUEUE_PAUSE_API_VERSION)?;
        parse_queue_pause(&raw)
    }
}

impl<R: MergifyHttpTransport, W: MergifyQueuePauseTransport> ActionTransport
    for MergifyQueueActionTransport<R, W>
{
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        if target != "queue" {
            return Err(failed("expected a queue subject"));
        }
        let pause = self.read_pause(repository)?;
        Ok(host_pause_revision(&pause))
    }

    fn permission_allowed(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        Ok(preview.account == self.account
            && matches!(
                preview.action_kind,
                ActionKind::PauseQueue | ActionKind::ResumeQueue
            )
            && preview.target.subject == "queue"
            && valid_repository(&preview.target.repository)
            && preview.is_complete())
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.validate_preview(preview)?;
        let pause = self.read_pause(&preview.target.repository)?;
        // Consistent with stop.rs::read_queue_effect: a snapshot without the
        // expected effect cannot rule out an in-flight write, so return Err.
        match (preview.action_kind, pause) {
            (ActionKind::ResumeQueue, HostPause::Open) => Ok(true),
            (
                ActionKind::PauseQueue,
                HostPause::Paused {
                    reason: Some(reason),
                    paused_at: Some(at),
                },
            ) if reason == preview.effect => {
                *self.observed_paused_at.borrow_mut() = Some(at);
                Ok(true)
            }
            _ => Err(failed("provider outcome unconfirmed")),
        }
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        self.validate_preview(preview)?;
        let url = pause_url(&preview.target.repository)?;
        match preview.action_kind {
            ActionKind::PauseQueue => {
                let reply = self.write.borrow_mut().put_pause(
                    &url,
                    QUEUE_PAUSE_API_VERSION,
                    &serde_json::json!({ "reason": preview.effect }),
                    dispatch,
                )?;
                match parse_queue_pause(&reply)? {
                    HostPause::Paused {
                        reason: Some(actual),
                        paused_at: Some(at),
                    } if actual == preview.effect => {
                        *self.observed_paused_at.borrow_mut() = Some(at);
                        Ok("queue pause confirmed".to_owned())
                    }
                    _ => Err(failed("Mergify pause response unconfirmed")),
                }
            }
            ActionKind::ResumeQueue => {
                self.write
                    .borrow_mut()
                    .delete_pause(&url, QUEUE_PAUSE_API_VERSION, dispatch)?;
                match self.read_pause(&preview.target.repository)? {
                    HostPause::Open => Ok("queue resume confirmed".to_owned()),
                    _ => Err(failed("Mergify resume response unconfirmed")),
                }
            }
            _ => Err(failed("unsupported queue action")),
        }
    }
}

impl<R, W> MergifyQueueActionTransport<R, W> {
    fn validate_preview(&self, preview: &ActionPreview) -> Result<(), TransportError> {
        if preview.account != self.account
            || !matches!(
                preview.action_kind,
                ActionKind::PauseQueue | ActionKind::ResumeQueue
            )
            || preview.target.subject != "queue"
            || !valid_repository(&preview.target.repository)
            || !preview.is_complete()
        {
            return Err(failed("unsupported queue action or account"));
        }
        Ok(())
    }
}

pub(crate) fn host_pause_revision(pause: &HostPause) -> String {
    match pause {
        HostPause::Open => "open".to_owned(),
        HostPause::Paused { reason, paused_at } => serde_json::json!({
            "paused": true,
            "reason": reason,
            "paused_at": paused_at,
        })
        .to_string(),
    }
}

fn pause_url(repository: &str) -> Result<String, TransportError> {
    if !valid_repository(repository) {
        return Err(failed("expected a valid owner/repository"));
    }
    Ok(format!(
        "https://api.mergify.com/v1/repos/{repository}/merge-queue/pause"
    ))
}

fn failed(reason: &str) -> TransportError {
    TransportError::Failed(reason.to_owned())
}
