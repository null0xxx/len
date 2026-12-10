use std::collections::BTreeMap;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use len_core::OpId;
use rustix::event::{EventfdFlags, eventfd};
use rustix::io::Errno;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use super::{EngineError, UiCommand};

#[derive(Debug, Clone)]
pub(super) struct CancelSignal {
    token: CancellationToken,
    event_fd: Arc<OwnedFd>,
    signalled: Arc<AtomicBool>,
}

impl CancelSignal {
    pub(super) fn new(parent: &CancellationToken) -> Result<Self, EngineError> {
        let fd = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
            .map_err(|e| EngineError::Io(format!("create cancel eventfd: {e}")))?;
        Ok(Self {
            token: parent.child_token(),
            event_fd: Arc::new(fd),
            signalled: Arc::new(AtomicBool::new(false)),
        })
    }

    pub(super) fn token(&self) -> &CancellationToken {
        &self.token
    }

    pub(super) fn fire(&self) {
        self.token.cancel();
        if !self.signalled.swap(true, Ordering::AcqRel) {
            let val = 1u64.to_ne_bytes();
            loop {
                match rustix::io::write(&self.event_fd, &val) {
                    Ok(_) | Err(Errno::AGAIN) => break,
                    Err(Errno::INTR) => continue,
                    Err(_) => break,
                }
            }
        }
    }

    pub(super) fn borrowed_fd(&self) -> BorrowedFd<'_> {
        self.event_fd.as_fd()
    }
}

#[derive(Debug, Default)]
pub(super) struct ActiveCancelRegistry {
    ops: BTreeMap<OpId, CancelSignal>,
    amend: Option<CancelSignal>,
    probe: Option<CancelSignal>,
}

impl ActiveCancelRegistry {
    pub(super) fn insert_op(&mut self, op_id: OpId, sig: CancelSignal) {
        self.ops.insert(op_id, sig);
    }

    pub(super) fn remove_op(&mut self, op_id: OpId) {
        self.ops.remove(&op_id);
    }

    pub(super) fn set_amend(&mut self, sig: CancelSignal) {
        self.amend = Some(sig);
    }

    pub(super) fn clear_amend(&mut self) {
        self.amend = None;
    }

    pub(super) fn set_probe(&mut self, sig: CancelSignal) {
        self.probe = Some(sig);
    }

    pub(super) fn clear_probe(&mut self) {
        self.probe = None;
    }

    pub(super) fn fire_all(&self) {
        for sig in self.ops.values() {
            sig.fire();
        }
        if let Some(sig) = &self.amend {
            sig.fire();
        }
        if let Some(sig) = &self.probe {
            sig.fire();
        }
    }

    pub(super) fn clear_all(&mut self) {
        self.ops.clear();
        self.amend = None;
        self.probe = None;
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.ops.is_empty() && self.amend.is_none() && self.probe.is_none()
    }

    #[cfg(test)]
    pub(super) fn has_amend(&self) -> bool {
        self.amend.is_some()
    }

    #[cfg(test)]
    pub(super) fn has_probe(&self) -> bool {
        self.probe.is_some()
    }
}

/// Cloneable handle for submitting commands and triggering immediate cancellation on [`EngineDriver`].
#[derive(Debug, Clone)]
pub struct EngineHandle {
    cmd_tx: mpsc::Sender<UiCommand>,
    cancel_requested: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    cancel_registry: Arc<Mutex<ActiveCancelRegistry>>,
}

impl EngineHandle {
    pub(super) fn new(
        cmd_tx: mpsc::Sender<UiCommand>,
        cancel_requested: Arc<AtomicBool>,
        cancel_notify: Arc<Notify>,
        cancel_registry: Arc<Mutex<ActiveCancelRegistry>>,
    ) -> Self {
        Self {
            cmd_tx,
            cancel_requested,
            cancel_notify,
            cancel_registry,
        }
    }

    /// Enqueue a [`UiCommand`] onto the driver's bounded command channel.
    pub async fn send(&self, cmd: UiCommand) -> Result<(), EngineError> {
        if matches!(cmd, UiCommand::Cancel) {
            self.cancel();
            return Ok(());
        }
        self.cmd_tx
            .send(cmd)
            .await
            .map_err(|_| EngineError::ChannelClosed)
    }

    /// Submit a user prompt to start a new turn.
    pub async fn submit_prompt(&self, prompt: impl Into<String>) -> Result<(), EngineError> {
        self.send(UiCommand::SubmitPrompt {
            prompt: prompt.into(),
        })
        .await
    }

    /// Trigger immediate out-of-band cancellation across active SSE streams, FS tasks, and child PID-1 namespaces.
    pub fn cancel(&self) {
        self.cancel_requested.store(true, Ordering::Release);
        if let Ok(reg) = self.cancel_registry.lock() {
            reg.fire_all();
        }
        self.cancel_notify.notify_one();
    }

    /// Request graceful shutdown and wait for command delivery.
    pub async fn shutdown(&self) -> Result<(), EngineError> {
        self.cmd_tx
            .send(UiCommand::Shutdown)
            .await
            .map_err(|_| EngineError::ChannelClosed)
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.cmd_tx.is_closed()
    }

    #[cfg(test)]
    pub(super) fn cancel_registry_is_empty(&self) -> bool {
        self.cancel_registry
            .lock()
            .map(|reg| reg.is_empty())
            .unwrap_or(false)
    }
}
