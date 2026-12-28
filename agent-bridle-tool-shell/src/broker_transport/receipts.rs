//! macOS has socket peer credentials but no per-write SCM_CREDENTIALS.
//! Demand the kernel sender of a separate message carrying the exact verified
//! request ID. The ID includes the one-use server challenge. No receipt is
//! buffered unless the corresponding request has already passed the codec.

use super::*;
use agent_bridle_fdguard::mach_receipt::{self, Inbox, RequestId, Sender};
use content_addressable::ContentId;
use std::collections::HashMap;
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;

type Pending = Mutex<HashMap<RequestId, mpsc::SyncSender<Sender>>>;

pub(crate) struct Receipts {
    locator: mach_receipt::Locator,
    pending: Arc<Pending>,
    stopped: Arc<std::sync::atomic::AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

fn id_bytes(id: &ContentId) -> ToolResult<RequestId> {
    id.to_bytes()
        .try_into()
        .map_err(|_| ToolError::denied("unexpected broker CID profile"))
}

pub(super) fn send(
    rpc: &mut ControlSocket<'_>,
    id: &ContentId,
    deadline: Instant,
) -> ToolResult<()> {
    let mut locator = [0; 16];
    rpc.read_exact(&mut locator)
        .map_err(|e| broker_io("read receipt locator", e))?;
    rpc.check_deadline()?;
    mach_receipt::send(
        &locator,
        id_bytes(id)?,
        deadline.saturating_duration_since(Instant::now()),
    )?;
    Ok(())
}

impl Receipts {
    pub(crate) fn new(inbox: Inbox) -> ToolResult<Self> {
        let locator = inbox.locator();
        let pending = Arc::new(Pending::default());
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader = std::thread::Builder::new().spawn({
            let pending = pending.clone();
            let stopped = stopped.clone();
            move || {
                while !stopped.load(std::sync::atomic::Ordering::Acquire) {
                    match inbox.receive(10) {
                        Ok(Some((id, sender))) => {
                            if let Some(waiter) = pending.lock().unwrap().get(&id) {
                                let _ = waiter.try_send(sender);
                            }
                        }
                        Ok(None) => {}
                        Err(_) => break,
                    }
                }
            }
        })?;
        Ok(Self {
            locator,
            pending,
            stopped,
            reader: Some(reader),
        })
    }

    pub(super) fn verify(
        &self,
        rpc: &mut ControlSocket<'_>,
        id: &ContentId,
        pid: u32,
        control: &BrokerControl,
        deadline: Instant,
    ) -> ToolResult<()> {
        let id = id_bytes(id)?;
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut pending = self.pending.lock().unwrap();
            let std::collections::hash_map::Entry::Vacant(entry) = pending.entry(id) else {
                return Err(ToolError::denied("duplicate broker receipt request"));
            };
            entry.insert(tx);
        }
        let result = (|| {
            rpc.write_all(&self.locator)
                .map_err(|e| broker_io("write receipt locator", e))?;
            loop {
                control.check()?;
                rpc.check_deadline()?;
                let remaining = deadline.saturating_duration_since(Instant::now());
                match rx.recv_timeout(remaining.min(Duration::from_millis(10))) {
                    Ok(sender) if sender.matches(pid) => return Ok(()),
                    Ok(_) => return Err(ToolError::denied("broker receipt sender mismatch")),
                    Err(mpsc::RecvTimeoutError::Timeout)
                        if !self.reader.as_ref().unwrap().is_finished() => {}
                    Err(_) => return Err(ToolError::denied("broker receipt service stopped")),
                }
            }
        })();
        self.pending.lock().unwrap().remove(&id);
        result
    }
}

impl Drop for Receipts {
    fn drop(&mut self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(thread) = self.reader.take() {
            let _ = thread.join();
        }
    }
}
