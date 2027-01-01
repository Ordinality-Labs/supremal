//! Private async-to-sync runtime bridge encapsulating `tokio`.

use std::future::Future;

use forge_store::StoreError;

pub(crate) struct SyncBridge {
    runtime: tokio::runtime::Runtime,
}

impl SyncBridge {
    pub(crate) fn new(backend: &str) -> Result<Self, StoreError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| StoreError::Backend {
                backend: backend.into(),
                message: format!("failed to start internal async bridge: {err}"),
            })?;
        Ok(Self { runtime })
    }

    pub(crate) fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }
}
