//! Request handling on an authenticated connection.

use std::{future::Future, sync::Arc};

use async_compression::tokio::write::ZstdEncoder;
use compadrix_core::{
    Identity, StoreHash,
    wire::{Announcement, MAX_DERIVATION_FRAME, MAX_REQUEST_FRAME, NarHeader, Request},
};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use tokio::io::AsyncWriteExt as _;
use tracing::{debug, warn};

use crate::{NarReader, NetError, frame};

/// What a member serves to its members.
pub trait Handler: Send + Sync + 'static {
    /// Everything this member can offer: its own manifest and those of other
    /// builders whose paths it holds.
    fn announcements(&self) -> impl Future<Output = Vec<Announcement>> + Send;

    /// Open the NAR of a path this member offers, for `from`; `None` if it
    /// does not offer it.
    fn nar(
        &self,
        hash: StoreHash,
        from: Identity,
    ) -> impl Future<Output = Option<(u64, NarReader)>> + Send;

    /// `from` says its list of published builds changed. Must return
    /// quickly; any follow-up work happens in the background.
    fn notified(&self, from: Identity) -> impl Future<Output = ()> + Send;

    /// The derivation with this `.drv` hash, if a build this member offers
    /// was made from it and the file is still here.
    fn derivation(
        &self,
        _hash: StoreHash,
        _from: Identity,
    ) -> impl Future<Output = Option<Vec<u8>>> + Send {
        async { None }
    }

    /// `from` connected to this member. Must return quickly.
    fn connected(&self, _from: Identity) -> impl Future<Output = ()> + Send {
        async {}
    }
}

/// Serve requests from an authenticated member until the connection closes.
pub(crate) async fn serve_connection<H: Handler>(
    conn: Connection,
    member: Identity,
    handler: Arc<H>,
) {
    while let Ok((send, recv)) = conn.accept_bi().await {
        let handler = handler.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(send, recv, &*handler, member).await {
                debug!(?member, error = %e, "request from member failed");
            }
        });
    }
    debug!(?member, "member disconnected");
}

async fn handle<H: Handler>(
    mut send: SendStream,
    mut recv: RecvStream,
    handler: &H,
    member: Identity,
) -> Result<(), NetError> {
    let request: Request = frame::read(&mut recv, MAX_REQUEST_FRAME).await?;
    match request {
        Request::Notify => {
            handler.notified(member).await;
            frame::write(&mut send, &()).await?;
        }
        Request::Derivation { hash } => {
            let found = handler
                .derivation(hash, member)
                .await
                .filter(|d| d.len() < MAX_DERIVATION_FRAME - 16);
            frame::write(&mut send, &found).await?;
        }
        Request::Announcements => {
            debug!(?member, "a member asked what this one offers");
            frame::write(&mut send, &handler.announcements().await).await?;
        }
        Request::Nar { hash } => match handler.nar(hash, member).await {
            None => frame::write(&mut send, &NarHeader::NotFound).await?,
            Some((nar_size, mut reader)) => {
                frame::write(&mut send, &NarHeader::Found { nar_size }).await?;
                let mut encoder = ZstdEncoder::new(&mut send);
                let copied = tokio::io::copy(&mut reader, &mut encoder).await?;
                encoder.shutdown().await?;
                if copied != nar_size {
                    warn!(%hash, sent = copied, expected = nar_size,
                        "sent a NAR whose size differs from the manifest; the store path may have changed");
                }
            }
        },
    }
    send.finish().map_err(|e| NetError::Stream(e.to_string()))?;
    // Wait until the member has received everything (or gone away).
    let _ = send.stopped().await;
    Ok(())
}
