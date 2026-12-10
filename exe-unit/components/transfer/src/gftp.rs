use crate::error::Error;
use crate::{abortable_sink, abortable_stream};
use crate::{TransferContext, TransferData, TransferProvider, TransferSink, TransferStream};
use bytes::Bytes;
use futures::channel::mpsc;
use futures::future::{ready, try_select, Either, LocalBoxFuture};
use futures::stream::LocalBoxStream;
use futures::{FutureExt, SinkExt, StreamExt, TryFutureExt, TryStreamExt};
use gftp::DEFAULT_CHUNK_SIZE;
use sha3::{Digest, Sha3_256};
use std::rc::Rc;
use std::time::Instant;
use tokio::task::spawn_local;
use url::Url;
use ya_client_model::NodeId;
use ya_core_model::gftp as model;
use ya_core_model::gftp::Error as GftpError;
use ya_core_model::gftp::GftpChunk;
use ya_core_model::net::RemoteEndpoint;
use ya_service_bus::RpcEndpoint;

/// A download over the ExeUnit's data channel, accepted by the requestor.
pub struct DataGet {
    /// Size of the whole file.
    pub size: u64,
    /// The bytes from the requested offset on; ends without an error only
    /// if all of them arrived and matched.
    pub chunks: LocalBoxStream<'static, Result<Bytes, DataPathError>>,
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum DataPathError {
    /// Before the requestor accepted: the transfer goes over GSB instead.
    #[error("data channel unavailable: {0}")]
    Unavailable(String),
    /// The content is not what the gftp URL names.
    #[error("{0}")]
    Integrity(String),
    #[error("data channel: {0}")]
    Transfer(String),
}

/// The ExeUnit's direct connection to the requestor (`exe-unit/src/data_channel.rs`).
/// A trait, so this crate does not depend on golem-p2p and tests can mock it.
pub trait GftpDataPath {
    /// Opens a download of the gftp file `name` published by `node`, from
    /// `offset`. Resolves when the requestor accepted it;
    /// `Err(Unavailable)` means: use GSB.
    fn get(
        &self,
        node: NodeId,
        name: String,
        offset: u64,
    ) -> LocalBoxFuture<'static, Result<DataGet, DataPathError>>;
}

pub struct GftpTransferProvider {
    concurrency: usize,
    data: Option<Rc<dyn GftpDataPath>>,
}

impl Default for GftpTransferProvider {
    fn default() -> Self {
        GftpTransferProvider {
            concurrency: 8,
            data: None,
        }
    }
}

impl GftpTransferProvider {
    /// Downloads try `data` first and fall back to GSB.
    pub fn with_data_path(data: Rc<dyn GftpDataPath>) -> Self {
        GftpTransferProvider {
            data: Some(data),
            ..Default::default()
        }
    }
}

/// Forwards a download accepted on the data channel. Errors after the
/// requestor accepted are transfer errors: there is no fallback once bytes
/// may have reached the destination.
async fn receive_data(
    url: &Url,
    get: DataGet,
    mut tx: mpsc::Sender<Result<TransferData, Error>>,
) -> Result<(), Error> {
    let started = Instant::now();
    let mut bytes = 0u64;
    let mut chunks = get.chunks;
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|e| Error::Other(format!("{url}: {e}")))?;
        bytes += chunk.len() as u64;
        tx.send(Ok(TransferData::from(chunk))).await?;
    }
    let secs = started.elapsed().as_secs_f64();
    log::info!(
        "Received {bytes} B of {url} over the data channel in {secs:.2} s ({:.1} MB/s)",
        bytes as f64 / secs.max(1e-3) / 1e6
    );
    Ok(())
}

impl TransferProvider<TransferData, Error> for GftpTransferProvider {
    fn schemes(&self) -> Vec<&'static str> {
        vec!["gftp"]
    }

    fn source(&self, url: &Url, ctx: &TransferContext) -> TransferStream<TransferData, Error> {
        let url = url.clone();
        let concurrency = self.concurrency;
        let chunk_size = DEFAULT_CHUNK_SIZE;
        let state = ctx.state.clone();
        let data = self.data.clone();

        let (stream, tx, abort_reg) = TransferStream::<TransferData, Error>::create(1);
        let txc = tx.clone();

        spawn_local(async move {
            let fut = async move {
                let (node_id, hash) = gftp::extract_url(&url)
                    .map_err(|_| Error::InvalidUrlError("Invalid gftp URL".to_owned()))?;

                if let Some(data) = data {
                    match data.get(node_id, hash.clone(), 0).await {
                        Ok(get) => {
                            state.set_size(Some(get.size));
                            return receive_data(&url, get, tx).await;
                        }
                        Err(e) => log::info!("{url}: {e}; using GSB"),
                    }
                }

                let remote = node_id.service_transfer(&model::file_bus_id(&hash));
                let meta = remote.send(model::GetMetadata {}).await??;
                state.set_size(Some(meta.file_size));
                let n = meta.file_size.div_ceil(chunk_size);

                futures::stream::iter(0..n)
                    .map(|chunk_number| {
                        remote.call(model::GetChunk {
                            offset: chunk_number * chunk_size,
                            size: chunk_size,
                        })
                    })
                    .buffered(concurrency)
                    .map_err(Error::from)
                    .forward(tx.sink_map_err(Error::from).with(
                        |r: Result<GftpChunk, GftpError>| {
                            ready(Ok(match r {
                                Ok(c) => Ok(TransferData::from(Into::<Bytes>::into(c.content))),
                                Err(e) => Err(Error::from(e)),
                            }))
                        },
                    ))
                    .await
            };

            abortable_stream(fut, abort_reg, txc).await
        });

        stream
    }

    fn destination(&self, url: &Url, _: &TransferContext) -> TransferSink<TransferData, Error> {
        let url = url.clone();
        let concurrency = self.concurrency;
        let chunk_size = DEFAULT_CHUNK_SIZE as usize;

        let (sink, mut rx, res_tx) = TransferSink::<TransferData, Error>::create(1);
        let (mut chunk_tx, chunk_rx) = mpsc::channel(concurrency);
        let mut chunk_txc = chunk_tx.clone();

        let mut offset = 0;

        spawn_local(async move {
            let fut = async move {
                let (node_id, random_filename) = gftp::extract_url(&url)
                    .map_err(|_| Error::InvalidUrlError("invalid gftp URL".into()))?;
                let remote = node_id.service_transfer(&model::file_bus_id(&random_filename));

                let digest_fut = async move {
                    let mut digest = Sha3_256::default();

                    while let Some(result) = rx.next().await {
                        let bytes = Bytes::from(result?);
                        let n = bytes.len().div_ceil(chunk_size);

                        for i in 0..n {
                            let start = i * chunk_size;
                            let end = start + chunk_size.min(bytes.len() - start);
                            let chunk = GftpChunk {
                                offset: offset as u64,
                                content: bytes[start..end].to_vec(),
                            };

                            offset += chunk.content.len();
                            digest.input(&chunk.content);
                            chunk_tx.send(Ok::<_, Error>(chunk)).await?;
                        }
                    }

                    Ok::<_, Error>(digest.result())
                };

                let send_fut = chunk_rx.try_for_each_concurrent(concurrency, |chunk| async {
                    log::trace!(
                        "Sending chunk ({} B) at offset: {}",
                        chunk.content.len(),
                        chunk.offset
                    );
                    remote.call(model::UploadChunk { chunk }).await??;
                    Ok(())
                });

                let result = try_select(digest_fut.boxed_local(), send_fut.boxed_local()).await;
                let _ = chunk_txc.flush().await;
                chunk_txc.close().await?;

                let digest = match result {
                    Ok(Either::Left((d, f))) => f.await.map(|_| d)?,
                    Ok(Either::Right((_, f))) => f.await?,
                    Err(either) => return Err(either.factor_first().0),
                };

                let hash = format!("{:x}", digest);
                log::debug!("Finishing transfer of {url}. Hash: {hash}. Sending UploadFinished..");

                remote
                    .call(model::UploadFinished { hash: Some(hash) })
                    .await??;
                Result::<(), Error>::Ok(())
            }
            .map_err(Error::from);

            abortable_sink(fut, res_tx).await
        });

        sink
    }
}
