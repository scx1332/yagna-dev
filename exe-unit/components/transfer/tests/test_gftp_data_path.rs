//! gftp downloads with a data path (the ExeUnit's data channel), mocked:
//! the data path is used when it accepts, GSB otherwise, and errors after
//! it accepted fail the transfer.

use std::cell::Cell;
use std::rc::Rc;

use bytes::Bytes;
use futures::future::LocalBoxFuture;
use futures::{FutureExt, StreamExt};
use url::Url;

use ya_client_model::NodeId;
use ya_core_model::gftp as model;
use ya_service_bus::typed as bus;
use ya_transfer::error::Error;
use ya_transfer::{
    DataGet, DataPathError, GftpDataPath, GftpTransferProvider, TransferContext, TransferData,
    TransferProvider,
};

#[derive(Clone)]
enum Answer {
    Accept(Vec<Result<Bytes, DataPathError>>),
    Refuse(DataPathError),
}

struct MockPath {
    answer: Answer,
    calls: Rc<Cell<usize>>,
}

impl GftpDataPath for MockPath {
    fn get(
        &self,
        _node: NodeId,
        _name: String,
        offset: u64,
    ) -> LocalBoxFuture<'static, Result<DataGet, DataPathError>> {
        assert_eq!(offset, 0);
        self.calls.set(self.calls.get() + 1);
        let answer = self.answer.clone();
        async move {
            match answer {
                Answer::Accept(chunks) => Ok(DataGet {
                    size: chunks
                        .iter()
                        .map(|c| c.as_ref().map(|b| b.len() as u64).unwrap_or(0))
                        .sum(),
                    chunks: futures::stream::iter(chunks).boxed_local(),
                }),
                Answer::Refuse(e) => Err(e),
            }
        }
        .boxed_local()
    }
}

fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// gftp of `node` publishing `data` as `name`, as the transfer provider
/// reaches it over GSB. Returns the number of GSB calls made.
fn publish_on_gsb(node: NodeId, name: &str, data: Vec<u8>) -> Rc<Cell<usize>> {
    let calls = Rc::new(Cell::new(0));
    let addr = format!("/transfer/net/{node}/gftp/{name}");
    let size = data.len() as u64;
    let c = calls.clone();
    let _ = bus::bind(&addr, move |_: model::GetMetadata| {
        c.set(c.get() + 1);
        futures::future::ok(model::GftpMetadata { file_size: size })
    });
    let c = calls.clone();
    let _ = bus::bind(&addr, move |msg: model::GetChunk| {
        c.set(c.get() + 1);
        let start = msg.offset as usize;
        let end = (start + msg.size as usize).min(data.len());
        futures::future::ok(model::GftpChunk {
            offset: msg.offset,
            content: data[start..end].to_vec(),
        })
    });
    calls
}

async fn download(provider: &GftpTransferProvider, url: &Url) -> Result<Vec<u8>, Error> {
    let mut stream = provider.source(url, &TransferContext::new(0));
    let mut out = Vec::new();
    while let Some(item) = stream.next().await {
        if let TransferData::Bytes(bytes) = item? {
            out.extend_from_slice(&bytes);
        }
    }
    Ok(out)
}

struct Case {
    url: Url,
    data: Vec<u8>,
    gsb_calls: Rc<Cell<usize>>,
}

fn case(n: u8, len: usize) -> Case {
    let node = NodeId::from([n; 20]);
    let name = format!("{:064x}", n);
    let data = content(len);
    let gsb_calls = publish_on_gsb(node, &name, data.clone());
    Case {
        url: format!("gftp://{node}/{name}").parse().unwrap(),
        data,
        gsb_calls,
    }
}

fn with_path(answer: Answer) -> (GftpTransferProvider, Rc<Cell<usize>>) {
    let calls = Rc::new(Cell::new(0));
    let path = MockPath {
        answer,
        calls: calls.clone(),
    };
    (GftpTransferProvider::with_data_path(Rc::new(path)), calls)
}

fn chunks_of(data: &[u8]) -> Vec<Result<Bytes, DataPathError>> {
    data.chunks(100_000)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect()
}

#[actix_rt::test]
async fn data_path_used_when_accepted() {
    let c = case(1, 1_000_000);
    let (provider, calls) = with_path(Answer::Accept(chunks_of(&c.data)));
    assert_eq!(download(&provider, &c.url).await.unwrap(), c.data);
    assert_eq!(calls.get(), 1);
    assert_eq!(c.gsb_calls.get(), 0, "GSB was used");
}

/// Every refusal before the requestor accepted sends the transfer over GSB.
#[actix_rt::test]
async fn refusals_fall_back_to_gsb() {
    for (i, refusal) in vec![
        DataPathError::Unavailable("disabled".into()),
        DataPathError::Unavailable("URL host not served by the requestor".into()),
        DataPathError::Unavailable("not admitted".into()),
        DataPathError::Unavailable("no ACCEPT in time".into()),
    ]
    .into_iter()
    .enumerate()
    {
        let c = case(10 + i as u8, 300_000);
        let (provider, calls) = with_path(Answer::Refuse(refusal));
        assert_eq!(download(&provider, &c.url).await.unwrap(), c.data);
        assert_eq!(calls.get(), 1);
        assert!(c.gsb_calls.get() > 0);
    }
}

#[actix_rt::test]
async fn no_data_path_is_gsb_as_before() {
    let c = case(2, 300_000);
    let provider = GftpTransferProvider::default();
    assert_eq!(download(&provider, &c.url).await.unwrap(), c.data);
    assert!(c.gsb_calls.get() > 0);
}

/// After the requestor accepted, an error fails the transfer; it does not
/// switch to GSB halfway.
#[actix_rt::test]
async fn errors_after_accept_fail_the_transfer() {
    let c = case(3, 300_000);
    let mut chunks = chunks_of(&c.data[..200_000]);
    chunks.push(Err(DataPathError::Transfer("stream reset".into())));
    let (provider, _) = with_path(Answer::Accept(chunks));
    match download(&provider, &c.url).await {
        Err(Error::Other(msg)) => assert!(msg.contains("stream reset"), "{}", msg),
        other => panic!("expected a transfer error, got {:?}", other),
    }
    assert_eq!(c.gsb_calls.get(), 0);
}

/// R2: content that does not match the URL hash fails with a clear message.
#[actix_rt::test]
async fn integrity_error_names_the_url() {
    let c = case(4, 300_000);
    let mut chunks = chunks_of(&c.data);
    chunks.push(Err(DataPathError::Integrity(
        "content hash 00 does not match the hash in the URL: the file changed after it was published"
            .into(),
    )));
    let (provider, _) = with_path(Answer::Accept(chunks));
    match download(&provider, &c.url).await {
        Err(Error::Other(msg)) => {
            assert!(msg.contains(c.url.as_str()), "{}", msg);
            assert!(msg.contains("changed after it was published"), "{}", msg);
        }
        other => panic!("expected an integrity error, got {:?}", other),
    }
}
