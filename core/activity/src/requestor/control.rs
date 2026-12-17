use actix_web::http::header;
use actix_web::web::{BufMut, Bytes, BytesMut};
use actix_web::{web, Either, HttpRequest, HttpResponse, Responder};
use futures::{future, stream, Stream, StreamExt};
use metrics::counter;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_stream::wrappers::IntervalStream;

use ya_client_model::activity::{
    ActivityState, CreateActivityRequest, CreateActivityResult, Credentials, ExeScriptCommand,
    ExeScriptRequest, SgxCredentials, State,
};
use ya_client_model::market::{Agreement, Role};
use ya_core_model::activity;
use ya_net::{self as net, RemoteEndpoint};
use ya_persistence::executor::DbExecutor;
use ya_service_api_web::middleware::Identity;
use ya_service_bus::{timeout::IntoTimeoutFuture, RpcEndpoint};

use crate::common::*;
use crate::dao::ActivityDao;
use crate::exeunit_endpoint;
use crate::{error::Error, Result};

/// Interval of `:ping` comments in a stream of batch results, so that proxies
/// and clients do not drop a connection while a command is silent.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);

pub fn extend_web_scope(scope: actix_web::Scope) -> actix_web::Scope {
    scope
        .service(create_activity)
        .service(destroy_activity)
        .service(exec)
        .service(get_batch_results)
        .service(encrypted)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CreateActivityJson {
    Agreement(String),
    Request(CreateActivityRequest),
}

impl CreateActivityJson {
    fn agreement_id(&self) -> &str {
        match self {
            Self::Agreement(agreement_id) => agreement_id.as_ref(),
            Self::Request(request) => request.agreement_id.as_ref(),
        }
    }

    fn pub_key(&self) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Request(CreateActivityRequest {
                requestor_pub_key: Some(pub_key),
                ..
            }) => {
                let bytes = hex::decode(pub_key)
                    .map_err(|e| Error::BadRequest(format!("Invalid requestor pub key: {}", e)))?;

                Ok(Some(bytes))
            }
            _ => Ok(None),
        }
    }

    fn to_response(&self, result: CreateActivityResult) -> serde_json::Value {
        match self {
            Self::Agreement(_) => serde_json::json!(result.activity_id),
            Self::Request(_) => serde_json::json!(result),
        }
    }
}

/// Creates new Activity based on given Agreement.
#[actix_web::post("/activity")]
async fn create_activity(
    db: web::Data<DbExecutor>,
    query: web::Query<QueryTimeout>,
    body: web::Json<CreateActivityJson>,
    id: Identity,
) -> impl Responder {
    let agreement_id = body.agreement_id();
    authorize_agreement_initiator(id.identity, agreement_id, Role::Requestor).await?;

    let agreement = get_agreement(&agreement_id, Role::Requestor).await?;
    log::debug!("agreement: {:#?}", agreement);

    let msg = activity::Create {
        provider_id: *agreement.provider_id(),
        agreement_id: agreement_id.to_string(),
        timeout: query.timeout,
        requestor_pub_key: body.pub_key()?,
    };

    let create_resp = net::from(id.identity)
        .to(*agreement.provider_id())
        .service(activity::BUS_ID)
        .send(msg)
        .timeout(timeout_margin(query.timeout)?)
        .await???;

    log::debug!("activity created: {}, inserting", create_resp.activity_id());
    db.as_dao::<ActivityDao>()
        .create_if_not_exists(create_resp.activity_id(), agreement_id)
        .await?;
    if let Some(offer) = create_resp.endpoint() {
        exeunit_endpoint::admit(&db, &agreement, create_resp.activity_id(), offer).await;
    }

    let create_result = CreateActivityResult {
        activity_id: create_resp.activity_id().into(),
        credentials: create_resp
            .credentials()
            .map(convert_credentials)
            .transpose()?,
    };

    counter!("activity.requestor.created", 1);
    log::info!(
        "Created Activity [{}] for Agreement [{}]",
        create_resp.activity_id(),
        agreement_id
    );

    Ok::<_, Error>(web::Json(body.to_response(create_result)))
}

/// Destroys given Activity.
#[actix_web::delete("/activity/{activity_id}")]
async fn destroy_activity(
    db: web::Data<DbExecutor>,
    path: web::Path<PathActivity>,
    query: web::Query<QueryTimeout>,
    id: Identity,
) -> impl Responder {
    authorize_activity_initiator(&db, id.identity, &path.activity_id, Role::Requestor).await?;

    let agreement = get_activity_agreement(&db, &path.activity_id, Role::Requestor).await?;
    let msg = activity::Destroy {
        activity_id: path.activity_id.to_string(),
        agreement_id: agreement.agreement_id.clone(),
        timeout: query.timeout,
    };
    let destroyed = agreement_provider_service(&id, &agreement)?
        .send(msg)
        .timeout(timeout_margin(query.timeout)?)
        .await;
    // Also when the destroy failed: the activity is over for us.
    exeunit_endpoint::revoke(&path.activity_id).await;
    destroyed???;

    set_persisted_state(
        &db,
        &path.activity_id,
        ActivityState {
            state: State::Terminated.into(),
            reason: None,
            error_message: None,
        },
    )
    .await
    .map(|_| {
        counter!("activity.requestor.destroyed", 1);
        log::info!(
            "Requestor destroyed Activity [{}] for Agreement [{}]",
            path.activity_id,
            agreement.agreement_id
        );
        web::Json(())
    })
}

/// Executes an ExeScript batch within a given Activity.
#[actix_web::post("/activity/{activity_id}/exec")]
async fn exec(
    db: web::Data<DbExecutor>,
    path: web::Path<PathActivity>,
    query: web::Query<QueryTimeout>,
    body: web::Json<ExeScriptRequest>,
    id: Identity,
) -> impl Responder {
    authorize_activity_initiator(&db, id.identity, &path.activity_id, Role::Requestor).await?;

    let commands: Vec<ExeScriptCommand> =
        serde_json::from_str(&body.text).map_err(|e| Error::BadRequest(format!("{:?}", e)))?;
    let agreement = get_activity_agreement(&db, &path.activity_id, Role::Requestor).await?;
    let batch_id = generate_batch_id();
    let msg = activity::Exec {
        activity_id: path.activity_id.clone(),
        batch_id: batch_id.clone(),
        exe_script: commands,
        timeout: query.timeout,
    };

    ya_net::from(id.identity)
        .to(*agreement.provider_id())
        .service(&activity::exeunit::bus_id(&path.activity_id))
        .send(msg)
        .timeout(timeout_margin(query.timeout)?)
        .await???;

    counter!("activity.requestor.run-exescript", 1);
    Ok::<_, Error>(web::Json(batch_id))
}

/// Queries for ExeScript batch results.
#[actix_web::get("/activity/{activity_id}/exec/{batch_id}")]
async fn get_batch_results(
    db: web::Data<DbExecutor>,
    path: web::Path<PathActivityBatch>,
    query: web::Query<QueryTimeoutCommandIndex>,
    id: Identity,
    request: HttpRequest,
) -> Result<impl Responder> {
    authorize_activity_initiator(&db, id.identity, &path.activity_id, Role::Requestor).await?;
    let agreement = get_activity_agreement(&db, &path.activity_id, Role::Requestor).await?;

    if let Some(value) = request.headers().get(header::ACCEPT) {
        if value.eq(mime::TEXT_EVENT_STREAM.essence_str()) {
            return Ok(Either::Left(stream_results(agreement, path, id)?));
        }
    }
    Ok(Either::Right(
        await_results(agreement, path, query, id).await?,
    ))
}

async fn await_results(
    agreement: Agreement,
    path: web::Path<PathActivityBatch>,
    query: web::Query<QueryTimeoutCommandIndex>,
    id: Identity,
) -> Result<impl Responder> {
    let msg = activity::GetExecBatchResults {
        activity_id: path.activity_id.to_string(),
        batch_id: path.batch_id.to_string(),
        timeout: query.timeout,
        command_index: query.command_index,
    };

    let results = ya_net::from(id.identity)
        .to(*agreement.provider_id())
        .service_transfer(&activity::exeunit::bus_id(&path.activity_id))
        .send(msg)
        .timeout(timeout_margin(query.timeout)?)
        .await???;

    Ok::<_, Error>(web::Json(results))
}

fn stream_results(
    agreement: Agreement,
    path: web::Path<PathActivityBatch>,
    id: Identity,
) -> Result<impl Responder> {
    let msg = activity::StreamExecBatchResults {
        activity_id: path.activity_id.to_string(),
        batch_id: path.batch_id.to_string(),
    };

    let events = ya_net::from(id.identity)
        .to(*agreement.provider_id())
        .service_transfer(&activity::exeunit::bus_id(&path.activity_id))
        .call_streaming(msg)
        .map(|item| match item {
            Ok(result) => result.map_err(Error::from),
            Err(e) => Err(Error::from(e)),
        });

    Ok(HttpResponse::Ok()
        .keep_alive()
        .content_type(mime::TEXT_EVENT_STREAM.essence_str())
        .streaming(event_stream(events, KEEP_ALIVE_INTERVAL)))
}

/// Server-sent events of a batch, with a `:ping` comment every `ping_interval`.
fn event_stream<S, T>(
    events: S,
    ping_interval: Duration,
) -> impl Stream<Item = std::result::Result<Bytes, actix_web::Error>>
where
    S: Stream<Item = Result<T>>,
    T: Serialize,
{
    enum Item<T> {
        Event(Result<T>),
        Ping,
        End,
    }

    let events = events
        .map(Item::Event)
        .chain(stream::once(future::ready(Item::End)));
    let mut interval = tokio::time::interval_at(Instant::now() + ping_interval, ping_interval);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let pings = IntervalStream::new(interval).map(|_| Item::Ping);

    let seq = AtomicU64::new(0);
    stream::select(events, pings)
        .take_while(|item| future::ready(!matches!(item, Item::End)))
        .map(move |item| match item {
            Item::Event(r) => map_event_result(r, seq.fetch_add(1, Ordering::Relaxed)),
            _ => Ok(Bytes::from_static(":ping\n".as_bytes())),
        })
}

fn map_event_result<T: Serialize>(
    result: Result<T>,
    id: u64,
) -> std::result::Result<Bytes, actix_web::Error> {
    let json = serde_json::to_string(&result?).map_err(|e| Error::Service(e.to_string()))?;
    let mut bytes = BytesMut::with_capacity(128);
    bytes.put_slice(b"event: runtime");
    bytes.put_slice(b"\ndata: ");
    bytes.put_slice(json.as_bytes());
    bytes.put_slice(b"\nid: ");
    bytes.put_slice(id.to_string().as_bytes());
    bytes.put_slice(b"\n\n");
    Ok(bytes.freeze())
}

/// Forwards an encrypted ExeUnit call.
#[actix_web::post("/activity/{activity_id}/encrypted")]
async fn encrypted(
    db: web::Data<DbExecutor>,
    path: web::Path<PathActivity>,
    query: web::Query<QueryTimeout>,
    mut body: web::Payload,
    id: Identity,
) -> impl Responder {
    authorize_activity_initiator(&db, id.identity, &path.activity_id, Role::Requestor).await?;

    let mut bytes = web::BytesMut::new();
    while let Some(item) = body.next().await {
        bytes.extend_from_slice(
            &item.map_err(|e| Error::Service(format!("Payload error: {:?}", e)))?,
        );
    }

    let agreement = get_activity_agreement(&db, &path.activity_id, Role::Requestor).await?;
    let msg = activity::sgx::CallEncryptedService {
        activity_id: path.activity_id.clone(),
        sender: id.identity,
        bytes: bytes.to_vec(),
    };

    let result = ya_net::from(id.identity)
        .to(*agreement.provider_id())
        .service(&activity::exeunit::bus_id(&path.activity_id))
        .send(msg)
        .timeout(timeout_duration(query.timeout)?)
        .await???;

    Ok::<_, Error>(web::Bytes::from(result))
}

#[derive(Deserialize)]
struct PathActivityBatch {
    activity_id: String,
    batch_id: String,
}

fn convert_credentials(
    credentials: &ya_core_model::activity::local::Credentials,
) -> Result<Credentials> {
    let cred = match credentials {
        ya_core_model::activity::local::Credentials::Sgx {
            requestor,
            enclave,
            payload_sha3,
            enclave_hash,
            ias_report,
            ias_sig,
        } => Credentials::Sgx(
            SgxCredentials::try_with(
                enclave.clone(),
                requestor.clone(),
                hex::encode(payload_sha3),
                hex::encode(enclave_hash),
                ias_report.clone(),
                ias_sig.clone(),
            )
            .map_err(|e| Error::Service(format!("Unable to convert SGX credentials: {}", e)))?,
        ),
    };
    Ok(cred)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_create_activity() {
        let _v: CreateActivityJson =
            serde_json::from_str("\"88c612ff10c44380ae37d939232bbf60\"").unwrap();
    }

    const PING: Duration = Duration::from_millis(100);

    fn text(item: std::result::Result<Bytes, actix_web::Error>) -> String {
        String::from_utf8(item.unwrap().to_vec()).unwrap()
    }

    /// A command that prints nothing for a while still gets pings.
    #[actix_rt::test]
    async fn pings_are_sent_while_no_event_comes() {
        let events = stream::pending::<Result<u32>>();
        let mut sse = Box::pin(event_stream(events, PING));
        let started = Instant::now();
        for _ in 0..3 {
            let item = tokio::time::timeout(PING * 3, sse.next())
                .await
                .expect("no ping while the event stream is silent")
                .unwrap();
            assert_eq!(text(item), ":ping\n");
        }
        assert!(started.elapsed() < PING * 6);
    }

    /// Pings come between events, and events keep their ids.
    #[actix_rt::test]
    async fn pings_are_interleaved_with_events() {
        let events = stream::once(async { Ok::<_, Error>(1u32) })
            .chain(stream::once(async {
                tokio::time::sleep(PING * 3).await;
                Ok(2u32)
            }))
            .chain(stream::pending());
        let sse = event_stream(events, PING);
        let items: Vec<String> = tokio::time::timeout(PING * 5, sse.take(4).map(text).collect())
            .await
            .expect("events and pings did not arrive");
        assert_eq!(items[0], "event: runtime\ndata: 1\nid: 0\n\n");
        assert!(items[1..].contains(&":ping\n".to_string()), "{:?}", items);
        let second = items.iter().position(|i| i.contains("data: 2")).unwrap();
        assert!(items[second].ends_with("id: 1\n\n"));
        assert!(
            items[1..second].iter().all(|i| i == ":ping\n"),
            "{:?}",
            items
        );
    }

    /// A stream that broke (the connection to the provider was lost) fails
    /// the response body, so the HTTP client does not take it for a command
    /// that finished.
    #[actix_rt::test]
    async fn broken_event_stream_fails_the_response() {
        let events = stream::iter(vec![
            Ok::<_, Error>(1u32),
            Err(Error::Service("connection lost".into())),
        ]);
        let sse = event_stream(events, PING);
        let items: Vec<_> = tokio::time::timeout(PING * 5, sse.collect())
            .await
            .expect("the response did not end");
        assert_eq!(items.len(), 2);
        assert!(items[0].is_ok());
        assert!(items[1].is_err(), "the error was swallowed");
    }

    /// When the event stream ends, so does the response.
    #[actix_rt::test]
    async fn response_ends_with_the_events() {
        let events = stream::iter(vec![Ok::<_, Error>(1u32), Ok(2u32)]);
        let sse = event_stream(events, PING);
        let items: Vec<String> = tokio::time::timeout(PING * 5, sse.map(text).collect())
            .await
            .expect("the response did not end with the events");
        assert_eq!(items.len(), 2, "{:?}", items);
    }
}
