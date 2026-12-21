//! The ExeUnit with its own endpoint, started by the provider's real
//! activity service: the requestor's `Create` (with the record of its
//! endpoint, for the ExeUnit's NAT opening) gets the endpoint's offer, and
//! a requestor (a plain golem-p2p endpoint, no yagna) dials it from the
//! offer's record alone and sends its calls there, where the ExeUnit
//! answers them.

use std::time::{Duration, SystemTime};

use test_context::test_context;

use ya_client_model::activity::{ExeScriptCommand, ExeScriptCommandResult, ExeScriptCommandState};
use ya_client_model::market::agreement::State as AgreementState;
use ya_client_model::market::Agreement;
use ya_client_model::NodeId;
use ya_core_model::activity::{self, RpcMessageError};
use ya_core_model::{identity, market};
use ya_data_channel::golem_p2p::{Endpoint, Identities, InMemorySigner, VerifiedRecord};
use ya_data_channel::gsb;
use ya_data_channel::voucher::SignedVoucher;
use ya_framework_basic::async_drop::DroppableTestContext;
use ya_framework_basic::log::enable_logs;
use ya_framework_basic::temp_dir;
use ya_framework_basic::test_dirs::cargo_binary;
use ya_mock_runtime::testing::{create_exe_unit, exe_unit_config};
use ya_persistence::executor::DbExecutor;
use ya_sb_proto::codec::GsbMessage;
use ya_service_bus::{serialization, typed as bus, ResponseChunk, RpcEndpoint};

struct ActivityContext {
    db: DbExecutor,
    tracker: ya_activity::TrackerRef,
}

impl ya_service_api_interfaces::Provider<ya_activity::service::Activity, DbExecutor>
    for ActivityContext
{
    fn component(&self) -> DbExecutor {
        self.db.clone()
    }
}

impl ya_service_api_interfaces::Provider<ya_activity::service::Activity, ya_activity::TrackerRef>
    for ActivityContext
{
    fn component(&self) -> ya_activity::TrackerRef {
        self.tracker.clone()
    }
}

fn to_node(id: ya_data_channel::NodeId) -> NodeId {
    NodeId::from(*id.as_bytes())
}

/// The agreement of the test resources, between `provider` and
/// `requestor`.
fn agreement(provider: NodeId, requestor: NodeId) -> serde_json::Value {
    let path = ya_framework_basic::resource!("agreement.json");
    let mut agreement: serde_json::Value =
        serde_json::from_reader(std::fs::File::open(path).unwrap()).unwrap();
    agreement["demand"]["requestorId"] = serde_json::json!(requestor);
    agreement["offer"]["providerId"] = serde_json::json!(provider);
    agreement
}

/// The agreement as the provider's market gives it.
fn market_agreement(agreement_id: &str, provider: NodeId, requestor: NodeId) -> Agreement {
    serde_json::from_value(serde_json::json!({
        "agreementId": agreement_id,
        "demand": {
            "properties": {},
            "constraints": "",
            "demandId": "d",
            "requestorId": requestor,
            "expiration": "2026-01-01T00:00:00Z",
            "timestamp": "2026-01-01T00:00:00Z"
        },
        "offer": {
            "properties": {},
            "constraints": "",
            "offerId": "o",
            "providerId": provider,
            "expiration": "2026-01-01T00:00:00Z",
            "timestamp": "2026-01-01T00:00:00Z"
        },
        "validTo": "2026-01-01T00:00:00Z",
        "state": AgreementState::Approved,
        "timestamp": "2026-01-01T00:00:00Z"
    }))
    .unwrap()
}

/// One call of the requestor on the ExeUnit's endpoint `e`, as the
/// requestor's yagna sends it; returns the body of its only reply.
async fn call<T: serde::Serialize>(
    ep: &Endpoint,
    e: ya_data_channel::NodeId,
    address: String,
    msg: &T,
) -> Vec<u8> {
    let body = serialization::to_vec(msg).unwrap();
    let (mut send, mut recv) = ep.open_bi(e).await.unwrap();
    let frame = gsb::encode_request(ep.node_id(), address, "1".into(), body, false).unwrap();
    send.write_all(&frame).await.unwrap();
    send.finish().unwrap();
    let buf = recv.read_to_end(1 << 20).await.unwrap();
    match gsb::decode_message(&buf) {
        Ok(Some(GsbMessage::CallReply(reply))) => match gsb::reply_item(reply) {
            (Ok(ResponseChunk::Full(body)), true) => body,
            (Ok(_), _) => panic!("not one full reply"),
            (Err(e), _) => panic!("{}", e),
        },
        _ => panic!("no reply"),
    }
}

#[cfg_attr(not(feature = "system-test"), ignore)]
#[test_context(DroppableTestContext)]
#[serial_test::serial]
async fn test_exe_unit_endpoint(ctx: &mut DroppableTestContext) -> anyhow::Result<()> {
    enable_logs(false);
    let dir = temp_dir!("exe-unit-endpoint")?;
    let temp_dir = dir.path();

    // The requestor `r` (also its golem-p2p endpoint) and the provider `p`,
    // whose identity service signs here.
    let signer = InMemorySigner::new();
    let r_p2p = signer.generate();
    let p_p2p = signer.generate();
    let (r, p) = (to_node(r_p2p), to_node(p_p2p));
    let agreement_json = agreement(p, r);
    let agreement_path = temp_dir.join("agreement.json");
    std::fs::write(&agreement_path, agreement_json.to_string())?;
    let agreement_id = agreement_json["agreementId"].as_str().unwrap().to_string();
    let approved = market_agreement(&agreement_id, p, r);
    let _ = bus::bind(market::local::BUS_ID, move |_: market::GetAgreement| {
        let agreement = approved.clone();
        async move { Ok(agreement) }
    });
    let key = signer.clone();
    let _ = bus::bind(identity::BUS_ID, move |msg: identity::Sign| {
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&msg.payload);
        let id = ya_data_channel::NodeId::from_bytes(msg.node_id.into_array());
        let signature = key.sign_blocking(id, &digest).unwrap();
        async move { Ok(signature.as_bytes().to_vec()) }
    });

    // The provider's yagna: its net's answer (no relay, all addresses: one
    // machine) and the activity service.
    ya_net::exeunit_endpoint::bind(&ya_net::exeunit_endpoint::Settings {
        exeunit_endpoint_addresses: ya_net::exeunit_endpoint::Addresses::All,
        ..Default::default()
    });
    let db = DbExecutor::in_memory("exe-unit-endpoint")?;
    let mut tracker = ya_activity::TrackerRef::create();
    let (_, mut events) = tracker.subscribe().await?;
    ya_activity::service::Activity::gsb(&ActivityContext { db, tracker }).await?;

    // The requestor creates the activity, with the record of its endpoint;
    // the provider starts the ExeUnit for it.
    let requestor = Endpoint::builder(signer.clone(), Identities::new(r_p2p))
        .bind()
        .await?;
    let create = tokio::task::spawn_local(bus::service(activity::BUS_ID).send_as(
        r,
        activity::Create {
            provider_id: p,
            agreement_id: agreement_id.clone(),
            timeout: Some(60.0),
            requestor_pub_key: None,
            requestor_record: requestor.local_record().to_bytes().to_vec(),
        },
    ));
    let activity_id = loop {
        let event = serde_json::to_value(events.recv().await?)?;
        if let Some(id) = event["activities"][0]["id"].as_str() {
            break id.to_string();
        }
    };
    let mut config = exe_unit_config(temp_dir, &agreement_path, cargo_binary("ya-mock-runtime")?);
    config.service_id = Some(activity_id.clone());
    config.report_url = Some(activity::local::BUS_ID.into());
    let exe = create_exe_unit(config, ctx).await?;

    let created = create.await?.unwrap().unwrap();
    assert_eq!(created.activity_id(), activity_id);
    let offer = created
        .endpoint()
        .expect("an endpoint in the Create answer");
    let voucher = SignedVoucher::verify(&offer.voucher, SystemTime::now()).unwrap();
    assert_eq!(
        (voucher.principal(), voucher.counterparty()),
        (p_p2p, r_p2p)
    );
    let record = VerifiedRecord::verify(&offer.record).unwrap();
    let e = voucher.subject();
    assert_eq!(record.identities(), [e]);

    // The requestor dials from the record and calls the ExeUnit.
    requestor.record_store().insert(&record);
    let exeunit = |method: &str| format!("/net/{p}/exeunit/{activity_id}/{method}");
    let running = call(
        &requestor,
        e,
        exeunit("GetRunningCommand"),
        &activity::GetRunningCommand {
            activity_id: activity_id.clone(),
            timeout: None,
        },
    )
    .await;
    let running: Result<Vec<ExeScriptCommandState>, RpcMessageError> =
        serialization::from_slice(&running)?;
    // The ExeUnit's answer: nothing runs yet.
    match running {
        Err(RpcMessageError::NotFound(e)) => assert!(e.contains(&activity_id), "{}", e),
        other => panic!("{:?}", other),
    }
    // The ExeUnit's own checks apply: another activity is refused.
    let refused = call(
        &requestor,
        e,
        exeunit("GetRunningCommand"),
        &activity::GetRunningCommand {
            activity_id: "another".into(),
            timeout: None,
        },
    )
    .await;
    let refused: Result<Vec<ExeScriptCommandState>, RpcMessageError> =
        serialization::from_slice(&refused)?;
    match refused {
        Err(e) => assert!(e.to_string().contains("Invalid activity id"), "{}", e),
        other => panic!("{:?}", other),
    }

    // The current offer, from the provider.
    let current = bus::service(activity::BUS_ID)
        .send_as(
            r,
            activity::GetEndpoint {
                activity_id: activity_id.clone(),
            },
        )
        .await??
        .expect("a current offer");
    assert_eq!(current.record, offer.record);

    // A batch, run and followed on the endpoint.
    let batch = call(
        &requestor,
        e,
        exeunit("Exec"),
        &activity::Exec {
            activity_id: activity_id.clone(),
            batch_id: "batch".into(),
            exe_script: vec![ExeScriptCommand::Terminate {}],
            timeout: None,
        },
    )
    .await;
    let batch: Result<String, RpcMessageError> = serialization::from_slice(&batch)?;
    assert_eq!(batch.unwrap(), "batch");
    let results = async {
        loop {
            let results = call(
                &requestor,
                e,
                exeunit("GetExecBatchResults"),
                &activity::GetExecBatchResults {
                    activity_id: activity_id.clone(),
                    batch_id: "batch".into(),
                    timeout: Some(1.0),
                    command_index: None,
                },
            )
            .await;
            let results: Result<Vec<ExeScriptCommandResult>, RpcMessageError> =
                serialization::from_slice(&results).unwrap();
            match results.unwrap().last() {
                Some(last) if last.is_batch_finished => return last.clone(),
                _ => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        }
    };
    let last = tokio::time::timeout(Duration::from_secs(30), results).await?;
    assert_eq!(last.index, 0);

    // Ended: no offer any more.
    exe.shutdown().await?;
    let after = bus::service(activity::BUS_ID)
        .send_as(
            r,
            activity::GetEndpoint {
                activity_id: activity_id.clone(),
            },
        )
        .await??;
    assert_eq!(after, None);
    requestor.close().await;
    Ok(())
}
