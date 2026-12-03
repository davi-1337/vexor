use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::config::Paths;
use crate::extension::{ExtensionJobState, ExtensionRunRequest};
use crate::extension_runtime::invoke;
use crate::http_raw::Target;
use crate::VexorEngine;

fn manifest(id: &str) -> Value {
    let raw = match id {
        "request-smuggler" => include_str!("../../../extensions/request-smuggler/manifest.json"),
        "race-condition" => include_str!("../../../extensions/race-condition/manifest.json"),
        _ => panic!("unknown test extension"),
    };
    serde_json::from_str(raw).unwrap()
}

fn source(id: &str) -> &'static str {
    match id {
        "request-smuggler" => include_str!("../../../extensions/request-smuggler/extension.js"),
        "race-condition" => include_str!("../../../extensions/race-condition/extension.js"),
        _ => panic!("unknown test extension"),
    }
}

fn extension_context(id: &str, config: Value) -> Value {
    json!({
        "job_id": "test-job",
        "extension_id": id,
        "target": { "host": "127.0.0.1", "port": 80, "tls": false },
        "raw_request": "POST /redeem HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nx=y",
        "config": config,
    })
}

fn single_result(id: &str, status: Option<u16>) -> Value {
    let timed_out = status.is_none();
    json!({
        "action_id": id,
        "label": id,
        "mode": "single",
        "elapsed_ms": 5.0,
        "error": null,
        "exchanges": [{
            "index": 0,
            "target": { "host": "127.0.0.1", "port": 80, "tls": false },
            "request": "POST / HTTP/1.1\r\n\r\n",
            "response": status.map(|status| json!({
                "status": status,
                "reason": "OK",
                "http_version": "HTTP/1.1",
                "headers": [],
                "body": "ok",
                "body_bytes": 2,
                "body_truncated": false
            })),
            "error": if timed_out { Some("timed out after 4000 ms") } else { None },
            "timed_out": timed_out,
            "elapsed_ms": 5.0,
            "ttfb_ms": Some(4.0),
            "flow_id": Some(1)
        }],
        "flow_ids": [1]
    })
}

fn race_result(id: &str, statuses: &[u16]) -> Value {
    let exchanges: Vec<_> = statuses
        .iter()
        .enumerate()
        .map(|(index, status)| {
            json!({
                "index": index,
                "target": { "host": "127.0.0.1", "port": 80, "tls": false },
                "request": "POST / HTTP/1.1\r\n\r\n",
                "response": {
                    "status": status,
                    "reason": "OK",
                    "http_version": "HTTP/1.1",
                    "headers": [],
                    "body": "ok",
                    "body_bytes": 2,
                    "body_truncated": false
                },
                "error": null,
                "timed_out": false,
                "elapsed_ms": 5.0,
                "ttfb_ms": 4.0,
                "flow_id": (index + 2) as i64
            })
        })
        .collect();
    let flow_ids: Vec<_> = exchanges
        .iter()
        .map(|exchange| exchange["flow_id"].clone())
        .collect();
    json!({
        "action_id": id,
        "label": id,
        "mode": "race",
        "elapsed_ms": 5.0,
        "error": null,
        "exchanges": exchanges,
        "flow_ids": flow_ids
    })
}

fn on_result(id: &str, context: &Value, state: &Value, result: Value) -> Value {
    invoke(
        source(id),
        "onResult",
        json!({ "context": context, "state": state, "result": result }),
    )
    .unwrap()
}

#[test]
fn smuggler_clte_requires_controls_and_confirmation() {
    let mut config = manifest("request-smuggler")["default_config"].clone();
    config["techniques"] = json!(["CL.TE"]);
    config["permutations"] = json!(["vanilla"]);
    config["confirmations"] = json!(1);
    let context = extension_context("request-smuggler", config);
    let started = invoke(
        source("request-smuggler"),
        "start",
        json!({ "context": context }),
    )
    .unwrap();
    assert!(started["actions"][0]["request"]
        .as_str()
        .unwrap()
        .contains("Transfer-Encoding: chunked"));

    let probed = on_result(
        "request-smuggler",
        &context,
        &started["state"],
        single_result("baseline", Some(200)),
    );
    assert_eq!(probed["actions"].as_array().unwrap().len(), 3);
    let control = probed["actions"][0].clone();
    let break_control = probed["actions"][1].clone();
    let candidate = probed["actions"][2].clone();
    assert!(candidate["request"]
        .as_str()
        .unwrap()
        .contains("Content-Length: 13\r\n"));

    let state = on_result(
        "request-smuggler",
        &context,
        &probed["state"],
        single_result(control["id"].as_str().unwrap(), Some(200)),
    );
    let state = on_result(
        "request-smuggler",
        &context,
        &state["state"],
        single_result(break_control["id"].as_str().unwrap(), Some(200)),
    );
    let confirming = on_result(
        "request-smuggler",
        &context,
        &state["state"],
        single_result(candidate["id"].as_str().unwrap(), None),
    );
    assert_eq!(confirming["actions"].as_array().unwrap().len(), 2);
    let confirm_candidate = confirming["actions"][0]["id"].as_str().unwrap();
    let confirm_control = confirming["actions"][1]["id"].as_str().unwrap();
    let state = on_result(
        "request-smuggler",
        &context,
        &confirming["state"],
        single_result(confirm_candidate, None),
    );
    let finished = on_result(
        "request-smuggler",
        &context,
        &state["state"],
        single_result(confirm_control, Some(200)),
    );
    assert_eq!(finished["findings"].as_array().unwrap().len(), 1);
    assert!(finished["findings"][0]["title"]
        .as_str()
        .unwrap()
        .contains("CL.TE"));
    assert!(!finished["findings"][0]["flow_ids"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn smuggler_tecl_uses_reference_length_mutation() {
    let mut config = manifest("request-smuggler")["default_config"].clone();
    config["techniques"] = json!(["TE.CL"]);
    config["permutations"] = json!(["vanilla"]);
    config["confirmations"] = json!(1);
    let context = extension_context("request-smuggler", config);
    let started = invoke(
        source("request-smuggler"),
        "start",
        json!({ "context": context }),
    )
    .unwrap();
    let probed = on_result(
        "request-smuggler",
        &context,
        &started["state"],
        single_result("baseline", Some(200)),
    );
    assert_eq!(probed["actions"].as_array().unwrap().len(), 2);
    let candidate = probed["actions"][1]["request"].as_str().unwrap();
    assert!(candidate.contains("Content-Length: 14\r\n"));
    assert!(candidate.ends_with("0\r\n\r\nX"));
}

#[test]
fn race_and_toctou_require_repeated_differentials() {
    let mut config = manifest("race-condition")["default_config"].clone();
    config["concurrency"] = json!(2);
    config["confirmations"] = json!(1);
    let context = extension_context("race-condition", config);
    let started = invoke(
        source("race-condition"),
        "start",
        json!({ "context": context }),
    )
    .unwrap();
    let racing = on_result(
        "race-condition",
        &context,
        &started["state"],
        single_result("baseline", Some(200)),
    );
    assert_eq!(
        racing["actions"][0]["requests"].as_array().unwrap().len(),
        2
    );
    let confirmed = on_result(
        "race-condition",
        &context,
        &racing["state"],
        race_result("race-0", &[200, 200]),
    );
    assert_eq!(confirmed["actions"].as_array().unwrap().len(), 1);
    let finished = on_result(
        "race-condition",
        &context,
        &confirmed["state"],
        race_result("race-1", &[200, 200]),
    );
    assert_eq!(finished["findings"].as_array().unwrap().len(), 1);
    assert!(finished["findings"][0]["title"]
        .as_str()
        .unwrap()
        .contains("single-use"));

    let unconfirmed = on_result(
        "race-condition",
        &context,
        &racing["state"],
        race_result("race-0", &[200, 200]),
    );
    let rejected = on_result(
        "race-condition",
        &context,
        &unconfirmed["state"],
        race_result("race-1", &[200, 500]),
    );
    assert!(rejected
        .get("findings")
        .and_then(Value::as_array)
        .map_or(true, |findings| findings.is_empty()));

    let mut toctou_config = manifest("race-condition")["default_config"].clone();
    toctou_config["concurrency"] = json!(2);
    toctou_config["confirmations"] = json!(1);
    toctou_config["mode"] = json!("toctou");
    toctou_config["variants"] = json!(["alpha", "beta"]);
    let mut toctou_context = extension_context("race-condition", toctou_config);
    toctou_context["raw_request"] = json!("POST /update HTTP/1.1\r\nHost: localhost\r\nContent-Length: 18\r\n\r\n{\"value\":\"{{value}}\"}");
    let started = invoke(
        source("race-condition"),
        "start",
        json!({ "context": toctou_context }),
    )
    .unwrap();
    let racing = on_result(
        "race-condition",
        &toctou_context,
        &started["state"],
        single_result("baseline", Some(200)),
    );
    let requests = racing["actions"][0]["requests"].as_array().unwrap();
    assert!(requests[0].as_str().unwrap().contains("alpha"));
    assert!(requests[1].as_str().unwrap().contains("beta"));
    let confirmed = on_result(
        "race-condition",
        &toctou_context,
        &racing["state"],
        race_result("race-0", &[200, 200]),
    );
    let finished = on_result(
        "race-condition",
        &toctou_context,
        &confirmed["state"],
        race_result("race-1", &[200, 200]),
    );
    assert!(finished["findings"][0]["title"]
        .as_str()
        .unwrap()
        .contains("TOCTOU"));
}

#[test]
fn custom_extension_validates_saves_and_deletes() {
    let (_temp, _paths, engine) = test_engine();
    let id = format!("custom-test-{}", uuid::Uuid::new_v4().simple());
    let directory = std::env::current_dir()
        .unwrap()
        .join("extensions")
        .join(&id);
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.0.join("extension.js"));
            let _ = std::fs::remove_file(self.0.join("manifest.json"));
            let _ = std::fs::remove_dir(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let request = crate::extension::ExtensionSaveRequest {
        manifest: crate::extension::ExtensionManifest {
            id: id.clone(),
            name: "Custom Test".into(),
            version: "1.2.3".into(),
            description: "Custom extension test".into(),
            entry: "extension.js".into(),
            author: "Test".into(),
            default_config: json!({"mode": "custom"}),
            config_schema: json!({"type": "object", "properties": {}}),
        },
        source: "globalThis.VexorExtension = { start() { return { state: {}, actions: [] }; }, onResult({ state }) { return { state, actions: [] }; } };".into(),
    };
    engine.extension_validate(request.clone()).unwrap();
    let invalid = crate::extension::ExtensionSaveRequest {
        source: "globalThis.VexorExtension = { start() {} };".into(),
        ..request.clone()
    };
    assert!(engine.extension_validate(invalid).is_err());
    let saved = engine.extension_save(request).unwrap();
    assert_eq!(saved.manifest.id, id);
    assert!(!saved.builtin);
    assert!(directory.join("extension.js").is_file());
    assert!(engine.extension_document(&id).is_some());
    assert!(engine.extension_delete(&id).unwrap());
    assert!(engine.extension_document(&id).is_none());
}

fn test_engine() -> (tempfile::TempDir, Paths, std::sync::Arc<VexorEngine>) {
    let temp = tempfile::tempdir().unwrap();
    let paths = Paths::resolve(Some(temp.path().to_path_buf()), Some("extension-test"));
    let engine = VexorEngine::open(paths.clone()).unwrap();
    (temp, paths, engine)
}

async fn wait_for_job(engine: &VexorEngine, id: &str) -> crate::extension::ExtensionJobSnapshot {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let job = engine.extension_job(id).expect("job exists");
        if job.state != ExtensionJobState::Running {
            return job;
        }
        assert!(
            Instant::now() < deadline,
            "extension job did not finish: {job:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn race_job_sends_real_requests_and_persists_finding() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..5 {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buffer = [0u8; 2048];
                while !received.ends_with(b"x=y") {
                    let count = socket.read(&mut buffer).await.unwrap();
                    if count == 0 {
                        return;
                    }
                    received.extend_from_slice(&buffer[..count]);
                }
                socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await
                    .unwrap();
            });
        }
    });

    let (_temp, paths, engine) = test_engine();
    let job = engine
        .extension_start(ExtensionRunRequest {
            extension_id: "race-condition".into(),
            target: Target::new("127.0.0.1", port, false),
            raw_request: "POST /redeem HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nx=y".into(),
            config: json!({ "concurrency": 2, "confirmations": 1, "timeout_ms": 2000 }),
        })
        .unwrap();
    let job = wait_for_job(&engine, &job.id).await;
    server.abort();
    assert_eq!(
        job.state,
        ExtensionJobState::Completed,
        "job error: {:?}",
        job.error
    );
    assert_eq!(job.results.len(), 3, "baseline plus two race rounds");
    assert_eq!(job.finding_ids.len(), 1, "job logs: {:?}", job.logs);
    let findings = engine.findings().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].flow_ids.len(), 5);
    engine.shutdown().await;
    drop(engine);

    let reopened = VexorEngine::open(paths).unwrap();
    assert_eq!(reopened.findings().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_interrupts_in_flight_request() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let _ = accepted_tx.send(socket);
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let (_temp, _paths, engine) = test_engine();
    let job = engine
        .extension_start(ExtensionRunRequest {
            extension_id: "request-smuggler".into(),
            target: Target::new("127.0.0.1", port, false),
            raw_request: "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nx=y"
                .into(),
            config: json!({ "timeout_ms": 30000 }),
        })
        .unwrap();
    let socket = tokio::time::timeout(Duration::from_secs(2), accepted_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(engine.extension_cancel(&job.id));
    let job = wait_for_job(&engine, &job.id).await;
    assert_eq!(job.state, ExtensionJobState::Cancelled);
    drop(socket);
    server.abort();
    engine.extensions.shutdown().await;
}
