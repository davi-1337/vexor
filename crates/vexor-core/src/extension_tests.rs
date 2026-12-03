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
        "request-smuggler" => include_str!("../assets/extensions/request-smuggler/manifest.json"),
        "race-condition" => include_str!("../assets/extensions/race-condition/manifest.json"),
        "authorization-matrix" => {
            include_str!("../assets/extensions/authorization-matrix/manifest.json")
        }
        _ => panic!("unknown test extension"),
    };
    serde_json::from_str(raw).unwrap()
}

fn source(id: &str) -> &'static str {
    match id {
        "request-smuggler" => include_str!("../assets/extensions/request-smuggler/extension.js"),
        "race-condition" => include_str!("../assets/extensions/race-condition/extension.js"),
        "authorization-matrix" => {
            include_str!("../assets/extensions/authorization-matrix/extension.js")
        }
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

fn pipeline_result(id: &str, statuses: &[u16], bodies: &[&str]) -> Value {
    let exchanges: Vec<_> = statuses
        .iter()
        .enumerate()
        .map(|(index, status)| {
            let body = bodies.get(index).copied().unwrap_or("");
            json!({
                "index": index,
                "target": { "host": "127.0.0.1", "port": 80, "tls": false },
                "request": "POST / HTTP/1.1\r\n\r\n",
                "response": {
                    "status": status,
                    "reason": "OK",
                    "http_version": "HTTP/1.1",
                    "headers": [],
                    "body": body,
                    "body_bytes": body.len(),
                    "body_truncated": false
                },
                "error": null,
                "timed_out": false,
                "elapsed_ms": 5.0,
                "ttfb_ms": 4.0,
                "flow_id": (index + 20) as i64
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
        "mode": "pipeline",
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
fn smuggler_pipeline_confirms_clte_with_a_changed_followup() {
    let mut config = manifest("request-smuggler")["default_config"].clone();
    config["techniques"] = json!(["CL.TE"]);
    config["permutations"] = json!(["vanilla"]);
    config["confirmations"] = json!(1);
    config["pipeline_confirm"] = json!(true);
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
    let control = probed["actions"][0]["id"].as_str().unwrap();
    let break_control = probed["actions"][1]["id"].as_str().unwrap();
    let candidate = probed["actions"][2]["id"].as_str().unwrap();
    let state = on_result(
        "request-smuggler",
        &context,
        &probed["state"],
        single_result(control, Some(200)),
    );
    let state = on_result(
        "request-smuggler",
        &context,
        &state["state"],
        single_result(break_control, Some(200)),
    );
    let confirming = on_result(
        "request-smuggler",
        &context,
        &state["state"],
        single_result(candidate, None),
    );
    let confirm_candidate = confirming["actions"][0]["id"].as_str().unwrap();
    let confirm_control = confirming["actions"][1]["id"].as_str().unwrap();
    let state = on_result(
        "request-smuggler",
        &context,
        &confirming["state"],
        single_result(confirm_candidate, None),
    );
    let poc = on_result(
        "request-smuggler",
        &context,
        &state["state"],
        single_result(confirm_control, Some(200)),
    );
    assert_eq!(poc["actions"].as_array().unwrap().len(), 2);
    assert_eq!(poc["actions"][0]["mode"], "pipeline");
    let attack = poc["actions"][0]["id"].as_str().unwrap();
    let pipeline_control = poc["actions"][1]["id"].as_str().unwrap();
    let state = on_result(
        "request-smuggler",
        &context,
        &poc["state"],
        pipeline_result(attack, &[200, 400], &["", "Unrecognized method GPOST"]),
    );
    let finished = on_result(
        "request-smuggler",
        &context,
        &state["state"],
        pipeline_result(pipeline_control, &[200, 200], &["", "ok"]),
    );
    assert_eq!(finished["findings"].as_array().unwrap().len(), 1);
    assert!(finished["findings"][0]["summary"]
        .as_str()
        .unwrap()
        .contains("same-connection pipeline"));
    assert_eq!(finished["tabs"][0]["title"], "Smuggler matrix");
}

#[test]
fn smuggler_detects_repeated_connection_state_contamination() {
    let mut config = manifest("request-smuggler")["default_config"].clone();
    config["techniques"] = json!([]);
    config["permutations"] = json!([]);
    config["confirmations"] = json!(1);
    config["connection_checks"] = json!(true);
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
    assert_eq!(probed["actions"].as_array().unwrap().len(), 3);
    let control = probed["actions"][0]["id"].as_str().unwrap();
    let attack = probed["actions"][1]["id"].as_str().unwrap();
    let direct = probed["actions"][2]["id"].as_str().unwrap();
    let state = on_result(
        "request-smuggler",
        &context,
        &probed["state"],
        pipeline_result(control, &[200, 200], &["ok", "ok"]),
    );
    let state = on_result(
        "request-smuggler",
        &context,
        &state["state"],
        pipeline_result(attack, &[200, 500], &["ok", "state contaminated"]),
    );
    let finished = on_result(
        "request-smuggler",
        &context,
        &state["state"],
        single_result(direct, Some(200)),
    );
    assert_eq!(finished["findings"].as_array().unwrap().len(), 1);
    assert!(finished["findings"][0]["title"]
        .as_str()
        .unwrap()
        .contains("connection-state"));
}

#[test]
fn smuggler_detects_repeated_h2_content_length_differential() {
    let mut config = manifest("request-smuggler")["default_config"].clone();
    config["techniques"] = json!([]);
    config["permutations"] = json!([]);
    config["confirmations"] = json!(1);
    config["h2_checks"] = json!(true);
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
    assert_eq!(probed["actions"][0]["options"]["http2"], true);
    let control = probed["actions"][0]["id"].as_str().unwrap();
    let candidate = probed["actions"][1]["id"].as_str().unwrap();
    let state = on_result(
        "request-smuggler",
        &context,
        &probed["state"],
        single_result(control, Some(200)),
    );
    let finished = on_result(
        "request-smuggler",
        &context,
        &state["state"],
        single_result(candidate, Some(400)),
    );
    assert_eq!(finished["findings"].as_array().unwrap().len(), 1);
    assert!(finished["findings"][0]["title"]
        .as_str()
        .unwrap()
        .contains("H2.CL"));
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
fn authorization_matrix_reports_repeated_idor() {
    let mut config = manifest("authorization-matrix")["default_config"].clone();
    config["roles"] = json!([{
        "name": "user-b",
        "expected": "denied",
        "headers": {"Cookie": "session=user-b"}
    }]);
    config["variants"] = json!(["42"]);
    config["confirmations"] = json!(2);
    let mut context = extension_context("authorization-matrix", config);
    context["raw_request"] = json!(
        "GET /accounts/{{value}} HTTP/1.1\r\nHost: app.example\r\nCookie: session=admin\r\n\r\n"
    );
    let started = invoke(
        source("authorization-matrix"),
        "start",
        json!({ "context": context }),
    )
    .unwrap();
    assert_eq!(started["actions"][0]["id"], "privileged-baseline");
    let state = on_result(
        "authorization-matrix",
        &context,
        &started["state"],
        pipeline_result("privileged-baseline", &[200], &["private account 42"]),
    );
    assert_eq!(state["actions"][0]["mode"], "single");
    let initial = state["actions"][0]["id"].as_str().unwrap();
    assert!(state["actions"][0]["request"]
        .as_str()
        .unwrap()
        .contains("Cookie: session=user-b"));
    let confirming = on_result(
        "authorization-matrix",
        &context,
        &state["state"],
        pipeline_result(initial, &[200], &["private account 42"]),
    );
    let confirm_one = confirming["actions"][0]["id"].as_str().unwrap();
    let state = on_result(
        "authorization-matrix",
        &context,
        &confirming["state"],
        pipeline_result(confirm_one, &[200], &["private account 42"]),
    );
    let confirm_two = state["actions"][0]["id"].as_str().unwrap();
    let finished = on_result(
        "authorization-matrix",
        &context,
        &state["state"],
        pipeline_result(confirm_two, &[200], &["private account 42"]),
    );
    assert_eq!(finished["findings"].as_array().unwrap().len(), 1);
    assert!(finished["findings"][0]["title"]
        .as_str()
        .unwrap()
        .contains("user-b"));
    assert_eq!(finished["tabs"][0]["title"], "Authorization matrix");
    let rendered = finished["tabs"][0].to_string();
    assert!(rendered.contains("BYPASSED"));
    assert!(
        !rendered.contains("session=user-b"),
        "credentials leaked into tabs"
    );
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
            operations: vec![],
            ..Default::default()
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
            operation: None,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_smuggler_confirms_real_pipeline_desync() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buffer = [0u8; 8192];
                loop {
                    match tokio::time::timeout(Duration::from_millis(80), socket.read(&mut buffer))
                        .await
                    {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(count)) => received.extend_from_slice(&buffer[..count]),
                        Ok(Err(_)) => return,
                    }
                }
                let text = String::from_utf8_lossy(&received).to_string();
                let request_count = text.matches(" HTTP/1.1\r\n").count();
                if request_count >= 2 && text.contains("\r\n\r\nG") {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok\
                              HTTP/1.1 400 Bad Request\r\nContent-Length: 25\r\nConnection: close\r\n\r\nUnrecognized method GPOST",
                        )
                        .await;
                    return;
                }
                if request_count >= 2 {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok\
                              HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    return;
                }
                let body = text
                    .split_once("\r\n\r\n")
                    .map(|(_, body)| body)
                    .unwrap_or("");
                let content_length = text
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(body.len());
                let malformed_chunk = body.contains("1\r\nZ\r\n");
                let leftover_suffix = body.ends_with('X');
                if (malformed_chunk && content_length < body.len())
                    || (leftover_suffix && content_length == body.len())
                {
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    return;
                }
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let (_temp, _paths, engine) = test_engine();
    let job = engine
        .extension_start(ExtensionRunRequest {
            extension_id: "request-smuggler".into(),
            target: Target::new("127.0.0.1", port, false),
            raw_request: "POST /checkout HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nx=y".into(),
            operation: Some("classic".into()),
            config: json!({
                "permutations": ["vanilla"],
                "confirmations": 1,
                "pipeline_confirm": true,
                "stop_on_finding": false,
                "timeout_ms": 500
            }),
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
    assert!(!job.finding_ids.is_empty(), "logs: {:?}", job.logs);
    assert!(job
        .custom_tabs
        .iter()
        .any(|tab| tab.title == "Smuggler matrix"));
    let findings = engine.findings().unwrap();
    assert!(findings.iter().any(|finding| {
        finding.summary.contains("same-connection pipeline")
            || finding.summary.contains("repeatable parser discrepancy")
    }));
    assert_eq!(engine.query_flows("", 50, 0, false).unwrap().1, 0);
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authorization_matrix_runs_real_idor_and_keeps_history_clean() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buffer = [0u8; 4096];
                while !received.windows(4).any(|window| window == b"\r\n\r\n") {
                    let count = socket.read(&mut buffer).await.unwrap();
                    if count == 0 {
                        return;
                    }
                    received.extend_from_slice(&buffer[..count]);
                }
                let text = String::from_utf8_lossy(&received);
                let (status, body) =
                    if text.contains("session=admin") || text.contains("session=user-b") {
                        (200, "PRIVATE_ACCOUNT_42")
                    } else {
                        (401, "denied")
                    };
                let response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            });
        }
    });

    let (_temp, _paths, engine) = test_engine();
    let job = engine
        .extension_start(ExtensionRunRequest {
            extension_id: "authorization-matrix".into(),
            target: Target::new("127.0.0.1", port, false),
            raw_request: "GET /accounts/{{value}} HTTP/1.1\r\nHost: localhost\r\nCookie: session=admin\r\n\r\n".into(),
            operation: Some("horizontal".into()),
            config: json!({
                "roles": [{"name": "user-b", "expected": "denied", "headers": {"Cookie": "session=user-b"}}],
                "variants": ["42"],
                "confirmations": 2,
                "timeout_ms": 2000
            }),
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
    assert_eq!(job.finding_ids.len(), 1, "logs: {:?}", job.logs);
    assert_eq!(job.custom_tabs.len(), 2);
    assert_eq!(job.custom_tabs[0].title, "Authorization matrix");
    assert_eq!(
        engine.extension_flows(20, 0, Some(&job.id)).unwrap().len(),
        4
    );
    assert_eq!(
        engine.query_flows("", 20, 0, false).unwrap().1,
        0,
        "extension requests leaked into HTTP History"
    );
    engine.clear_flows().unwrap();
    assert_eq!(
        engine.extension_flows(20, 0, Some(&job.id)).unwrap().len(),
        4,
        "clearing HTTP History removed extension evidence"
    );
    let findings = engine.findings().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].flow_ids.len(), 4);
    engine.shutdown().await;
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
            operation: None,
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

#[test]
fn store_catalog_uninstall_reinstall_and_enable_toggle() {
    let (_temp, _paths, engine) = test_engine();
    let catalog = engine.extension_store_catalog();
    assert!(catalog.iter().any(|e| e.id == "secret-hunter"));
    assert!(catalog.iter().any(|e| e.id == "jwt-workbench"));
    assert!(catalog.iter().any(|e| e.id == "request-smuggler"));

    // Disable secret-hunter
    let disabled = engine.extension_set_enabled("secret-hunter", false).unwrap();
    assert!(!disabled.enabled);

    // Uninstall secret-hunter (disappears from active list, stays in Store catalog)
    assert!(engine.extension_uninstall("secret-hunter").unwrap());
    assert!(!engine.extension_list().iter().any(|e| e.manifest.id == "secret-hunter"));
    let cat_after = engine.extension_store_catalog();
    let entry = cat_after.iter().find(|e| e.id == "secret-hunter").unwrap();
    assert!(!entry.installed);

    // Re-install from Store catalog
    let reinstalled = engine.extension_install_from_catalog("secret-hunter").unwrap();
    assert!(reinstalled.enabled);
    assert!(engine.extension_list().iter().any(|e| e.manifest.id == "secret-hunter"));
}

#[test]
fn jwt_workbench_extracts_forges_alg_none_and_sends_to_repeater() {
    let (_temp, _paths, engine) = test_engine();
    let sample_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEiLCJyb2xlIjoidXNlciJ9.c2lnbmF0dXJl";
    let flow = crate::model::Flow {
        id: 0,
        uid: "jwt-flow-1".into(),
        ts: crate::model::now(),
        source: crate::model::FlowSource::Proxy,
        request: crate::model::HttpRequest {
            scheme: "https".into(),
            host: "api.example.test".into(),
            port: 443,
            method: "GET".into(),
            path: "/me".into(),
            http_version: "HTTP/1.1".into(),
            headers: vec![
                ("Host".into(), "api.example.test".into()),
                ("Authorization".into(), format!("Bearer {sample_jwt}")),
            ],
            body: Vec::new(),
        },
        response: Some(crate::model::HttpResponse {
            status: 200,
            reason: "OK".into(),
            http_version: "HTTP/1.1".into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: b"{\"ok\":true}".to_vec(),
        }),
        ..Default::default()
    };
    let flow_id = engine.store().insert_flow(&flow).unwrap();
    let before_tabs = engine.repeater_tabs().len();

    engine
        .extension_context_menu("jwt-workbench", "extract-jwt", flow_id)
        .unwrap();
    let ui = engine
        .extension_render_ui("jwt-workbench", "main")
        .expect("jwt-workbench renders native UI");
    assert_eq!(ui.title, "JWT Workbench");
    assert!(ui.error.is_none());

    engine
        .extension_ui_action("jwt-workbench", "main", "attack-alg-none", json!({}))
        .unwrap();
    let storage = engine.extension_storage_get("jwt-workbench");
    let forged = storage["token"].as_str().unwrap();
    assert!(forged.ends_with('.'));

    engine
        .extension_ui_action("jwt-workbench", "main", "send-repeater", json!({}))
        .unwrap();
    let rep = engine.repeater_tabs();
    assert_eq!(rep.len(), before_tabs + 1);
    assert!(rep.last().unwrap().request_raw.contains(forged));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_hunter_tags_flow_and_installs_remote_extension_over_http() {
    let (_temp, _paths, engine) = test_engine();
    let flow = crate::model::Flow {
        id: 0,
        uid: "secret-flow-1".into(),
        ts: crate::model::now(),
        source: crate::model::FlowSource::Proxy,
        request: crate::model::HttpRequest {
            scheme: "https".into(),
            host: "app.example.test".into(),
            port: 443,
            method: "GET".into(),
            path: "/config.js".into(),
            http_version: "HTTP/1.1".into(),
            headers: vec![("Host".into(), "app.example.test".into())],
            body: Vec::new(),
        },
        response: Some(crate::model::HttpResponse {
            status: 200,
            reason: "OK".into(),
            http_version: "HTTP/1.1".into(),
            headers: vec![("Content-Type".into(), "application/javascript".into())],
            body: b"const key = 'AKIAIOSFODNN7EXAMPLE';".to_vec(),
        }),
        ..Default::default()
    };
    let flow_id = engine.store().insert_flow(&flow).unwrap();
    engine
        .extension_context_menu("secret-hunter", "scan-flow", flow_id)
        .unwrap();
    let updated = engine.get_flow(flow_id).unwrap().unwrap();
    assert!(updated.tags.iter().any(|t| t == "secret-hit"));
    assert_eq!(updated.highlight.as_deref(), Some("red"));
    let info = engine
        .extension_list()
        .into_iter()
        .find(|e| e.manifest.id == "secret-hunter")
        .unwrap();
    assert_eq!(info.badge.as_ref().map(|b| b.text.as_str()), Some("1"));

    // Serve a remote extension over local HTTP and install it via URL
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.contains("/manifest.json") {
                r#"{"id":"remote-demo","name":"Remote Demo","version":"1.0.0","description":"Fetched from URL","entry":"extension.js","ui":{"tab":{"id":"main","title":"Remote","icon":"globe"}}}"#
            } else {
                r#"globalThis.VexorExtension = { renderUi() { return { title: "Remote Tool", blocks: [{ type: "text", text: "Hello from remote!" }] }; } };"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });
    let installed = engine
        .extension_install_from_url(&format!("http://127.0.0.1:{port}/ext/"))
        .await
        .unwrap();
    assert_eq!(installed.manifest.id, "remote-demo");
    assert!(installed.capabilities.custom_ui);
    let ui = engine.extension_render_ui("remote-demo", "main").unwrap();
    assert_eq!(ui.title, "Remote Tool");
    server.abort();
}
