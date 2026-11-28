//! End-to-end integration test exercising the full Vexor stack:
//! real `mitmdump` + `vexor_addon.py`, `VexorEngine`, REST API (`VexorClient`),
//! VQL search, AI reports, Live Intercept/Edit/Forward, Repeater, Intruder,
//! Smart Decoder, and Managed Headless Chrome with shared input and custom `data_dir`.

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::Query;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use vexor_core::browser::manager::find_browser;
use vexor_core::config::Paths;
use vexor_core::mitm::find_mitmdump;
use vexor_core::VexorEngine;
use vexor_server::client::{urlencoded, VexorClient};
use vexor_server::start_api_server;

#[derive(Deserialize)]
struct ItemQ {
    #[serde(default)]
    id: String,
}

async fn start_dummy_target() -> SocketAddr {
    let app = Router::new()
        .route(
            "/app",
            get(|| async {
                (
                    StatusCode::OK,
                    [
                        ("content-type", "text/html; charset=utf-8"),
                        ("access-control-allow-origin", "*"),
                        ("access-control-allow-credentials", "true"),
                        ("set-cookie", "session_id=abc123xyz"),
                    ],
                    "<html><head><title>Vexor Target</title></head><body><button id=\"act\">Click Me</button></body></html>",
                )
            }),
        )
        .route(
            "/api/echo",
            post(|headers: HeaderMap, body: String| async move {
                let edited = headers
                    .get("x-edited-by")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                Json(json!({ "edited_by": edited, "body": body })).into_response()
            }),
        )
        .route(
            "/items",
            get(|Query(q): Query<ItemQ>| async move {
                Json(json!({ "item": q.id, "marker": if q.id == "20" { "FOUND_SPECIAL" } else { "normal" } }))
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn full_stack_e2e() {
    let target_addr = start_dummy_target().await;
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::new(Some(tmp.path().to_path_buf()), "e2e");
    let engine = VexorEngine::open(paths.clone()).unwrap();

    let proxy_port = free_port();
    {
        let mut s = engine.settings();
        s.proxy_host = "127.0.0.1".into();
        s.proxy_port = proxy_port;
        engine.update_settings(s).unwrap();
    }

    let mut api = start_api_server(engine.clone(), None).await.unwrap();
    let client = VexorClient::from_api_file(&paths.api_file()).unwrap();
    assert!(client.is_alive().await);

    // 1. Decoder & Comparer via API
    let dec = client
        .post("/api/v1/decode", &json!({ "transform": "smart", "input": "JTNDaDElM0V2ZXhvciUzQy9oMSUzRQ==" }))
        .await
        .unwrap();
    assert_eq!(dec["output"], "<h1>vexor</h1>");

    let cmp = client
        .post("/api/v1/compare", &json!({ "left": "a\nb\n", "right": "a\nc\n" }))
        .await
        .unwrap();
    assert_eq!(cmp["added"], 1);
    assert_eq!(cmp["removed"], 1);

    // 2. Repeater & Intruder against local target
    let rep = client
        .post(
            "/api/v1/repeater/send",
            &json!({
                "target": { "host": "127.0.0.1", "port": target_addr.port(), "tls": false },
                "raw_request": format!("GET /items?id=99 HTTP/1.1\r\nHost: {target_addr}\r\n\r\n")
            }),
        )
        .await
        .unwrap();
    assert_eq!(rep["entry"]["response"]["status"], 200);

    let job = client
        .post(
            "/api/v1/intruder/start",
            &json!({
                "name": "ID Sweep",
                "target": { "host": "127.0.0.1", "port": target_addr.port(), "tls": false },
                "template": format!("GET /items?id=§1§ HTTP/1.1\r\nHost: {target_addr}\r\n\r\n"),
                "attack_type": "sniper",
                "payload_sets": [["10", "20", "30"]],
                "concurrency": 3,
                "grep": "FOUND_SPECIAL"
            }),
        )
        .await
        .unwrap();
    let job_id = job["job"]["id"].as_str().unwrap().to_string();

    for _ in 0..40 {
        let st = client.get(&format!("/api/v1/intruder/jobs/{job_id}")).await.unwrap();
        if st["status"]["running"] == false {
            let results = st["results"].as_array().unwrap();
            assert_eq!(results.len(), 3);
            assert!(results.iter().any(|r| r["grep_match"] == true));
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 3. Ad-hoc Logger vs persistent Repeater, plus AI report CRUD
    let ad_hoc = client
        .post(
            "/api/v1/http/send",
            &json!({
                "target": { "host": "127.0.0.1", "port": target_addr.port(), "tls": false },
                "raw_request": format!("GET /items?id=logger HTTP/1.1\r\nHost: {target_addr}\r\n\r\n")
            }),
        )
        .await
        .unwrap();
    assert_eq!(ad_hoc["entry"]["response"]["status"], 200);
    let logger_flow_id = ad_hoc["entry"]["flow_id"].as_i64().expect("Logger send records a flow");

    let logger_flows = client
        .get(&format!(
            "/api/v1/flows?q={}",
            urlencoded(&format!("source:logger id:{logger_flow_id}"))
        ))
        .await
        .unwrap();
    assert_eq!(logger_flows["total"], 1);

    let saved_tab = client
        .post(
            "/api/v1/repeater/tabs",
            &json!({ "name": "E2E important request", "from_flow": logger_flow_id }),
        )
        .await
        .unwrap();
    let tab_id = saved_tab["tab"]["id"].as_str().unwrap().to_string();
    let saved_send = client
        .post(
            "/api/v1/repeater/send",
            &json!({
                "tab_id": tab_id,
                "target": { "host": "127.0.0.1", "port": target_addr.port(), "tls": false },
                "raw_request": saved_tab["tab"]["request_raw"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(saved_send["entry"]["response"]["status"], 200);

    let report = client
        .post(
            "/api/v1/findings",
            &json!({
                "severity": "high",
                "title": "E2E verified report",
                "host": "127.0.0.1",
                "path": "/items",
                "summary": "The endpoint was verified through a captured Logger request.",
                "steps_to_reproduce": "1. Send the attached flow.\n2. Observe the response.",
                "impact": "A reproducible authorization issue would expose another record.",
                "flow_ids": [logger_flow_id]
            }),
        )
        .await
        .unwrap();
    assert!(report["markdown"].as_str().unwrap().contains("## Summary"));
    let finding_id = report["finding"]["id"].as_i64().unwrap();
    let updated_report = client
        .put(
            &format!("/api/v1/findings/{finding_id}"),
            &json!({
                "severity": "critical",
                "title": "E2E verified report",
                "host": "127.0.0.1",
                "path": "/items",
                "summary": "Verified summary.",
                "steps_to_reproduce": "1. Replay both attached flows.",
                "impact": "Verified impact.",
                "flow_ids": [logger_flow_id]
            }),
        )
        .await
        .unwrap();
    assert_eq!(updated_report["finding"]["severity"], "critical");
    assert_eq!(updated_report["finding"]["flow_ids"][0], logger_flow_id);
    client.delete(&format!("/api/v1/findings/{finding_id}")).await.unwrap();
    let reports_after_delete = client.get("/api/v1/findings").await.unwrap();
    assert!(reports_after_delete["findings"].as_array().unwrap().is_empty());

    // 4. Real mitmdump Proxy + VQL + Intercept + Headless Browser
    if find_mitmdump().is_some() {
        engine.start_proxy().await.unwrap();

        let proxied_http = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{proxy_port}")).unwrap())
            .build()
            .unwrap();

        // Wait until mitmdump port accepts traffic
        let mut resp_ok = false;
        for _ in 0..40 {
            if let Ok(r) = proxied_http
                .get(format!("http://{target_addr}/app?token=mysecret"))
                .send()
                .await
            {
                if r.status() == 200 {
                    resp_ok = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert!(resp_ok, "proxied request through mitmdump succeeded");

        // Wait briefly for bridge message & SQLite write
        let mut found_flow = false;
        for _ in 0..30 {
            let res = client
                .get(&format!("/api/v1/flows?q={}", urlencoded("path:/app status:200")))
                .await
                .unwrap();
            if res["total"].as_u64().unwrap_or(0) >= 1 {
                assert_eq!(res["flows"][0]["title"], "Vexor Target");
                found_flow = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(found_flow, "flow captured and indexed in VQL");

        // Reports are authored by the AI/operator and are never generated from traffic.
        assert!(client.get("/api/v1/findings").await.unwrap()["findings"].as_array().unwrap().is_empty());

        // Live Intercept + Header Edit + Forward
        client
            .post("/api/v1/intercept/toggle", &json!({ "requests": true, "responses": false }))
            .await
            .unwrap();

        let p_client = proxied_http.clone();
        let echo_task = tokio::spawn(async move {
            p_client
                .post(format!("http://{target_addr}/api/echo"))
                .body("hello-intercept")
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        });

        let mut rid = String::new();
        let mut orig_req = Value::Null;
        for _ in 0..40 {
            let q = client.get("/api/v1/intercept").await.unwrap();
            if let Some(first) = q["items"].as_array().and_then(|a| a.first()) {
                rid = first["rid"].as_str().unwrap().to_string();
                orig_req = first["request"].clone();
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(!rid.is_empty(), "intercept item queued");

        orig_req["headers"]
            .as_array_mut()
            .unwrap()
            .push(json!(["X-Edited-By", "Vexor-E2E"]));

        client
            .post(
                &format!("/api/v1/intercept/{rid}/resolve"),
                &json!({ "action": "forward", "request": orig_req }),
            )
            .await
            .unwrap();

        let echo_json = echo_task.await.unwrap();
        assert_eq!(echo_json["edited_by"], "Vexor-E2E");

        client
            .post("/api/v1/intercept/toggle", &json!({ "requests": false, "responses": false }))
            .await
            .unwrap();

        // 5. Managed Headless Browser + automatic detection + shared input + custom data_dir
        if find_browser(None).is_some() {
            let profile_a = tmp.path().join("custom-profile-a");
            let profile_b = tmp.path().join("custom-profile-b");
            let detected = client.get("/api/v1/browsers/detected").await.unwrap();
            assert!(!detected["detected"].as_array().unwrap().is_empty());

            let launched = client
                .post(
                    "/api/v1/browsers/launch",
                    &json!({
                        "name": "E2E Browser",
                        "data_dir": profile_a,
                        "url": format!("http://{target_addr}/app"),
                        "headless": false
                    }),
                )
                .await
                .unwrap();
            let bid = launched["browser"]["id"].as_str().unwrap().to_string();
            assert_eq!(bid, "b1");
            assert_eq!(launched["browser"]["headless"], true, "legacy headed requests must be ignored");

            // Wait for browser navigation flow attributed specifically to `browser:b1`
            let mut attributed = false;
            for _ in 0..50 {
                let res = client
                    .get(&format!("/api/v1/flows?q={}", urlencoded("browser:b1 path:/app")))
                    .await
                    .unwrap();
                if res["total"].as_u64().unwrap_or(0) >= 1 {
                    attributed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            assert!(attributed, "browser b1 traffic routed through dedicated proxy port and tagged browser:b1");

            // AI DOM Snapshot and JS evaluation remain available while the human viewport is live.
            let snap = client.get(&format!("/api/v1/browsers/{bid}/snapshot")).await.unwrap();
            assert_eq!(snap["title"], "Vexor Target");
            let eval_ok = client
                .post(&format!("/api/v1/browsers/{bid}/eval"), &json!({ "expression": "2+2" }))
                .await
                .unwrap();
            assert_eq!(eval_ok["result"], 4);

            // Hot-swap data_dir while keeping proxy attribution!
            let swapped = client
                .post(&format!("/api/v1/browsers/{bid}/data_dir"), &json!({ "data_dir": profile_b }))
                .await
                .unwrap();
            assert!(swapped["browser"]["data_dir"].as_str().unwrap().contains("custom-profile-b"));

            client.post(&format!("/api/v1/browsers/{bid}/stop"), &json!({})).await.unwrap();
        }
    }

    api.shutdown();
    engine.shutdown().await;
}
