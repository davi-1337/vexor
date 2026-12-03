//! Sandboxed QuickJS callbacks for Vexor extensions.
//!
//! JavaScript is deliberately synchronous and stateless between callbacks. The
//! runner owns all I/O and passes serializable state back to the extension.

use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use rquickjs::{Context, Runtime};
use serde_json::Value;

const MEMORY_LIMIT: usize = 16 * 1024 * 1024;
const STACK_LIMIT: usize = 512 * 1024;
const TIME_LIMIT: Duration = Duration::from_millis(500);

fn new_runtime(started: Instant) -> Result<Runtime> {
    let runtime = Runtime::new().map_err(|e| anyhow!("create QuickJS runtime: {e}"))?;
    runtime.set_memory_limit(MEMORY_LIMIT);
    runtime.set_max_stack_size(STACK_LIMIT);
    runtime.set_interrupt_handler(Some(Box::new(move || started.elapsed() > TIME_LIMIT)));
    Ok(runtime)
}

/// Parses an extension and verifies its public contract without invoking either callback.
pub fn validate(source: &str) -> Result<()> {
    let runtime = new_runtime(Instant::now())?;
    let context = Context::full(&runtime).map_err(|e| anyhow!("create QuickJS context: {e}"))?;
    context.with(|ctx| {
        ctx.eval::<(), _>(source)
            .map_err(|e| anyhow!("evaluate extension source: {e}"))?;
        let contract = ctx
            .eval::<String, _>(
                "JSON.stringify({ start: typeof globalThis.VexorExtension?.start, onResult: typeof globalThis.VexorExtension?.onResult })",
            )
            .map_err(|e| anyhow!("inspect extension contract: {e}"))?;
        let contract: Value = serde_json::from_str(&contract)?;
        if contract.get("start").and_then(Value::as_str) != Some("function") {
            bail!("VexorExtension.start(input) must be a function");
        }
        if contract.get("onResult").and_then(Value::as_str) != Some("function") {
            bail!("VexorExtension.onResult(input) must be a function");
        }
        Ok(())
    })
}

pub fn invoke(source: &str, method: &str, input: Value) -> Result<Value> {
    if !matches!(method, "start" | "onResult") {
        bail!("unsupported extension callback {method}");
    }
    let input = serde_json::to_string(&input)?;
    let started = Instant::now();
    let runtime = new_runtime(started)?;
    let context = Context::full(&runtime).map_err(|e| anyhow!("create QuickJS context: {e}"))?;

    context.with(|ctx| {
        ctx.globals()
            .set("__vexor_input", input)
            .map_err(|e| anyhow!("set extension input: {e}"))?;
        ctx.eval::<(), _>(source)
            .map_err(|e| anyhow!("evaluate extension source: {e}"))?;
        let callback = format!(
            "JSON.stringify((() => {{\n\
               try {{\n\
                 if (!globalThis.VexorExtension || typeof VexorExtension.{method} !== 'function') {{\n\
                   throw new Error('VexorExtension.{method}(input) is not defined');\n\
                 }}\n\
                 const value = VexorExtension.{method}(JSON.parse(__vexor_input));\n\
                 return {{ ok: true, value: value === undefined ? null : value }};\n\
               }} catch (error) {{\n\
                 return {{ ok: false, error: String(error && error.message || error) + (error && error.stack ? '\\n' + error.stack : '') }};\n\
               }}\n\
             }})())"
        );
        let output = ctx
            .eval::<String, _>(callback)
            .map_err(|e| anyhow!("execute extension {method}: {e}"))?;
        let envelope: Value = serde_json::from_str(&output)?;
        if envelope.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(envelope.get("value").cloned().unwrap_or(Value::Null))
        } else {
            bail!(
                "extension {method} failed: {}",
                envelope.get("error").and_then(Value::as_str).unwrap_or("unknown JavaScript error")
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invokes_callbacks_with_json_state() {
        let source = r#"
            globalThis.VexorExtension = {
                start({ context }) {
                    return { state: { seen: context.value + 1 }, actions: [] };
                },
                onResult({ state, result }) {
                    return { state, logs: [{ level: 'info', message: result.message }], actions: [] };
                }
            };
        "#;
        let started = invoke(
            source,
            "start",
            serde_json::json!({"context": {"value": 41}}),
        )
        .unwrap();
        assert_eq!(started["state"]["seen"], 42);
        let finished = invoke(
            source,
            "onResult",
            serde_json::json!({"state": started["state"], "result": {"message": "done"}}),
        )
        .unwrap();
        assert_eq!(finished["logs"][0]["message"], "done");
    }

    #[test]
    fn reports_javascript_errors() {
        let source = "globalThis.VexorExtension = { start() { throw new Error('broken'); } };";
        let error = invoke(source, "start", serde_json::json!({})).unwrap_err();
        assert!(
            error.to_string().contains("broken"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn interrupts_non_terminating_scripts() {
        let source = "globalThis.VexorExtension = { start() { while (true) {} } };";
        let error = invoke(source, "start", serde_json::json!({})).unwrap_err();
        assert!(
            error.to_string().contains("interrupted")
                || error.to_string().contains("execute extension")
        );
    }
}
