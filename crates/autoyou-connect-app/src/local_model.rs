// SPDX-License-Identifier: Apache-2.0

//! Owner-configured, text-only inference. Never publish the model identity, instructions or port.
//! Connect directly to loopback, without proxy settings, redirects, remote credentials or tools.
use crate::engine::{ApiError, Preview};
mod stream;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{net::Ipv4Addr, time::Duration};
use tokio::{net::TcpStream, time::timeout};

pub const NAME: &str = "connect_local_model";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Model {
    pub port: u16,
    pub name: String,
    #[serde(default)]
    pub digest: String,
    #[serde(default)]
    pub instructions: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub think: Option<Thinking>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Thinking {
    Enabled(bool),
    Level(String),
}

// Return only controls the runner advertises. Templates and other /show data remain local.
fn controls(meta: &Value) -> Value {
    let capability = meta["capabilities"].as_array().is_some_and(|v| v.iter().any(|x| x == "thinking"));
    let levels: Vec<_> = meta["thinking"]["values"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 48 && !s.chars().any(char::is_control))
        .take(16)
        .collect();
    let supported = match meta["thinking"]["values"].as_array() {
        Some(values) if !values.is_empty() => !levels.is_empty() || values.iter().any(|v| v == true),
        _ => capability,
    };
    json!({"thinking":supported, "levels":levels})
}

fn resolve_thinking(meta: &Value, pref: Option<&Thinking>) -> Result<Value, ApiError> {
    let caps = controls(meta);
    match pref {
        None | Some(Thinking::Enabled(false)) => Ok(json!(false)),
        Some(Thinking::Level(level)) if level == "auto" => {
            if caps["thinking"] != true {
                return Ok(json!(false));
            }
            // Let the runner pick its default named effort, otherwise request thinking.
            let default = &meta["thinking"]["default"];
            if default.is_string() && caps["levels"].as_array().is_some_and(|v| v.contains(default)) {
                return Ok(default.clone());
            }
            Ok(json!(true))
        }
        Some(Thinking::Enabled(true)) if caps["thinking"] == true => Ok(json!(true)),
        Some(Thinking::Level(level))
            if caps["thinking"] == true && caps["levels"].as_array().is_some_and(|v| v.iter().any(|x| x == level)) =>
        {
            Ok(json!(level))
        }
        _ => Err(ApiError::invalid("This model does not offer that thinking setting. Choose Auto or refresh the model.")),
    }
}

fn offline() -> ApiError {
    ApiError::new("model_offline", "Check that the local model service is running on this port and try again.")
}

async fn call(port: u16, path: &'static str, payload: Option<Value>, seconds: u64) -> Result<Value, ApiError> {
    request(port, path, payload, seconds, None).await
}

async fn request(
    port: u16,
    path: &'static str,
    payload: Option<Value>,
    seconds: u64,
    live: Option<stream::Live<'_>>,
) -> Result<Value, ApiError> {
    if port < 1024 {
        return Err(ApiError::invalid("Use a local port from 1024 to 65535."));
    }
    timeout(Duration::from_secs(seconds), async {
        let socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.map_err(|_| offline())?;
        let (mut sender, driver) = http1::handshake(TokioIo::new(socket)).await.map_err(|_| offline())?;
        // Poll both parts in the same future so a timeout also drops the connection.
        let request = Request::builder()
            .uri(path)
            .method(if payload.is_some() { "POST" } else { "GET" })
            .header("Host", format!("127.0.0.1:{port}"))
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(payload.map(|v| v.to_string()).unwrap_or_default())))
            .map_err(|_| offline())?;
        let response = async {
            let resp = sender.send_request(request).await.map_err(|_| offline())?;
            if !resp.status().is_success() {
                return Err(ApiError::new(
                    "model_error",
                    "The local service could not complete this request. Check the model name and available memory.",
                ));
            }
            let body = Limited::new(resp.into_body(), 2 * 1024 * 1024);
            if let Some(live) = live {
                return live.read(body).await;
            }
            let bytes = body.collect().await.map_err(|_| offline())?.to_bytes();
            serde_json::from_slice(&bytes).map_err(|_| offline())
        };
        tokio::pin!(response);
        tokio::select! {
            biased;
            result = &mut response => result,
            result = driver => {
                result.map_err(|_| offline())?;
                response.await
            }
        }
    })
    .await
    .map_err(|_| ApiError::new("model_timeout", "The local service took too long to answer."))?
}

// Ollama handles the weights. Keep discovery and validation on the same local allowlist.
fn local_ollama_model(info: &Value) -> bool {
    info["remote_host"].is_null()
        && info["remote_model"].is_null()
        && matches!(info["details"]["format"].as_str(), Some("gguf" | "safetensors"))
}

fn supports_completion(info: &Value) -> bool {
    info["capabilities"].as_array().is_some_and(|v| v.iter().any(|x| x == "completion"))
}

pub async fn models(port: u16) -> Result<Vec<Value>, ApiError> {
    let reply = call(port, "/api/tags", None, 5).await?;
    let rows = reply["models"].as_array().ok_or_else(offline)?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            let name = row["name"].as_str()?;
            let digest = row["digest"].as_str()?;
            if !(1..=180).contains(&name.len())
                || name.chars().any(char::is_control)
                || name.to_ascii_lowercase().contains("cloud")
                || !local_ollama_model(row)
                // Older Ollama versions only report capabilities in /api/show.
                || (!row["capabilities"].is_null() && !supports_completion(row))
                || row["size"].as_u64()? == 0
                || digest.len() != 64
                || !digest.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            Some(json!({"name": name, "digest": digest}))
        })
        .take(256)
        .collect())
}

impl Model {
    async fn metadata(&self) -> Result<Value, ApiError> {
        if self.instructions.chars().count() > 2000 {
            return Err(ApiError::invalid("Shorten the system instructions to 2000 characters."));
        }
        if !models(self.port).await?.iter().any(|m| m["name"] == self.name && m["digest"] == self.digest) {
            return Err(ApiError::invalid("The selected model is missing or changed. Check for models again."));
        }
        let meta = call(self.port, "/api/show", Some(json!({"model":self.name})), 10).await?;
        if !local_ollama_model(&meta) || !supports_completion(&meta) {
            return Err(ApiError::invalid("Choose a local Ollama text model with chat support."));
        }
        Ok(meta)
    }

    pub(crate) async fn controls(&self) -> Result<Value, ApiError> {
        Ok(controls(&self.metadata().await?))
    }

    pub async fn verify(&self) -> Result<(), ApiError> {
        self.thinking().await.map(|_| ())
    }

    async fn thinking(&self) -> Result<Value, ApiError> {
        resolve_thinking(&self.metadata().await?, self.think.as_ref())
    }

    pub(crate) async fn complete(
        &self,
        provider: Provider,
        context: &[Value],
        question: &str,
        preview: Preview<'_>,
        current: &(dyn Fn() -> bool + Sync),
    ) -> Result<String, ApiError> {
        if question.trim().is_empty() || question.chars().count() > 4000 {
            return Err(ApiError::invalid("Enter a question of up to 4000 characters."));
        }
        let think = if provider == Provider::Ollama {
            self.thinking().await?
        } else {
            provider.verify(self).await?;
            match &self.think {
                Some(Thinking::Enabled(on)) => json!(on),
                Some(Thinking::Level(_)) => Value::Null, // Auto uses the template default.
                None => json!(false),
            }
        };
        if !current() {
            return Err(stream::changed());
        }
        let streaming = self.stream.unwrap_or(false);
        let mut messages = Vec::new();
        if !self.instructions.is_empty() {
            messages.push(json!({"role":"system","content":self.instructions}));
        }
        messages.extend_from_slice(context);
        messages.push(json!({"role":"user","content":question}));
        let (path, payload) = match provider {
            Provider::Llama => {
                let mut request = json!({
                    "model":self.name,"messages":messages,"stream":streaming,
                    "max_tokens":if think != false {4096} else {512}
                });
                if self.think.is_some() {
                    // Ask llama-server to separate reasoning. Only templates that
                    // understand enable_thinking can honor an explicit choice.
                    request["reasoning_format"] = json!("deepseek");
                    if let Some(on) = think.as_bool() {
                        request["chat_template_kwargs"] = json!({"enable_thinking":on});
                    }
                }
                ("/v1/chat/completions", request)
            }
            Provider::Ollama => (
                "/api/chat",
                json!({
                    "model":self.name,"messages":messages,"stream":streaming,"think":think,
                    "options":{"num_predict":if think != false {4096} else {512}}
                }),
            ),
        };
        let live = streaming.then_some(stream::Live { provider, preview, current });
        let result = request(self.port, path, Some(payload), if think != false { 480 } else { 120 }, live).await?;
        if streaming {
            return answer(&result);
        }
        let message = if provider == Provider::Llama {
            &result["choices"][0]["message"]
        } else {
            if result["done"] != true {
                return Err(offline());
            }
            &result["message"]
        };
        if message["role"] != "assistant" {
            return Err(offline());
        }
        answer(&stream::visible(message["content"].as_str().unwrap_or_default())?)
    }
}

fn answer(value: &Value) -> Result<String, ApiError> {
    value
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.chars().take(8192).collect())
        .ok_or_else(|| ApiError::new("empty_answer", "The model returned no text. Try another local chat model."))
}

#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Provider {
    #[default]
    Ollama,
    Llama,
}

impl Provider {
    pub(crate) async fn list(self, port: u16) -> Result<Vec<Value>, ApiError> {
        if self == Self::Ollama {
            return models(port).await;
        }
        let response = call(port, "/v1/models", None, 5).await?;
        let rows = response["data"].as_array().ok_or_else(offline)?;
        Ok(rows
            .iter()
            .filter_map(|m| {
                let name = m["id"].as_str()?;
                if name.is_empty()
                    || name.len() > 240
                    || name.chars().any(char::is_control)
                    || !matches!(m["owned_by"].as_str(), Some("llamacpp" | "llama.cpp"))
                {
                    return None;
                }
                // llama-server exposes a model identifier, not a file checksum.
                Some(json!({"name":name,"digest":""}))
            })
            .take(256)
            .collect())
    }
    pub(crate) async fn verify(self, model: &Model) -> Result<(), ApiError> {
        if self == Self::Ollama {
            return model.verify().await;
        }
        if model.instructions.chars().count() > 2000
            || !model.digest.is_empty()
            || matches!(&model.think, Some(Thinking::Level(level)) if level != "auto")
            || !self.list(model.port).await?.iter().any(|m| m["name"] == model.name)
        {
            return Err(ApiError::invalid("Choose a model loaded in your local llama-server."));
        }
        Ok(())
    }
}

/// Owner-only. Ollama resolves a library tag. Never accept a registry, path,
/// arbitrary URL or a command line from an agent or another device.
pub(crate) async fn pull(port: u16, name: &str) -> Result<(), ApiError> {
    let valid = |part: &str| {
        !part.is_empty()
            && part.len() <= 96
            && part.as_bytes()[0].is_ascii_alphanumeric()
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    };
    let (model, tag) = name.split_once(':').unwrap_or((name, "latest"));
    if !valid(model) || !valid(tag) || name.len() > 180 || name.to_ascii_lowercase().contains("cloud") {
        return Err(ApiError::invalid("Enter an Ollama library name and optional tag, for example qwen3:0.6b."));
    }
    models(port).await?;
    let r = call(port, "/api/pull", Some(json!({"model":name,"stream":false})), 3600).await?;
    if r["status"] != "success" {
        return Err(ApiError::invalid("Ollama did not finish the download."));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_backwards_compatible_and_capability_driven() {
        let old = json!({"port":11434, "name":"local:tiny","digest":"a".repeat(64),"instructions":""});
        let model: Model = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(serde_json::to_value(&model).unwrap(), old);
        let auto = Thinking::Level("auto".into());
        let on = Thinking::Enabled(true);
        let off = Thinking::Enabled(false);
        let basic = json!({"capabilities":["completion","thinking"]});
        assert_eq!(resolve_thinking(&basic, model.think.as_ref()).unwrap(), false);
        assert_eq!(resolve_thinking(&basic, Some(&auto)).unwrap(), true);
        assert_eq!(resolve_thinking(&basic, Some(&off)).unwrap(), false);
        let unsupported = json!({"capabilities":["completion","thinking"],"thinking":{"values":[false]}});
        assert_eq!(resolve_thinking(&unsupported, Some(&auto)).unwrap(), false);
        assert!(resolve_thinking(&unsupported, Some(&on)).is_err());
        let levels = json!({"thinking":{"values":["low","high",42,"\n"],"default":"low"},"template":"never publish"});
        assert_eq!(controls(&levels), json!({"thinking":true,"levels":["low","high"]}));
        assert_eq!(resolve_thinking(&levels, Some(&auto)).unwrap(), "low");
        assert_eq!(resolve_thinking(&levels, Some(&Thinking::Level("high".into()))).unwrap(), "high");
        assert!(resolve_thinking(&levels, Some(&Thinking::Level("missing".into()))).is_err());
    }
}
