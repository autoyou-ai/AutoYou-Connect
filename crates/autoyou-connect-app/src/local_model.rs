// SPDX-License-Identifier: Apache-2.0

//! Owner-configured, text-only inference. Never publish the model identity, instructions or port.
//! Connect directly to loopback, without proxy settings, redirects, remote credentials or tools.
use crate::engine::ApiError;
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
    pub digest: String,
    pub instructions: String,
}

fn offline() -> ApiError {
    ApiError::new("model_offline", "Check that the local model service is running on this port and try again.")
}

async fn call(port: u16, path: &'static str, payload: Option<Value>, seconds: u64) -> Result<Value, ApiError> {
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
            let bytes = Limited::new(resp.into_body(), 2 * 1024 * 1024).collect().await.map_err(|_| offline())?.to_bytes();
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
    pub async fn verify(&self) -> Result<(), ApiError> {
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
        Ok(())
    }

    pub async fn ask(&self, question: &str) -> Result<String, ApiError> {
        if question.trim().is_empty() || question.chars().count() > 4000 {
            return Err(ApiError::invalid("Enter a question of up to 4000 characters."));
        }
        self.complete(Provider::Ollama, &[], question).await
    }

    pub(crate) async fn complete(&self, provider: Provider, context: &[Value], question: &str) -> Result<String, ApiError> {
        provider.verify(self).await?;
        let mut messages = Vec::new();
        if !self.instructions.is_empty() {
            messages.push(json!({"role":"system","content":self.instructions}));
        }
        messages.extend_from_slice(context);
        messages.push(json!({"role":"user","content":question}));
        if provider == Provider::Llama {
            let result = call(
                self.port,
                "/v1/chat/completions",
                Some(json!({
                    "model": self.name, "messages": messages, "stream":false, "max_tokens":512
                })),
                120,
            )
            .await?;
            let message = &result["choices"][0]["message"];
            if message["role"] != "assistant" {
                return Err(offline());
            }
            return answer(&message["content"]);
        }
        let result = call(
            self.port,
            "/api/chat",
            Some(json!({
                "model":self.name,"messages":messages,"stream":false,"think":false,
                "options":{"num_predict":512}
            })),
            120,
        )
        .await?;
        if result["done"] != true || result["message"]["role"] != "assistant" {
            return Err(offline());
        }
        answer(&result["message"]["content"])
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
