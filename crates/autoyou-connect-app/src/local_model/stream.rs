// SPDX-License-Identifier: Apache-2.0
//! Incremental Ollama NDJSON and llama.cpp SSE. A preview is never a completed answer.
use super::*;
use hyper::body::Body;
use std::time::Instant;

pub(super) struct Live<'a> {
    pub provider: Provider,
    pub preview: Preview<'a>,
    pub current: &'a (dyn Fn() -> bool + Sync),
}

pub(super) fn changed() -> ApiError {
    ApiError::new("revoked", "Model or access settings changed. Ask again.")
}

fn incomplete() -> ApiError {
    ApiError::new("model_stream", "The model did not finish its reply. Try again.")
}

// Older chat templates may prefix ordinary content with <think>...</think>.
// Hold just a possible delimiter across tokens. Discard the enclosed bytes.
#[derive(Default)]
struct Answer {
    text: String,
    chars: usize,
    thinking: bool,
    hidden: bool,
    marker: String,
    done: bool,
}

impl Answer {
    fn append(&mut self, content: &str) {
        for c in content.chars() {
            if self.chars >= 8192 {
                break;
            }
            if self.text.is_empty() {
                if self.marker.is_empty() && c.is_whitespace() {
                    continue;
                }
                let tag = if self.hidden { "</think>" } else { "<think>" };
                self.marker.push(c);
                if tag.starts_with(&self.marker) {
                    if self.marker == tag {
                        self.marker.clear();
                        self.hidden = !self.hidden;
                        self.thinking = true;
                    }
                    continue;
                }
                if self.hidden {
                    self.marker.clear();
                    if c == '<' {
                        self.marker.push(c);
                    }
                    continue;
                }
                self.text.push_str(&self.marker);
                self.marker.clear();
                self.chars = self.text.chars().count();
            } else {
                self.text.push(c);
                self.chars += 1;
            }
        }
    }

    fn record(&mut self, provider: Provider, line: &[u8]) -> Result<bool, ApiError> {
        let line = std::str::from_utf8(line).map_err(|_| incomplete())?.trim();
        if line.is_empty() || line.starts_with(':') {
            return Ok(false);
        }
        let line = if provider == Provider::Llama {
            let Some(data) = line.strip_prefix("data:") else {
                if line.starts_with("event:") {
                    return Ok(false);
                }
                return Err(incomplete());
            };
            if data.trim() == "[DONE]" {
                self.done = true;
                return Ok(false);
            }
            data.trim()
        } else {
            line
        };
        let v: Value = serde_json::from_str(line).map_err(|_| incomplete())?;
        if !v["error"].is_null() {
            return Err(incomplete());
        }
        let msg = if provider == Provider::Llama {
            if v["choices"].as_array().is_some_and(Vec::is_empty) && v["usage"].is_object() {
                return Ok(false);
            }
            &v["choices"][0]["delta"]
        } else {
            self.done = v["done"] == true;
            if self.done && v["message"].is_null() {
                return Ok(false);
            }
            &v["message"]
        };
        if !msg.is_object() || (!msg["role"].is_null() && msg["role"] != "assistant") {
            return Err(incomplete());
        }
        // Never retain or forward the runner's separate reasoning fields.
        let thought =
            ["thinking", "reasoning_content", "reasoning"].iter().any(|key| msg[*key].as_str().is_some_and(|s| !s.is_empty()));
        let was_thinking = self.thinking;
        self.thinking |= thought;
        let before = self.chars;
        self.append(msg["content"].as_str().unwrap_or_default());
        Ok((self.thinking && !was_thinking && self.text.is_empty()) || before != self.chars)
    }

    fn finish(self) -> Result<Value, ApiError> {
        if !self.done || self.hidden {
            return Err(incomplete());
        }
        Ok(Value::String(self.text))
    }
}

pub(super) fn visible(content: &str) -> Result<Value, ApiError> {
    let mut answer = Answer { done: true, ..Default::default() };
    answer.append(content);
    answer.finish()
}

impl Live<'_> {
    pub async fn read(self, mut body: impl Body<Data = Bytes> + Unpin) -> Result<Value, ApiError> {
        let mut answer = Answer::default();
        let mut pending = Vec::new();
        let mut last = None::<Instant>;
        let mut started = false;
        // A transport frame can split any byte, including UTF-8 inside a JSON record.
        loop {
            let frame = body.frame().await;
            let eof = frame.is_none();
            let bytes = match frame {
                Some(f) => match f.map_err(|_| incomplete())?.into_data() {
                    Ok(b) => b,
                    Err(_) => continue,
                },
                None => Bytes::from_static(b"\n"),
            };
            for part in bytes.split_inclusive(|b| *b == b'\n') {
                pending.extend_from_slice(part);
                if pending.len() > 256 * 1024 {
                    return Err(incomplete());
                }
                if !part.ends_with(b"\n") {
                    continue;
                }
                let changed_text = answer.record(self.provider, &pending)?;
                pending.clear();
                if !(self.current)() {
                    return Err(changed());
                }
                if answer.done {
                    return answer.finish();
                }
                let first_text = !started && !answer.text.is_empty();
                if changed_text && (first_text || last.is_none_or(|t| t.elapsed() >= Duration::from_millis(65))) {
                    started |= first_text;
                    self.preview.send(&answer.text).await?;
                    last = Some(Instant::now());
                }
            }
            if eof {
                return Err(incomplete());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::StreamBody;
    use hyper::body::Frame;
    use std::convert::Infallible;

    fn live(provider: Provider) -> Live<'static> {
        Live { provider, preview: Preview::Off, current: &|| true }
    }

    #[tokio::test]
    async fn split_utf8_and_reasoning_stay_separate_for_both_protocols() {
        let ollama = concat!(
            "{\"message\":{\"role\":\"assistant\",\"thinking\":\"hidden\"}}\r\n",
            "{\"message\":{\"content\":\"café\"}}\n",
            "{\"message\":{\"content\":\" 🚂\"},\"done\":true}"
        );
        let llama = concat!(
            ": keepalive\r\n\r\n",
            "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"reasoning_content\":\"hidden\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"café 🚂\"}}]}\n\n",
            "data: {\"choices\":[],\"usage\":{}}\n\ndata: [DONE]\n\n"
        );
        for (provider, input) in [(Provider::Ollama, ollama), (Provider::Llama, llama)] {
            let frames = input.bytes().map(|b| Ok::<_, Infallible>(Frame::data(Bytes::from(vec![b]))));
            let body = StreamBody::new(futures_util::stream::iter(frames));
            assert_eq!(live(provider).read(body).await.unwrap(), "café 🚂");
        }
    }

    #[test]
    fn inline_thinking_is_never_visible_even_across_tokens() {
        let mut answer = Answer::default();
        for part in ["  <th", "ink>", "hidden", "</th", "ink>"] {
            answer.append(part);
            assert!(answer.text.is_empty());
        }
        answer.append("\nFinal answer");
        assert_eq!(answer.text, "Final answer");
        assert!(visible("<think>unfinished").is_err());
        assert_eq!(visible("<think>discarded</think>visible").unwrap(), "visible");
        assert_eq!(visible("<b>text</b>").unwrap(), "<b>text</b>");
    }

    #[tokio::test]
    async fn never_commit_partial_failed_or_revoked_answers() {
        for data in [
            r#"{"message":{"content":"incomplete"}}"#,
            r#"{"error":"runner error","done":true}"#,
            r#"{"message":{"role":"user","content":"wrong role"},"done":true}"#,
            "bad json\n",
        ] {
            assert!(live(Provider::Ollama).read(Full::new(Bytes::from(data))).await.is_err());
        }
        assert!(live(Provider::Llama).read(Full::new(Bytes::from("data: {}\n"))).await.is_err());
        assert!(live(Provider::Ollama).read(Full::new(Bytes::from(vec![b' '; 256 * 1024 + 1]))).await.is_err());
        let cancelled = Live { current: &|| false, ..live(Provider::Ollama) };
        let record = r#"{"message":{"content":"answer"},"done":true}"#;
        assert!(cancelled.read(Full::new(Bytes::from(record))).await.is_err());
    }
}
