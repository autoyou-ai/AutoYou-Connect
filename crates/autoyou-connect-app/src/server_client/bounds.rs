// SPDX-License-Identifier: Apache-2.0
use super::*;

pub(super) fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn read_chunk(reply: &Value, offset: u64, size: u64) -> Result<Vec<u8>, ApiError> {
    let invalid = || ApiError::invalid("Only part of that attachment arrived. Ask for it again.");
    let raw = reply["data"].as_str().ok_or_else(invalid)?;
    if raw.len() > CHAT_FILE_CHUNK_BYTES.div_ceil(3) * 4 || reply["offset"].as_u64() != Some(offset) {
        return Err(invalid());
    }
    let bytes = STANDARD.decode(raw).map_err(|_| invalid())?;
    let end = offset.checked_add(bytes.len() as u64).ok_or_else(invalid)?;
    if end > size
        || bytes.len() > CHAT_FILE_CHUNK_BYTES
        || (bytes.is_empty() && end != size)
        || reply["end"].as_bool() != Some(end == size)
    {
        return Err(invalid());
    }
    Ok(bytes)
}

pub(crate) fn decode_body(payload: &Value, max: usize) -> Result<Vec<u8>, ApiError> {
    let invalid = || ApiError::invalid("This request is too large or damaged.");
    let compressed = payload["compressed"] == true;
    let encoded = compressed || payload["body_base64"] == true || payload["body_encoding"] == "base64";
    let raw = match &payload["body"] {
        Value::String(s) if encoded => STANDARD.decode(s).map_err(|_| invalid())?,
        Value::String(s) => s.as_bytes().to_vec(),
        Value::Null => Vec::new(),
        other => other.to_string().into_bytes(),
    };
    let data = if compressed {
        let mut out = Vec::new();
        let limit = max as u64 + 1;
        if raw.starts_with(&[0x1f, 0x8b]) {
            GzDecoder::new(&raw[..]).take(limit).read_to_end(&mut out)
        } else {
            ZlibDecoder::new(&raw[..]).take(limit).read_to_end(&mut out)
        }
        .map_err(|_| invalid())?;
        out
    } else {
        raw
    };
    if data.len() > max {
        return Err(invalid());
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn references_and_read_limits_match_server() {
        assert!(valid_hex(&"a1".repeat(16), 32));
        for bad in ["../synthetic", "/absolute", r"C:\path", "💡", "", "AA"] {
            assert!(!valid_hex(bad, 32));
        }
        let chunk = json!({"offset":0, "end":true,"data":"YWJj"});
        assert_eq!(read_chunk(&chunk, 0, 3).unwrap(), b"abc");
        for size in [0, 2, 4] {
            assert!(read_chunk(&chunk, 0, size).is_err());
        }
        assert!(read_chunk(&chunk, u64::MAX, 3).is_err());
        assert!(read_chunk(&json!({"offset":0,"data":"","end":false}), 0, 1).is_err());
    }
    #[test]
    fn bounded_inflate_rejects_overflow_and_corruption() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&[0; 1024]).unwrap();
        let body = json!({"compressed":true,"body":STANDARD.encode(gz.finish().unwrap())});
        assert_eq!(decode_body(&body, 1024).unwrap().len(), 1024);
        assert!(decode_body(&body, 1023).is_err());
        assert!(decode_body(&json!({"compressed":true,"body":"YWJj"}), 1024).is_err());
    }
}
