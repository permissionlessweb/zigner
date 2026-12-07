//! Zakura's context framing.
//!
//! Bonsai signs exact bytes and takes no context. Zakura binds one by
//! signing `[context.len() as u8] || context || message`
//! (`zcash_transparent::pq::context_message`). A context longer than 255
//! bytes is refused.

use crate::BonsaiError;

pub fn frame(context: &[u8], message: &[u8]) -> Result<Vec<u8>, BonsaiError> {
    let length = u8::try_from(context.len()).map_err(|_| BonsaiError::BadInput("context"))?;
    let mut bytes = Vec::with_capacity(1 + context.len() + message.len());
    bytes.push(length);
    bytes.extend_from_slice(context);
    bytes.extend_from_slice(message);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_byte_then_context_then_message() {
        let context = b"common/bonsai/test";
        let message = [42u8; 32];
        let framed = frame(context, &message).unwrap();
        assert_eq!(framed[0], context.len() as u8);
        assert_eq!(&framed[1..1 + context.len()], context);
        assert_eq!(&framed[1 + context.len()..], &message);
    }

    #[test]
    fn empty_context_is_a_zero_length_byte() {
        let framed = frame(b"", b"msg").unwrap();
        assert_eq!(framed, b"\x00msg");
    }

    #[test]
    fn context_longer_than_255_is_refused() {
        let context = vec![1u8; 256];
        assert!(matches!(
            frame(&context, b"m").unwrap_err(),
            BonsaiError::BadInput("context")
        ));
    }
}
