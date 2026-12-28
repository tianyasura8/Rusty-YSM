//! Wire codec for the ModernYSM 2.6.0 channel: Minecraft-style VarInt/VarLong,
//! UTF-8 strings, byte arrays, the random garbage header and the optional
//! VarInt length prefix wrapping a payload.
//!
//! All multi-byte fixed-width integers are big-endian on the wire, matching
//! Netty's default buffer order used by the server plugin.

/// Cursor over an immutable byte slice.
pub struct Reader<'a> {
    data: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn slice(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        if self.remaining() < len {
            return Err("unexpected end of buffer".into());
        }
        let out = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }

    pub fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    pub fn read_bool(&mut self) -> Result<bool, String> {
        Ok(self.read_u8()? != 0)
    }

    pub fn read_var_int(&mut self) -> Result<i32, String> {
        let mut value: u32 = 0;
        let mut shift = 0;
        loop {
            let b = self.read_u8()?;
            value |= ((b & 0x7F) as u32) << shift;
            if b & 0x80 == 0 {
                return Ok(value as i32);
            }
            shift += 7;
            if shift >= 32 {
                return Err("VarInt too big".into());
            }
        }
    }

    pub fn read_var_long(&mut self) -> Result<u64, String> {
        let mut value: u64 = 0;
        let mut shift = 0;
        loop {
            let b = self.read_u8()?;
            value |= ((b & 0x7F) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift >= 64 {
                return Err("VarLong too big".into());
            }
        }
    }

    pub fn read_utf(&mut self) -> Result<String, String> {
        let len = self.read_var_int()?;
        if len <= 0 {
            return Ok(String::new());
        }
        let bytes = self.take(len as usize)?;
        String::from_utf8(bytes.to_vec()).map_err(|e| format!("invalid UTF-8: {e}"))
    }

    pub fn read_bytes(&mut self) -> Result<Vec<u8>, String> {
        let len = self.read_var_int()?;
        if len <= 0 {
            return Ok(Vec::new());
        }
        Ok(self.take(len as usize)?.to_vec())
    }

    pub fn read_i16_be(&mut self) -> Result<i16, String> {
        let b = self.take(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }

    pub fn read_i32_be(&mut self) -> Result<i32, String> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_f32_be(&mut self) -> Result<f32, String> {
        let b = self.take(4)?;
        Ok(f32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Skips the garbage header: `len | 0x80`, a reserved zero byte, then
    /// `len` random bytes. Returns the garbage length.
    pub fn skip_garbage_header(&mut self) -> Result<usize, String> {
        let first = self.read_u8()?;
        let len = (first & 0x7F) as usize;
        self.read_u8()?; // reserved zero byte
        self.take(len)?;
        Ok(len)
    }
}

/// Growable wire writer.
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn extend(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub fn write_bool(&mut self, value: bool) {
        self.buf.push(u8::from(value));
    }

    pub fn write_var_int(&mut self, value: i32) {
        let mut v = value as u32;
        loop {
            let b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                self.buf.push(b | 0x80);
            } else {
                self.buf.push(b);
                break;
            }
        }
    }

    pub fn write_var_long(&mut self, value: u64) {
        let mut v = value;
        loop {
            let b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                self.buf.push(b | 0x80);
            } else {
                self.buf.push(b);
                break;
            }
        }
    }

    pub fn write_utf(&mut self, value: &str) {
        let bytes = value.as_bytes();
        self.write_var_int(bytes.len() as i32);
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_bytes(&mut self, value: &[u8]) {
        self.write_var_int(value.len() as i32);
        self.buf.extend_from_slice(value);
    }

    pub fn write_i16_be(&mut self, value: i16) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub fn write_i32_be(&mut self, value: i32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub fn write_f32_be(&mut self, value: f32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Writes the garbage header described in [`Reader::skip_garbage_header`].
    pub fn write_garbage_header(&mut self, garbage: &[u8]) {
        self.buf.push((garbage.len() as u8) | 0x80);
        self.buf.push(0);
        self.buf.extend_from_slice(garbage);
    }
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

/// Prepends a VarInt length to a payload, as the manager does on the wire.
pub fn wrap_payload(payload: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write_var_int(payload.len() as i32);
    writer.extend(payload);
    writer.into_vec()
}

/// Strips the optional VarInt length prefix when it matches the remaining
/// length; otherwise returns the raw bytes unchanged.
pub fn unwrap_payload(raw: &[u8]) -> Result<&[u8], String> {
    let mut reader = Reader::new(raw);
    let len = reader.read_var_int()?;
    if len >= 0 && len as usize == raw.len() - reader.pos {
        Ok(&raw[reader.pos..])
    } else {
        Ok(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn var_int_roundtrip() {
        for value in [0i32, 1, 127, 128, 300, -1, i32::MIN, i32::MAX] {
            let mut w = Writer::new();
            w.write_var_int(value);
            let mut r = Reader::new(&w.buf);
            assert_eq!(r.read_var_int().unwrap(), value);
            assert_eq!(r.remaining(), 0);
        }
    }

    #[test]
    fn var_long_roundtrip() {
        for value in [0u64, 1, 128, 0xDEAD_BEEF_CAFE_BABE, u64::MAX] {
            let mut w = Writer::new();
            w.write_var_long(value);
            let mut r = Reader::new(&w.buf);
            assert_eq!(r.read_var_long().unwrap(), value);
            assert_eq!(r.remaining(), 0);
        }
    }

    #[test]
    fn utf_roundtrip() {
        for value in ["", "hello", "起床战争", "emoji: ✨\u{1F98A}"] {
            let mut w = Writer::new();
            w.write_utf(value);
            let mut r = Reader::new(&w.buf);
            assert_eq!(r.read_utf().unwrap(), value);
        }
    }

    #[test]
    fn byte_array_roundtrip() {
        let data = vec![1u8, 2, 3, 255, 0, 127];
        let mut w = Writer::new();
        w.write_bytes(&data);
        let mut r = Reader::new(&w.buf);
        assert_eq!(r.read_bytes().unwrap(), data);

        let mut empty = Writer::new();
        empty.write_bytes(&[]);
        assert_eq!(
            Reader::new(&empty.buf).read_bytes().unwrap(),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn garbage_header_roundtrip() {
        let garbage: Vec<u8> = (0..20).map(|i| (i * 7 + 3) as u8).collect();
        let mut w = Writer::new();
        w.write_garbage_header(&garbage);
        w.write_u8(0xAB);

        let mut r = Reader::new(&w.buf);
        assert_eq!(r.skip_garbage_header().unwrap(), garbage.len());
        assert_eq!(r.read_u8().unwrap(), 0xAB);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn payload_wrap_and_unwrap() {
        let payload = b"model-body";
        let wrapped = wrap_payload(payload);
        assert_eq!(unwrap_payload(&wrapped).unwrap(), payload);
        // A buffer without a matching length prefix is returned untouched.
        assert_eq!(unwrap_payload(payload).unwrap(), payload);
    }

    #[test]
    fn truncated_buffer_errors() {
        let mut w = Writer::new();
        w.write_var_int(100);
        let mut r = Reader::new(&w.buf);
        assert!(r.read_bytes().is_err());
    }
}
