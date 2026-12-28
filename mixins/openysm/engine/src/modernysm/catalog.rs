//! Catalog packet (inner id 3) and model-request packet (inner id 4) decoding
//! and encoding for the ModernYSM 2.6.0 protocol.
//!
//! The garbage header is still part of the plaintext packet body; these
//! helpers skip it before reading the inner discriminator.

use super::codec::{Reader, Writer};
use super::crypt::KEY_LENGTH;

/// One advertised model in the server catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogEntry {
    pub hash1: u64,
    pub hash2: u64,
    pub model_id: String,
    pub is_auth: bool,
    pub is_custom_skin_model: bool,
    pub version: i32,
}

/// Optional pack cover icon carried by a catalog entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackIcon {
    pub data: Vec<u8>,
    pub width: i32,
    pub height: i32,
    pub format: i32,
}

/// A model pack (resource folder) shown in the model selection UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pack {
    pub folder_path: String,
    pub icon: Option<PackIcon>,
    pub name: Option<String>,
    pub description: Option<String>,
    /// Per-language translations: language key then (key, value) pairs.
    pub translations: Vec<(String, Vec<(String, String)>)>,
}

/// Decoded catalog body after the encryption container has been opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Catalog {
    pub folder_hash: u64,
    pub server_key: [u8; KEY_LENGTH],
    pub client_key: [u8; KEY_LENGTH],
    pub entries: Vec<CatalogEntry>,
    pub packs: Vec<Pack>,
}

fn read_key(reader: &mut Reader) -> Result<[u8; KEY_LENGTH], String> {
    let bytes = reader.take(KEY_LENGTH)?;
    let mut key = [0u8; KEY_LENGTH];
    key.copy_from_slice(bytes);
    Ok(key)
}

impl Pack {
    fn decode(reader: &mut Reader) -> Result<Self, String> {
        let folder_path = reader.read_utf()?;

        let has_icon = reader.read_var_int()?;
        let icon = if has_icon == 1 {
            let data = reader.read_bytes()?;
            let width = reader.read_var_int()?;
            let height = reader.read_var_int()?;
            let format = reader.read_var_int()?;
            let _reserved = reader.read_var_int()?;
            Some(PackIcon {
                data,
                width,
                height,
                format,
            })
        } else {
            None
        };

        let has_info = reader.read_var_int()?;
        let (name, description) = if has_info == 1 {
            (Some(reader.read_utf()?), Some(reader.read_utf()?))
        } else {
            (None, None)
        };

        let lang_count = reader.read_var_int()?;
        let mut translations = Vec::new();
        for _ in 0..lang_count.max(0) as usize {
            let lang_key = reader.read_utf()?;
            let entry_count = reader.read_var_int()?;
            let mut entries = Vec::new();
            for _ in 0..entry_count.max(0) as usize {
                let key = reader.read_utf()?;
                let value = reader.read_utf()?;
                entries.push((key, value));
            }
            translations.push((lang_key, entries));
        }

        Ok(Self {
            folder_path,
            icon,
            name,
            description,
            translations,
        })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.write_utf(&self.folder_path);
        match &self.icon {
            Some(icon) => {
                writer.write_var_int(1);
                writer.write_bytes(&icon.data);
                writer.write_var_int(icon.width);
                writer.write_var_int(icon.height);
                writer.write_var_int(icon.format);
                writer.write_var_int(0); // reserved, fixed by the official client
            }
            None => writer.write_var_int(0),
        }
        match (&self.name, &self.description) {
            (Some(name), Some(description)) => {
                writer.write_var_int(1);
                writer.write_utf(name);
                writer.write_utf(description);
            }
            _ => writer.write_var_int(0),
        }
        writer.write_var_int(self.translations.len() as i32);
        for (lang_key, entries) in &self.translations {
            writer.write_utf(lang_key);
            writer.write_var_int(entries.len() as i32);
            for (key, value) in entries {
                writer.write_utf(key);
                writer.write_utf(value);
            }
        }
    }
}

impl Catalog {
    /// Decodes a catalog packet body; the garbage header is consumed here.
    pub fn decode(buffer: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(buffer);
        reader.skip_garbage_header()?;
        let id = reader.read_var_int()?;
        if id != super::inner::CATALOG as i32 {
            return Err(format!(
                "expected catalog packet {}, got {id}",
                super::inner::CATALOG
            ));
        }

        let folder_hash = reader.read_var_long()?;
        let server_key = read_key(&mut reader)?;
        let client_key = read_key(&mut reader)?;

        let entry_count = reader.read_var_int()?;
        let mut entries = Vec::new();
        for _ in 0..entry_count.max(0) as usize {
            let hash1 = reader.read_var_long()?;
            let hash2 = reader.read_var_long()?;
            let model_id = reader.read_utf()?;
            let is_auth = reader.read_var_int()? != 0;
            let is_custom_skin_model = reader.read_var_int()? != 0;
            let version = reader.read_var_int()?;
            entries.push(CatalogEntry {
                hash1,
                hash2,
                model_id,
                is_auth,
                is_custom_skin_model,
                version,
            });
        }

        let pack_count = reader.read_var_int()?;
        let mut packs = Vec::new();
        for _ in 0..pack_count.max(0) as usize {
            packs.push(Pack::decode(&mut reader)?);
        }

        Ok(Self {
            folder_hash,
            server_key,
            client_key,
            entries,
            packs,
        })
    }

    /// Encodes a catalog packet body with the supplied random garbage bytes.
    pub fn encode(
        folder_hash: u64,
        server_key: &[u8; KEY_LENGTH],
        client_key: &[u8; KEY_LENGTH],
        entries: &[CatalogEntry],
        packs: &[Pack],
        garbage: &[u8],
    ) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.write_garbage_header(garbage);
        writer.write_var_int(super::inner::CATALOG as i32);
        writer.write_var_long(folder_hash);
        writer.extend(server_key);
        writer.extend(client_key);

        writer.write_var_int(entries.len() as i32);
        for entry in entries {
            writer.write_var_long(entry.hash1);
            writer.write_var_long(entry.hash2);
            writer.write_utf(&entry.model_id);
            writer.write_var_int(i32::from(entry.is_auth));
            writer.write_var_int(i32::from(entry.is_custom_skin_model));
            writer.write_var_int(entry.version);
        }

        writer.write_var_int(packs.len() as i32);
        for pack in packs {
            pack.encode(&mut writer);
        }
        writer.into_vec()
    }
}

/// C2S request: the hash pairs of the models the client wants downloaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelRequest {
    pub pairs: Vec<(u64, u64)>,
}

impl ModelRequest {
    pub fn decode(buffer: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(buffer);
        reader.skip_garbage_header()?;
        let id = reader.read_var_int()?;
        if id != super::inner::REQUEST_MODELS as i32 {
            return Err(format!(
                "expected model request packet {}, got {id}",
                super::inner::REQUEST_MODELS
            ));
        }
        let count = reader.read_var_int()?;
        let mut pairs = Vec::new();
        for _ in 0..count.max(0) as usize {
            let hash1 = reader.read_var_long()?;
            let hash2 = reader.read_var_long()?;
            pairs.push((hash1, hash2));
        }
        Ok(Self { pairs })
    }

    pub fn encode(&self, garbage: &[u8]) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.write_garbage_header(garbage);
        writer.write_var_int(super::inner::REQUEST_MODELS as i32);
        writer.write_var_int(self.pairs.len() as i32);
        for (hash1, hash2) in &self.pairs {
            writer.write_var_long(*hash1);
            writer.write_var_long(*hash2);
        }
        writer.into_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pack() -> Pack {
        Pack {
            folder_path: "bedwars".to_string(),
            icon: Some(PackIcon {
                data: vec![1, 2, 3, 255],
                width: 16,
                height: 16,
                format: 2,
            }),
            name: Some("Bed Wars".to_string()),
            description: Some("team bed defense".to_string()),
            translations: vec![(
                "zh_cn".to_string(),
                vec![("title".to_string(), "起床战争".to_string())],
            )],
        }
    }

    #[test]
    fn catalog_roundtrip() {
        let server_key = [7u8; KEY_LENGTH];
        let client_key = [9u8; KEY_LENGTH];
        let entries = vec![
            CatalogEntry {
                hash1: 0xDEAD_BEEF,
                hash2: 0xCAFE_BABE,
                model_id: "bedwars:skeleton".to_string(),
                is_auth: true,
                is_custom_skin_model: false,
                version: 32,
            },
            CatalogEntry {
                hash1: 1,
                hash2: 2,
                model_id: "misc/1_alex".to_string(),
                is_auth: false,
                is_custom_skin_model: true,
                version: 32,
            },
        ];
        let packs = vec![sample_pack()];
        let garbage = vec![3u8; 16];

        let encoded = Catalog::encode(0, &server_key, &client_key, &entries, &packs, &garbage);
        let decoded = Catalog::decode(&encoded).unwrap();

        assert_eq!(decoded.folder_hash, 0);
        assert_eq!(decoded.server_key, server_key);
        assert_eq!(decoded.client_key, client_key);
        assert_eq!(decoded.entries, entries);
        assert_eq!(decoded.packs, packs);
    }

    #[test]
    fn model_request_roundtrip() {
        let request = ModelRequest {
            pairs: vec![(11, 22), (33, 44)],
        };
        let garbage = vec![5u8; 18];
        let encoded = request.encode(&garbage);
        let decoded = ModelRequest::decode(&encoded).unwrap();
        assert_eq!(decoded, request);
    }

    #[test]
    fn catalog_rejects_wrong_inner_id() {
        let mut writer = Writer::new();
        writer.write_garbage_header(&[]);
        writer.write_var_int(crate::modernysm::inner::MODEL_CHUNK as i32);
        assert!(Catalog::decode(&writer.into_vec()).is_err());
    }
}
