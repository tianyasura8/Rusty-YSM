//! Client-side ModernYSM 2.6.0 session state machine.
//!
//! The session owns the handshake keys, the downloaded model catalog, the
//! in-flight chunk reassembly, decoded [`ModelBundle`]s and per-entity model
//! selections. Wire bytes enter through [`Session::handle_payload`]; events
//! returned there describe what the runtime should install, reject or show.
//! Outbound frames for the pong, model request and version report are built by
//! the corresponding `*_frame` methods.
//!
//! This module has no game-network dependency: it works on plain buffers so
//! the state machine can be exercised offline with encrypted fixtures.

use super::catalog::{Catalog, CatalogEntry, ModelRequest};
use super::chunks::{ChunkReassembler, ModelChunk};
use super::codec::{Reader, Writer};
use super::crypt;
use super::decoder;
use crate::bundle::ModelBundle;
use crate::package::PackageLimits;
use std::collections::HashMap;

/// A model and texture choice broadcast for one entity (S2C packet 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    /// Server entity id, matching the Bukkit entity id in the plugin.
    pub entity: i32,
    /// Catalog model id; `misc/1_alex` and `misc/2_steve` keep the vanilla skin.
    pub model_id: String,
    /// Texture id sent with the selection; empty when the model default wins.
    pub texture_id: String,
    /// The server disabled the model for this entity.
    pub disabled: bool,
    /// A vanilla skin model: do not replace the body geometry.
    pub skin_model: bool,
}

/// S2C 21 player-state packet: flags plus the optional model-switch animation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlayerState {
    pub entity: i32,
    pub flags: i16,
    /// Animation name when `flags & FLAG_MODEL_SWITCH`; empty means stop.
    pub animation: Option<String>,
}

/// Flag bit carried by S2C 21: a model-switch animation follows the flags.
pub const FLAG_MODEL_SWITCH: i16 = 2048;

/// Something the runtime layer should react to after processing one packet.
pub enum SessionEvent<'a> {
    /// Public-key exchange (inner 01) completed; the session key1 is set.
    Handshake,
    /// A catalog packet (inner 3) was decoded and stored.
    Catalog(Catalog),
    /// A reassembled cache decoded into a renderable bundle.
    ModelReady {
        hash1: u64,
        hash2: u64,
        entry: CatalogEntry,
        bundle: &'a ModelBundle,
    },
    /// A reassembled cache could not be verified or decoded.
    ModelRejected {
        hash1: u64,
        hash2: u64,
        error: String,
    },
    /// A set-model-and-texture packet (outer 4) was decoded.
    Selection(Selection),
    /// A player-state packet (outer 21).
    StateNote(PlayerState),
    /// The server reported its protocol version.
    Version(String),
}

/// Online state shared by all entities in one server connection.
pub struct Session {
    /// Session key returned by the server handshake packet (inner 01).
    key1: Option<[u8; crypt::KEY_LENGTH]>,
    /// Next key returned by our pong; the catalog packet is encrypted with it.
    client_next_key: Option<[u8; crypt::KEY_LENGTH]>,
    /// The catalog sent after the pong, retained for its server/client keys.
    catalog: Option<Catalog>,
    entries: HashMap<(u64, u64), CatalogEntry>,
    reassembler: ChunkReassembler,
    bundles: HashMap<(u64, u64), ModelBundle>,
    selections: HashMap<i32, Selection>,
    states: HashMap<i32, PlayerState>,
    /// Whether the pong frame was already sent for this handshake.
    pong_sent: bool,
}

impl Default for Session {
    fn default() -> Self {
        Self::new(PackageLimits::default())
    }
}

impl Session {
    /// Creates an empty session. Decode byte budgets are passed per packet.
    pub fn new(_limits: PackageLimits) -> Self {
        Self {
            key1: None,
            client_next_key: None,
            catalog: None,
            entries: HashMap::new(),
            reassembler: ChunkReassembler::new(),
            bundles: HashMap::new(),
            selections: HashMap::new(),
            states: HashMap::new(),
            pong_sent: false,
        }
    }

    /// Whether the crypto handshake has completed enough to model-sync.
    pub fn handshake_confirmed(&self) -> bool {
        self.key1.is_some()
    }

    /// Processes one wrapped channel payload and returns runtime events.
    ///
    /// Unknown outer packets and unimplemented protocol messages are ignored
    /// without an error; a rejected model becomes a [`SessionEvent::ModelRejected`]
    /// rather than aborting the whole session.
    pub fn handle_payload(
        &mut self,
        raw: &[u8],
        limits: &PackageLimits,
    ) -> Result<Vec<SessionEvent<'_>>, String> {
        let body = super::codec::unwrap_payload(raw)?;
        if body.is_empty() {
            return Ok(Vec::new());
        }
        let outer = body[0];
        let rest = &body[1..];

        match outer {
            super::packets::S2C_VERSION_CHECK => {
                let mut reader = Reader::new(rest);
                let version = reader.read_utf()?;
                Ok(vec![SessionEvent::Version(version)])
            }
            super::packets::S2C_MODEL_SYNC_PAYLOAD => self.handle_container(rest, limits),
            super::packets::S2C_SET_MODEL_AND_TEXTURE => {
                let selection = Self::decode_selection(rest)?;
                self.selections.insert(selection.entity, selection.clone());
                Ok(vec![SessionEvent::Selection(selection)])
            }
            super::packets::S2C_SYNC_PLAYER_STATE => {
                let mut reader = Reader::new(rest);
                let entity = reader.read_var_int()?;
                let flags = reader.read_i16_be()?;
                let animation = if flags & FLAG_MODEL_SWITCH != 0 {
                    Some(reader.read_utf()?)
                } else {
                    None
                };
                let state = PlayerState {
                    entity,
                    flags,
                    animation,
                };
                self.states.insert(entity, state.clone());
                Ok(vec![SessionEvent::StateNote(state)])
            }
            _ => Ok(Vec::new()),
        }
    }

    fn handle_container(
        &mut self,
        body: &[u8],
        limits: &PackageLimits,
    ) -> Result<Vec<SessionEvent<'_>>, String> {
        // Catalog packets use the client next key; chunks use key1; the
        // handshake uses the fixed public key. Integrity failure rejects a
        // candidate before trying the next key.
        let mut plain: Option<Vec<u8>> = None;
        for key in [
            self.key1.as_ref(),
            self.client_next_key.as_ref(),
            Some(&crypt::PUBLIC_KEY),
        ] {
            if let Some(key) = key
                && let Ok(candidate) = crypt::packet_decrypt(body, key)
            {
                plain = Some(candidate);
                break;
            }
        }
        let plain = plain.ok_or("session packet decrypt failed")?;

        let mut reader = Reader::new(&plain);
        reader.skip_garbage_header()?;
        let inner = reader.read_u8()?;

        match inner {
            super::inner::PUBLIC_KEY_EXCHANGE => {
                if plain.len() < crypt::KEY_LENGTH {
                    return Err("handshake packet missing the next session key".into());
                }
                let next = plain[plain.len() - crypt::KEY_LENGTH..].to_vec();
                let key: [u8; crypt::KEY_LENGTH] =
                    next.try_into().map_err(|_| "session key size mismatch")?;
                self.key1 = Some(key);
                Ok(vec![SessionEvent::Handshake])
            }
            super::inner::CATALOG => {
                let catalog = Catalog::decode(&plain)?;
                self.entries = catalog
                    .entries
                    .iter()
                    .map(|entry| ((entry.hash1, entry.hash2), entry.clone()))
                    .collect();
                self.catalog = Some(catalog.clone());
                Ok(vec![SessionEvent::Catalog(catalog)])
            }
            super::inner::MODEL_CHUNK => {
                let chunk = ModelChunk::decode(&plain)?;
                let hash = (chunk.hash1, chunk.hash2);
                let Some(server_cache) = self.reassembler.push(chunk)? else {
                    return Ok(Vec::new());
                };
                match self.install_cache(hash.0, hash.1, server_cache, limits) {
                    Ok((entry, bundle)) => Ok(vec![SessionEvent::ModelReady {
                        hash1: hash.0,
                        hash2: hash.1,
                        entry,
                        bundle,
                    }]),
                    Err(error) => Ok(vec![SessionEvent::ModelRejected {
                        hash1: hash.0,
                        hash2: hash.1,
                        error,
                    }]),
                }
            }
            _ => Ok(Vec::new()),
        }
    }

    fn install_cache(
        &mut self,
        hash1: u64,
        hash2: u64,
        server_cache: Vec<u8>,
        limits: &PackageLimits,
    ) -> Result<(CatalogEntry, &ModelBundle), String> {
        let catalog = self
            .catalog
            .as_ref()
            .ok_or("model cache arrived before catalog")?;
        let entry = self
            .entries
            .get(&(hash1, hash2))
            .cloned()
            .ok_or("cache hash pair has no catalog entry")?;

        if !crypt::verify_server_cache(&server_cache, hash1, hash2) {
            return Err("server cache signature mismatch".into());
        }
        let client_cache = crypt::transcode_server_to_client(
            &server_cache,
            &catalog.server_key,
            &catalog.client_key,
            hash1,
            hash2,
        )?;
        let frame = crypt::read_client_cache_frame(&client_cache, &catalog.client_key)?;
        let bundle = decoder::model_from_cache_frame(&frame, *limits)?;

        self.bundles.insert((hash1, hash2), bundle);
        Ok((entry, self.bundles.get(&(hash1, hash2)).unwrap()))
    }

    fn decode_selection(body: &[u8]) -> Result<Selection, String> {
        let mut reader = Reader::new(body);
        let entity = reader.read_var_int()?;
        let model_id = reader.read_utf()?;
        let texture_id = reader.read_utf()?;
        let disabled = reader.read_bool()?;
        // Embedded SyncPlayerState: entity id then a zero flags short.
        let _embedded_entity = reader.read_var_int()?;
        let _embedded_flags = reader.read_i16_be()?;
        let skin_model = model_id.starts_with("misc/");
        Ok(Selection {
            entity,
            model_id,
            texture_id,
            disabled,
            skin_model,
        })
    }

    /// Builds the encrypted pong (C2S container 2, inner 02) once per
    /// handshake. Returns `None` before the handshake or after the first pong.
    pub fn pong_frame(&mut self) -> Option<Vec<u8>> {
        let key1 = self.key1?;
        if self.pong_sent {
            return None;
        }

        let mut writer = Writer::new();
        writer.write_garbage_header(&[0u8; super::GARBAGE_MIN]);
        writer.write_u8(super::inner::PUBLIC_KEY_PONG);
        let encrypted = crypt::packet_encrypt(&writer.into_vec(), &key1, true);
        self.client_next_key = encrypted.next_key;
        self.pong_sent = true;

        let mut frame = Vec::new();
        frame.push(super::packets::C2S_MODEL_SYNC_PAYLOAD);
        frame.extend(encrypted.data);
        Some(frame)
    }

    /// Builds an encrypted model request (C2S container 2, inner 04).
    pub fn request_frame(&self, request: &ModelRequest) -> Option<Vec<u8>> {
        let key1 = self.key1?;
        let plain = request.encode(&[0u8; super::GARBAGE_MIN]);
        let encrypted = crypt::packet_encrypt(&plain, &key1, false);

        let mut frame = Vec::new();
        frame.push(super::packets::C2S_MODEL_SYNC_PAYLOAD);
        frame.extend(encrypted.data);
        Some(frame)
    }

    /// Builds the plaintext version report (C2S 52).
    pub fn version_report_frame() -> Vec<u8> {
        let mut writer = Writer::new();
        writer.write_u8(super::packets::C2S_VERSION_CHECK);
        writer.write_utf(super::VERSION);
        writer.into_vec()
    }

    /// Builds the plaintext model-switch frame (C2S 5): model id then texture id.
    pub fn switch_model_frame(model_id: &str, texture_id: &str) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.write_u8(super::packets::C2S_REQUEST_SWITCH_MODEL);
        writer.write_utf(model_id);
        writer.write_utf(texture_id);
        writer.into_vec()
    }

    /// Builds the plaintext animation frame (C2S 7): clip index, category and
    /// optional entity id; omit the entity id for ordinary players.
    pub fn play_animation_frame(
        animation_index: i32,
        category: &str,
        entity: Option<i32>,
    ) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.write_u8(super::packets::C2S_PLAY_ANIMATION);
        writer.write_var_int(animation_index);
        writer.write_utf(category);
        if let Some(entity) = entity {
            writer.write_var_int(entity);
        }
        writer.into_vec()
    }

    /// A stored selection for an entity, if present.
    pub fn selection(&self, entity: i32) -> Option<&Selection> {
        self.selections.get(&entity)
    }

    /// All stored selections, for runtime-side install matching.
    pub fn selections(&self) -> &HashMap<i32, Selection> {
        &self.selections
    }

    /// A decoded bundle for a hash pair, if present.
    pub fn bundle(&self, hash1: u64, hash2: u64) -> Option<&ModelBundle> {
        self.bundles.get(&(hash1, hash2))
    }

    /// Catalog entry matching a model id, if present.
    pub fn entry_by_model_id(&self, model_id: &str) -> Option<&CatalogEntry> {
        self.entries
            .values()
            .find(|entry| entry.model_id == model_id)
    }

    /// Decoded bundle for a model id, resolved through the catalog entry.
    pub fn bundle_for_model(&self, model_id: &str) -> Option<&ModelBundle> {
        let entry = self.entry_by_model_id(model_id)?;
        self.bundles.get(&(entry.hash1, entry.hash2))
    }

    /// A stored player-state packet for an entity, if present.
    pub fn state(&self, entity: i32) -> Option<&PlayerState> {
        self.states.get(&entity)
    }

    /// A catalog entry for a hash pair, if present.
    pub fn entry(&self, hash1: u64, hash2: u64) -> Option<&CatalogEntry> {
        self.entries.get(&(hash1, hash2))
    }

    /// Whether chunks for a hash pair are still outstanding.
    pub fn is_pending(&self, hash1: u64, hash2: u64) -> bool {
        self.reassembler.is_pending(hash1, hash2)
    }

    /// Clears all keys, catalog, in-flight chunks, bundles and selections.
    /// Called on disconnect, dimension change or server switch.
    pub fn reset(&mut self) {
        self.key1 = None;
        self.client_next_key = None;
        self.catalog = None;
        self.entries.clear();
        self.reassembler = ChunkReassembler::new();
        self.bundles.clear();
        self.selections.clear();
        self.states.clear();
        self.pong_sent = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn garbage() -> [u8; 16] {
        [7u8; super::super::GARBAGE_MIN]
    }

    fn wrap(payload: &[u8]) -> Vec<u8> {
        super::super::codec::wrap_payload(payload)
    }

    #[test]
    fn records_server_version() {
        let mut writer = Writer::new();
        writer.write_u8(super::super::packets::S2C_VERSION_CHECK);
        writer.write_utf(super::super::VERSION);
        let mut session = Session::default();

        let events = session
            .handle_payload(&wrap(&writer.into_vec()), &Default::default())
            .unwrap();
        match events.as_slice() {
            [SessionEvent::Version(version)] => assert_eq!(version, super::super::VERSION),
            _other => panic!("unexpected events"),
        }
    }

    #[test]
    fn handshake_stores_key_and_pong_is_sent_once() {
        let garbage_bytes = garbage();
        let mut inner = Writer::new();
        inner.write_garbage_header(&garbage_bytes);
        inner.write_u8(super::super::inner::PUBLIC_KEY_EXCHANGE);
        let encrypted = crypt::packet_encrypt(&inner.into_vec(), &crypt::PUBLIC_KEY, true);

        let mut frame = Vec::new();
        frame.push(super::super::packets::S2C_MODEL_SYNC_PAYLOAD);
        frame.extend(encrypted.data);

        let mut session = Session::default();
        let events = session
            .handle_payload(&wrap(&frame), &Default::default())
            .unwrap();
        assert!(matches!(events.as_slice(), [SessionEvent::Handshake]));
        assert!(session.handshake_confirmed());

        let pong = session.pong_frame().expect("first pong frame");
        assert!(session.pong_frame().is_none());

        let key1 = session.key1.expect("key1 set");
        let plain = crypt::packet_decrypt(&pong[1..], &key1).unwrap();
        let mut reader = Reader::new(&plain);
        reader.skip_garbage_header().unwrap();
        assert_eq!(
            reader.read_u8().unwrap(),
            super::super::inner::PUBLIC_KEY_PONG
        );
        assert!(plain.len() > crypt::KEY_LENGTH);
    }

    #[test]
    fn catalog_decoders_into_entry_registry() {
        let session_key = crypt::next_session_key();
        let server_key = crypt::next_session_key();
        let client_key = crypt::client_key();
        let model_id = "bedwars:skeleton";
        let (hash1, hash2) = crypt::calculate_model_hashes(model_id, &server_key);
        let entry = CatalogEntry {
            hash1,
            hash2,
            model_id: model_id.into(),
            is_auth: false,
            is_custom_skin_model: false,
            version: 1,
        };
        let catalog_bytes = Catalog::encode(
            0,
            &server_key,
            &client_key,
            std::slice::from_ref(&entry),
            &[],
            &garbage(),
        );
        let encrypted = crypt::packet_encrypt(&catalog_bytes, &session_key, false);

        let mut frame = Vec::new();
        frame.push(super::super::packets::S2C_MODEL_SYNC_PAYLOAD);
        frame.extend(encrypted.data);

        let mut session = Session {
            key1: Some(session_key),
            ..Default::default()
        };
        let events = session
            .handle_payload(&wrap(&frame), &Default::default())
            .unwrap();
        let SessionEvent::Catalog(catalog) = &events[0] else {
            panic!("catalog event missing")
        };
        assert_eq!(catalog.entries.len(), 1);
        assert!(session.entry(hash1, hash2).is_some());
    }

    #[test]
    fn selection_maps_vanilla_skin_models() {
        let mut writer = Writer::new();
        writer.write_u8(super::super::packets::S2C_SET_MODEL_AND_TEXTURE);
        writer.write_var_int(42);
        writer.write_utf("misc/1_alex");
        writer.write_utf("");
        writer.write_bool(false);
        writer.write_var_int(42);
        writer.write_i16_be(0);

        let mut session = Session::default();
        let events = session
            .handle_payload(&wrap(&writer.into_vec()), &Default::default())
            .unwrap();
        let SessionEvent::Selection(selection) = &events[0] else {
            panic!("selection missing")
        };
        assert_eq!(selection.entity, 42);
        assert!(selection.skin_model);
        assert!(!selection.disabled);
        assert!(session.selection(42).unwrap().skin_model);
    }

    #[test]
    fn state_note_records_entity_flags_and_animation() {
        let mut writer = Writer::new();
        writer.write_u8(super::super::packets::S2C_SYNC_PLAYER_STATE);
        writer.write_var_int(7);
        writer.write_i16_be(FLAG_MODEL_SWITCH);
        writer.write_utf("wave");

        let mut session = Session::default();
        let events = session
            .handle_payload(&wrap(&writer.into_vec()), &Default::default())
            .unwrap();
        let SessionEvent::StateNote(state) = &events[0] else {
            panic!("state note missing")
        };
        assert_eq!(state.entity, 7);
        assert_eq!(state.flags, FLAG_MODEL_SWITCH);
        assert_eq!(state.animation.as_deref(), Some("wave"));
        assert_eq!(session.state(7).unwrap().animation.as_deref(), Some("wave"));

        // A packet without the switch flag carries no animation field.
        let mut plain = Writer::new();
        plain.write_u8(super::super::packets::S2C_SYNC_PLAYER_STATE);
        plain.write_var_int(9);
        plain.write_i16_be(0);
        let events = session
            .handle_payload(&wrap(&plain.into_vec()), &Default::default())
            .unwrap();
        let SessionEvent::StateNote(no_anim) = &events[0] else {
            panic!("state note missing")
        };
        assert!(no_anim.animation.is_none());
    }

    #[test]
    fn outbound_switch_and_animation_frames_match_protocol() {
        let switch = Session::switch_model_frame("bedwars:skeleton", "default");
        let mut reader = Reader::new(&switch);
        assert_eq!(
            reader.read_u8().unwrap(),
            super::super::packets::C2S_REQUEST_SWITCH_MODEL
        );
        assert_eq!(reader.read_utf().unwrap(), "bedwars:skeleton");
        assert_eq!(reader.read_utf().unwrap(), "default");

        let anim = Session::play_animation_frame(2, "main", Some(42));
        let mut reader = Reader::new(&anim);
        assert_eq!(
            reader.read_u8().unwrap(),
            super::super::packets::C2S_PLAY_ANIMATION
        );
        assert_eq!(reader.read_var_int().unwrap(), 2);
        assert_eq!(reader.read_utf().unwrap(), "main");
        assert_eq!(reader.read_var_int().unwrap(), 42);

        let anim_self = Session::play_animation_frame(2, "main", None);
        let mut reader = Reader::new(&anim_self);
        assert_eq!(
            reader.read_u8().unwrap(),
            super::super::packets::C2S_PLAY_ANIMATION
        );
        assert_eq!(reader.read_var_int().unwrap(), 2);
        assert_eq!(reader.read_utf().unwrap(), "main");
        assert_eq!(reader.remaining(), 0);
    }

    #[test]
    fn rejected_cache_emits_event_without_aborting_session() {
        let session_key = crypt::next_session_key();
        let server_key = crypt::next_session_key();
        let client_key = crypt::client_key();
        let model_id = "bedwars:guard";
        let (hash1, hash2) = crypt::calculate_model_hashes(model_id, &server_key);
        let entry = CatalogEntry {
            hash1,
            hash2,
            model_id: model_id.into(),
            is_auth: false,
            is_custom_skin_model: false,
            version: 1,
        };
        let catalog_bytes = Catalog::encode(0, &server_key, &client_key, &[entry], &[], &garbage());
        let catalog_encrypted = crypt::packet_encrypt(&catalog_bytes, &session_key, false);
        let mut catalog_frame = Vec::new();
        catalog_frame.push(super::super::packets::S2C_MODEL_SYNC_PAYLOAD);
        catalog_frame.extend(catalog_encrypted.data);

        let mut session = Session {
            key1: Some(session_key),
            ..Default::default()
        };
        session
            .handle_payload(&wrap(&catalog_frame), &Default::default())
            .unwrap();

        let chunk = ModelChunk {
            hash1,
            hash2,
            total_size: 8,
            offset: 0,
            payload: vec![1, 2, 3, 4, 5, 6, 7, 8],
        };
        let chunk_bytes = chunk.encode(&garbage());
        let chunk_encrypted = crypt::packet_encrypt(&chunk_bytes, &session_key, false);
        let mut chunk_frame = Vec::new();
        chunk_frame.push(super::super::packets::S2C_MODEL_SYNC_PAYLOAD);
        chunk_frame.extend(chunk_encrypted.data);

        let events = session
            .handle_payload(&wrap(&chunk_frame), &Default::default())
            .unwrap();
        assert!(matches!(events[0], SessionEvent::ModelRejected { .. }));
        assert!(!session.is_pending(hash1, hash2));
    }

    #[test]
    fn reset_clears_keys_registry_and_selections() {
        let mut session = Session {
            key1: Some(crypt::next_session_key()),
            ..Default::default()
        };
        session.selections.insert(
            42,
            Selection {
                entity: 42,
                model_id: "m:m".into(),
                texture_id: String::new(),
                disabled: false,
                skin_model: false,
            },
        );

        session.reset();
        assert!(!session.handshake_confirmed());
        assert!(session.selection(42).is_none());
        assert!(session.pong_frame().is_none());
    }

    #[test]
    fn mock_server_drives_handshake_catalog_request_selection_and_state() {
        // Server side: public-key exchange, then it keeps the returned key1.
        let mut begin_inner = Writer::new();
        begin_inner.write_garbage_header(&garbage());
        begin_inner.write_u8(super::super::inner::PUBLIC_KEY_EXCHANGE);
        let begin = crypt::packet_encrypt(&begin_inner.into_vec(), &crypt::PUBLIC_KEY, true);
        let key1 = begin.next_key.expect("server handshake next key");
        let mut begin_frame = Vec::new();
        begin_frame.push(super::super::packets::S2C_MODEL_SYNC_PAYLOAD);
        begin_frame.extend(begin.data);

        let mut session = Session::default();
        let events = session
            .handle_payload(&wrap(&begin_frame), &Default::default())
            .unwrap();
        assert!(matches!(events.as_slice(), [SessionEvent::Handshake]));

        // Client pong carries the server's next key in its trailing plaintext.
        let pong = session.pong_frame().expect("first pong frame");
        let pong_plain = crypt::packet_decrypt(&pong[1..], &key1).unwrap();
        let client_next: [u8; crypt::KEY_LENGTH] = pong_plain
            [pong_plain.len() - crypt::KEY_LENGTH..]
            .try_into()
            .unwrap();

        // Server replies with the catalog encrypted to that next key.
        let server_key = crypt::next_session_key();
        let client_key = crypt::client_key();
        let model_id = "mock:skeleton";
        let (hash1, hash2) = crypt::calculate_model_hashes(model_id, &server_key);
        let entry = CatalogEntry {
            hash1,
            hash2,
            model_id: model_id.into(),
            is_auth: false,
            is_custom_skin_model: false,
            version: 32,
        };
        let catalog_bytes = Catalog::encode(
            0,
            &server_key,
            &client_key,
            std::slice::from_ref(&entry),
            &[],
            &garbage(),
        );
        let catalog_encrypted = crypt::packet_encrypt(&catalog_bytes, &client_next, false);
        let mut catalog_frame = Vec::new();
        catalog_frame.push(super::super::packets::S2C_MODEL_SYNC_PAYLOAD);
        catalog_frame.extend(catalog_encrypted.data);
        let events = session
            .handle_payload(&wrap(&catalog_frame), &Default::default())
            .unwrap();
        assert!(matches!(events.as_slice(), [SessionEvent::Catalog(_)]));

        // Client request is encrypted with key1 and the server can decode it.
        let request = session
            .request_frame(&ModelRequest {
                pairs: vec![(hash1, hash2)],
            })
            .expect("model request frame");
        let request_plain = crypt::packet_decrypt(&request[1..], &key1).unwrap();
        let decoded_request = ModelRequest::decode(&request_plain).unwrap();
        assert_eq!(decoded_request.pairs, vec![(hash1, hash2)]);

        // Plaintext selection packet reaches the session registry.
        let mut selection = Writer::new();
        selection.write_u8(super::super::packets::S2C_SET_MODEL_AND_TEXTURE);
        selection.write_var_int(150);
        selection.write_utf(model_id);
        selection.write_utf("default");
        selection.write_bool(false);
        selection.write_var_int(150);
        selection.write_i16_be(0);
        let events = session
            .handle_payload(&wrap(&selection.into_vec()), &Default::default())
            .unwrap();
        assert!(matches!(events.as_slice(), [SessionEvent::Selection(_)]));
        let stored = session.selection(150).unwrap();
        assert_eq!(stored.model_id, model_id);
        assert_eq!(stored.texture_id, "default");
        assert!(!stored.disabled);

        // State packet with an animation name is stored as well.
        let mut state = Writer::new();
        state.write_u8(super::super::packets::S2C_SYNC_PLAYER_STATE);
        state.write_var_int(150);
        state.write_i16_be(FLAG_MODEL_SWITCH);
        state.write_utf("wave");
        let events = session
            .handle_payload(&wrap(&state.into_vec()), &Default::default())
            .unwrap();
        assert!(matches!(events.as_slice(), [SessionEvent::StateNote(_)]));
        assert_eq!(session.state(150).unwrap().animation.as_deref(), Some("wave"));

        // Version report stays plaintext and uses the channel version.
        let report = Session::version_report_frame();
        let mut reader = Reader::new(&report);
        assert_eq!(
            reader.read_u8().unwrap(),
            super::super::packets::C2S_VERSION_CHECK
        );
        assert_eq!(reader.read_utf().unwrap(), super::super::VERSION);
    }
}
