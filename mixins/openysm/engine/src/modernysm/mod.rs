//! ModernYSM / OpenYSM 2.6.0 protocol adaptation for the engine runtime.
//!
//! Stage P1 covers the offline wire codec and session/server-cache crypto;
//! the game network layer, catalog and chunk reassembly are added in later
//! stages and intentionally do not appear here.

pub mod catalog;
pub mod chunks;
pub mod codec;
pub mod crypt;
pub mod decoder;
pub mod session;

pub use session::{PlayerState, Selection, Session, SessionEvent};

/// Plugin channel name, hardcoded by the official 2.6.0 client.
pub const CHANNEL: &str = "yes_steve_model:2_6_0";

/// Protocol version string exchanged in the version-check handshake.
pub const VERSION: &str = "2.6.0";

/// Maximum payload bytes per model chunk.
pub const MAX_CHUNK_BYTES: usize = 32_000;

/// Garbage header minimum length.
pub const GARBAGE_MIN: usize = 16;

/// Extra random range added to [`GARBAGE_MIN`] for the garbage header length.
pub const GARBAGE_RANDOM_RANGE: usize = 48;

/// Outer packet discriminators (plaintext layer).
pub mod packets {
    pub const S2C_MODEL_SYNC_PAYLOAD: u8 = 1;
    pub const C2S_MODEL_SYNC_PAYLOAD: u8 = 2;
    pub const S2C_EXECUTE_MOLANG: u8 = 3;
    pub const S2C_SET_MODEL_AND_TEXTURE: u8 = 4;
    pub const C2S_REQUEST_SWITCH_MODEL: u8 = 5;
    pub const S2C_SYNC_AUTH_MODELS: u8 = 6;
    pub const C2S_PLAY_ANIMATION: u8 = 7;
    pub const S2C_SYNC_STAR_MODELS: u8 = 8;
    pub const C2S_SET_STAR_MODEL: u8 = 9;
    pub const C2S_COMPLETE_FEEDBACK: u8 = 15;
    pub const S2C_SYNC_PROJECTILE_MODEL: u8 = 16;
    pub const C2S_REQUEST_EXECUTE_MOLANG: u8 = 17;
    pub const C2S_SYNC_ANIMATION_EXPRESSION: u8 = 18;
    pub const S2C_SYNC_ANIMATION_EXPRESSION: u8 = 19;
    pub const S2C_SYNC_PLAYER_STATE: u8 = 21;
    pub const S2C_SYNC_VEHICLE_MODEL: u8 = 22;
    pub const C2S_SWING_ARM: u8 = 23;
    pub const S2C_VERSION_CHECK: u8 = 51;
    pub const C2S_VERSION_CHECK: u8 = 52;
    pub const C2S_MODEL_UPLOAD_START: u8 = 70;
    pub const S2C_MODEL_UPLOAD_START: u8 = 71;
    pub const C2S_MODEL_UPLOAD_CHUNK: u8 = 72;
    pub const C2S_MODEL_UPLOAD_FINISH: u8 = 73;
    pub const S2C_MODEL_UPLOAD_RESULT: u8 = 74;
}

/// Packet discriminators inside the encrypted model-sync container.
pub mod inner {
    pub const PUBLIC_KEY_EXCHANGE: u8 = 0x01;
    pub const PUBLIC_KEY_PONG: u8 = 0x02;
    pub const CATALOG: u8 = 3;
    pub const REQUEST_MODELS: u8 = 4;
    pub const MODEL_CHUNK: u8 = 5;
}
