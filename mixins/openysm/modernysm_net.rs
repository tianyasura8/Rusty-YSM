//! Routes ModernYSM channel payloads between the Horizon game session and the
//! runtime session state machine. Only `yes_steve_model:2_6_0` CustomPayload
//! packets are inspected; every other packet falls through untouched.
use openysm_runtime::modernysm;

fn modernysm_packet(
    game: &mut crate::game::Game<'_>,
    packet: &horizon_protocol::packets::play::Clientbound,
) {
    let horizon_protocol::packets::play::Clientbound::CustomPayload(payload) = packet else {
        return;
    };
    if payload.channel != modernysm::CHANNEL {
        return;
    }

    let frames = horizon_client::mobs::render::openysm::modernysm_receive(&payload.data);
    for frame in frames {
        game.send(horizon_protocol::packets::play::Serverbound::CustomPayload(
            horizon_protocol::packets::configuration::CustomPayload {
                channel: modernysm::CHANNEL.to_string(),
                data: frame,
            },
        ));
    }
}
