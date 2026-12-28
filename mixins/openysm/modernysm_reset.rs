// Clears the ModernYSM session, installed remote models and bundle texture
// when the client leaves a server or returns to the title screen.
fn modernysm_leave_server(game: &mut crate::game::Game<'_>) {
    let _ = game;
    horizon_client::mobs::render::openysm::modernysm_reset();
}
