// HTTP handlers for the localhost agent.
// Each module exposes an axum handler for a single endpoint.

pub mod authenticate;
pub mod enroll;
pub mod health;
pub mod list_accounts;
pub mod presence;
pub mod sdk_challenge;
pub mod sdk_setup;
pub mod uak;
