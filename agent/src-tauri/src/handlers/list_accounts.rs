// GET /v1/list_accounts — drives the browser-side account picker.
//
// Returns metadata for every enrolled account on this Windows user. The
// response intentionally carries NO secret bytes — just the identifiers a UI
// needs to render a Google-style "Choose an account" picker. The actual
// signing key never leaves the agent.
//
// Why GET (and not POST)? It's read-only metadata and we want the demo to be
// able to populate the picker on page load without burning a Hello prompt.

use axum::extract::State;
use axum::Json;
use serde::Serialize;

use crate::error::AgentError;
use crate::state::AppState;
use crate::storage::AccountSummary;

#[derive(Debug, Serialize)]
pub struct ListAccountsResponse {
    pub accounts: Vec<AccountSummary>,
}

pub async fn handler(
    State(state): State<AppState>,
) -> Result<Json<ListAccountsResponse>, AgentError> {
    let accounts = state
        .key_store
        .list_accounts()
        .map_err(|e| AgentError::Internal(format!("list_accounts failed: {e}")))?;

    tracing::debug!(count = accounts.len(), "Listing enrolled accounts");
    Ok(Json(ListAccountsResponse { accounts }))
}
