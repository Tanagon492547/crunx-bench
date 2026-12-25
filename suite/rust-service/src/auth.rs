// Account authentication and query helpers.

pub struct AccountBalance {
    pub account_id: i64,
    pub balance_cents: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    MissingToken,
    InvalidToken,
}

/// Constant-time token comparison to avoid timing side-channels.
pub fn verify_token_ct(expected: &[u8], provided: &[u8]) -> Result<(), AuthError> {
    if provided.is_empty() {
        return Err(AuthError::MissingToken);
    }
    if expected.len() != provided.len() {
        return Err(AuthError::InvalidToken);
    }
    let mut diff: u8 = 0;
    for (a, b) in expected.iter().zip(provided.iter()) {
        diff |= a ^ b;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(AuthError::InvalidToken)
    }
}

/// Safe parameterized query descriptor using positional bind parameter ($1).
pub fn build_balance_query(account_id: i64) -> (&'static str, i64) {
    ("SELECT account_id, balance_cents FROM accounts WHERE account_id = $1", account_id)
}
