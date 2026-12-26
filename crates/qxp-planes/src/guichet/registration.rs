//! Registration mode and single-use invites, set by the operator through
//! the admin API. Only the hash of an
//! invite is stored, and it is spent apart from the account write.

use std::sync::atomic::Ordering;

use qxp_wire::body::ErrorCode;
use serde::{Deserialize, Serialize};

use super::Guichet;
use crate::{today, PlaneResult};

/// Most invites drawn by one request, and longest validity.
pub const MAX_INVITES_PER_REQUEST: u32 = 100;
pub const MAX_INVITE_DAYS: u32 = 30;
pub const INVITE_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegistrationMode {
    Open = 0,
    Invite = 1,
    Closed = 2,
}

impl RegistrationMode {
    fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Open,
            1 => Self::Invite,
            // An unknown value fails closed.
            _ => Self::Closed,
        }
    }
}

fn invite_hash(token: &[u8]) -> [u8; 32] {
    qxp_core::kdf::sha256(&[b"qxp/invite/v1", token])
}

fn day_i32(day: u32) -> i32 {
    i32::try_from(day).unwrap_or(i32::MAX)
}

impl Guichet {
    #[must_use]
    pub fn registration_mode(&self) -> RegistrationMode {
        RegistrationMode::from_code(self.registration.load(Ordering::Relaxed))
    }

    pub async fn set_registration_mode(&self, mode: RegistrationMode) -> PlaneResult<()> {
        sqlx::query("UPDATE settings SET registration = $1")
            .bind(mode as i16)
            .execute(&self.pool)
            .await?;
        self.registration.store(mode as u8, Ordering::Relaxed);
        Ok(())
    }

    /// Draws `count` fresh invites valid `days` days (today included);
    /// the tokens are returned once and only their hashes are kept.
    pub async fn issue_invites(&self, count: u32, days: u32) -> PlaneResult<Vec<[u8; INVITE_LEN]>> {
        let count = count.clamp(1, MAX_INVITES_PER_REQUEST);
        let expires = today().saturating_add(days.clamp(1, MAX_INVITE_DAYS) - 1);
        let mut tokens = Vec::new();
        let mut tx = self.pool.begin().await?;
        for _ in 0..count {
            let token = qxp_core::kdf::random::<INVITE_LEN>()?;
            sqlx::query("INSERT INTO invites (hash, expires_day) VALUES ($1, $2)")
                .bind(&invite_hash(&token)[..])
                .bind(day_i32(expires))
                .execute(&mut *tx)
                .await?;
            tokens.push(token);
        }
        tx.commit().await?;
        Ok(tokens)
    }

    /// Revokes every outstanding invite; returns how many.
    pub async fn revoke_invites(&self) -> PlaneResult<u64> {
        Ok(sqlx::query("DELETE FROM invites").execute(&self.pool).await?.rows_affected())
    }

    pub async fn outstanding_invites(&self) -> PlaneResult<i64> {
        Ok(sqlx::query_scalar("SELECT count(*) FROM invites WHERE expires_day >= $1")
            .bind(day_i32(today()))
            .fetch_one(&self.pool)
            .await?)
    }

    /// Spends a valid invite (its own statement, never the account's
    /// transaction).
    pub(crate) async fn spend_invite(&self, token: &[u8]) -> Result<(), ErrorCode> {
        if token.len() != INVITE_LEN {
            return Err(ErrorCode::Unauthorized);
        }
        let spent = sqlx::query("DELETE FROM invites WHERE hash = $1 AND expires_day >= $2")
            .bind(&invite_hash(token)[..])
            .bind(day_i32(today()))
            .execute(&self.pool)
            .await
            .map_err(|_| ErrorCode::Unavailable)?;
        if spent.rows_affected() == 1 {
            Ok(())
        } else {
            Err(ErrorCode::Unauthorized)
        }
    }
}
