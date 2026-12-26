//! The Poste request plane: one reused connection within the privacy profile, write-once objects.

use qxp_wire::body::{
    ErrorCode, Object, ObjectDelete, ObjectGet, ObjectPut, ObjectPutAck,
    OBJECT_DELETE_LEN, OBJECT_GET_LEN,
};
use qxp_wire::{op, Plane};

use super::rpc::{Response, Rpc};
use super::Client;
use crate::envelope::{ObjectUpload, SealedObject};
use crate::tokens::Context;
use crate::{CoreError, Result};
use super::messaging::*;

impl Client {
    // ---- Poste request plane -------------------------------------------------

    /// One request on the Poste request plane. The connection is reused
    /// within the limits of the privacy profile. A request on
    /// a reused connection that fails at the transport level (the Poste
    /// restarted, the network changed) is sent once more on a fresh
    /// connection: every request of this plane is safe to repeat (deposits
    /// carry their id; see the callers for objects).
    pub(crate) async fn poste_call(&mut self, code: u8, body: &[u8]) -> Result<Response> {
        self.poste_call_many(code, body, 1).await?.pop().ok_or(CoreError::Invalid)
    }

    /// [`Self::poste_call`] for a request answered by up to `max` records
    /// (`Rpc::call_until_end`).
    pub(crate) async fn poste_call_many(&mut self, code: u8, body: &[u8], max: usize) -> Result<Vec<Response>> {
        let reused = self.poste.is_some() && self.poste_reusable();
        match self.poste_exchange(code, body, max).await {
            Err(e) if reused && is_transport(&e) => self.poste_exchange(code, body, max).await,
            other => other,
        }
    }

    pub(super) fn poste_reusable(&self) -> bool {
        let (max_uses, max_age) = self.config.poste_reuse_under(self.privacy_profile());
        let now = self.now();
        matches!(&self.poste,
            Some((_, uses, opened, used)) if *uses < max_uses && now.saturating_sub(*opened) < max_age
                && now.saturating_sub(*used) < POSTE_MAX_IDLE_MS)
    }

    /// Opens a request channel unless the current one still serves.
    pub(super) async fn ready_poste(&mut self) -> Result<()> {
        let closed = match self.poste.as_mut() {
            Some((rpc, ..)) => rpc.closed_while_idle().await,
            None => false,
        };
        if closed || !self.poste_reusable() {
            self.reopen_poste().await?;
        }
        Ok(())
    }

    /// A new request channel in place of the current one; its `WELCOME`
    /// brings the server's clock.
    pub(super) async fn reopen_poste(&mut self) -> Result<()> {
        if let Some((old, ..)) = self.poste.take() {
            old.close().await;
        }
        let rpc = Rpc::open(self.platform.as_ref(), &self.config.poste_rpc_url, Plane::Poste, &self.keys.poste).await?;
        self.note_welcome(&rpc.welcome);
        let now = self.now();
        self.poste = Some((rpc, 0, now, now));
        self.typing.prepaid = 0;
        Ok(())
    }

    pub(super) async fn poste_call_once(&mut self, code: u8, body: &[u8]) -> Result<Response> {
        self.poste_exchange(code, body, 1).await?.pop().ok_or(CoreError::Invalid)
    }

    async fn poste_exchange(&mut self, code: u8, body: &[u8], max: usize) -> Result<Vec<Response>> {
        let now = self.now();
        self.ready_poste().await?;
        let (rpc, uses, _, used) = self.poste.as_mut().ok_or(CoreError::Network("no connection"))?;
        *uses += 1;
        *used = now;
        let result = rpc.call_until_end(code, body, max).await;
        // After anything but a clean error answer the channel state is
        // unknown: never reuse it. A used-up connection is closed at once
        // rather than left idle.
        if !matches!(&result, Ok(_) | Err(CoreError::Remote(_))) || !self.poste_reusable() {
            if let Some((old, ..)) = self.poste.take() {
                old.close().await;
            }
        }
        result
    }

    /// Closes the Poste request connection, if any.
    pub async fn close_connections(&mut self) {
        if let Some((rpc, ..)) = self.poste.take() {
            rpc.close().await;
        }
    }

    pub(crate) async fn object_put(&mut self, sealed: &SealedObject, ttl_hours: u16, max_reads: u16) -> Result<()> {
        self.put_object(&sealed.upload(), ttl_hours, max_reads).await
    }

    pub(crate) async fn put_object(&mut self, object: &ObjectUpload<'_>, ttl_hours: u16, max_reads: u16) -> Result<()> {
        let class = object.class;
        let len = ObjectPut::encoded_len(class).ok_or(CoreError::TooLarge)?;
        let mut retried = false;
        loop {
            let token = self.take_token(Context::ObjectPut).await?;
            let mut body = vec![0u8; len];
            ObjectPut {
                id: object.id,
                class,
                ttl_hours,
                max_reads,
                read_cap_hash: &object.read_cap_hash,
                delete_cap_hash: &object.delete_cap_hash,
                token: &token,
                content: object.content,
            }
            .encode(&mut body)?;
            let reused = self.poste.is_some() && self.poste_reusable();
            let response = match self.poste_call_once(op::OBJECT_PUT, &body).await {
                Ok(r) => r,
                // Lost connection: once more on a fresh one, with a fresh
                // token (the first may have been spent).
                Err(e) if reused && !retried && is_transport(&e) => {
                    retried = true;
                    continue;
                }
                // Write-once with an unguessable id: after a retry, a
                // conflict means the first attempt stored it.
                Err(CoreError::Remote(code)) if retried && code == ErrorCode::Conflict as u16 => return Ok(()),
                Err(e) => return Err(e),
            };
            if response.op != op::OBJECT_PUT_ACK {
                return Err(CoreError::Invalid);
            }
            let ack = ObjectPutAck::decode(&response.body)?;
            if &ack.id != object.id {
                return Err(CoreError::Invalid);
            }
            return Ok(());
        }
    }

    pub(crate) async fn object_get(&mut self, id: &[u8; 32], read_cap: &[u8; 32]) -> Result<(u8, Vec<u8>)> {
        let mut retried = false;
        loop {
            let token = self.take_token(Context::ObjectGet).await?;
            let mut body = [0u8; OBJECT_GET_LEN];
            ObjectGet {
                id,
                read_cap,
                token: &token,
            }
            .encode(&mut body)?;
            let reused = self.poste.is_some() && self.poste_reusable();
            let response = match self.poste_call_once(op::OBJECT_GET, &body).await {
                Ok(r) => r,
                Err(e) if reused && !retried && is_transport(&e) => {
                    retried = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if response.op != op::OBJECT {
                return Err(CoreError::Invalid);
            }
            let object = Object::decode(&response.body)?;
            if object.id != id {
                return Err(CoreError::Invalid);
            }
            return Ok((object.class, object.content.to_vec()));
        }
    }

    pub(crate) async fn object_delete(&mut self, id: &[u8; 32], delete_cap: &[u8; 32]) -> Result<()> {
        let mut body = [0u8; OBJECT_DELETE_LEN];
        ObjectDelete { id, delete_cap }.encode(&mut body)?;
        let response = self.poste_call(op::OBJECT_DELETE, &body).await?;
        if response.op == op::OBJECT_DELETE_ACK {
            Ok(())
        } else {
            Err(CoreError::Invalid)
        }
    }
}
