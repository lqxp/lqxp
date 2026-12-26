//! Public channels. The default one every account reads, and the
//! user-created ones this account follows, named by their base64url
//! id in the optional `channel` argument (absent: the default channel).
//! `openChannel` when one comes on screen (`waitFeed` then reads it with
//! the feed; one channel is open at a time), `closeChannel` when it
//! leaves (nothing is pushed for a closed channel). Errors are
//! `QxpError`; `{ code: "notFound" }` when the configuration has no such
//! channel.

use qxp_core::channel::ChannelId;
use qxp_core::client::channel::parse_channel_link;
use qxp_core::model::{ChannelModeratorView, ChannelPage, ChannelStatusView};
use qxp_core::CoreError;
use wasm_bindgen::prelude::*;

use crate::api_typed::{error, to_js};
use crate::QxpClient;

/// The channel named (`undefined`: the default one).
fn which(channel: JsValue) -> Result<Option<ChannelId>, JsValue> {
    let text: Option<String> = serde_wasm_bindgen::from_value(channel).map_err(|_| error(&CoreError::Invalid))?;
    text.map(|t| parse_channel_link(&t).map_err(|e| error(&e))).transpose()
}

fn id_of(channel: &str) -> Result<ChannelId, JsValue> {
    parse_channel_link(channel).map_err(|e| error(&e))
}

#[wasm_bindgen]
impl QxpClient {
    #[wasm_bindgen(js_name = channelStatus, unchecked_return_type = "ChannelStatusView")]
    pub fn channel_status(&self, #[wasm_bindgen(unchecked_param_type = "string | undefined")] channel: JsValue) -> Result<JsValue, JsValue> {
        let status: ChannelStatusView = self.client.channel_status_of(which(channel)?.as_ref()).map_err(|e| error(&e))?;
        to_js(&status)
    }

    /// Up to `limit` (at most 200) verified posts older than `before`
    /// (the newest when absent), oldest first; `before` of the result
    /// gives the next older page.
    #[wasm_bindgen(js_name = channelPosts, unchecked_return_type = "ChannelPage")]
    pub fn channel_posts(
        &self,
        #[wasm_bindgen(unchecked_param_type = "number | undefined")] before: JsValue,
        limit: u32,
        #[wasm_bindgen(unchecked_param_type = "string | undefined")] channel: JsValue,
    ) -> Result<JsValue, JsValue> {
        let before: Option<u64> = serde_wasm_bindgen::from_value(before).map_err(|_| error(&CoreError::Invalid))?;
        let page: ChannelPage = self.client.channel_posts_of(which(channel)?.as_ref(), before, limit).map_err(|e| error(&e))?;
        to_js(&page)
    }

    /// Opens the reader connection (one subscription token): what was
    /// posted since the last verified head comes first, then new posts
    /// live. Rejects with `state` while a split view is not acknowledged.
    #[wasm_bindgen(js_name = openChannel)]
    pub async fn open_channel(&mut self, #[wasm_bindgen(unchecked_param_type = "string | undefined")] channel: JsValue) -> Result<(), JsValue> {
        let log = which(channel)?;
        if let Some(old) = self.channel.take() {
            self.client.close_channel(old).await;
        }
        let conn = self.client.open_channel_of(log.as_ref()).await.map_err(|e| error(&e))?;
        self.channel = Some(conn);
        Ok(())
    }

    #[wasm_bindgen(js_name = closeChannel)]
    pub async fn close_channel(&mut self) {
        if let Some(conn) = self.channel.take() {
            self.client.close_channel(conn).await;
        }
    }

    /// The user saw the split view alarm: the channel is read again from
    /// its first leaf on the next `openChannel`.
    #[wasm_bindgen(js_name = acknowledgeChannelSplitView)]
    pub fn acknowledge_channel_split_view(&mut self, #[wasm_bindgen(unchecked_param_type = "string | undefined")] channel: JsValue) -> Result<(), JsValue> {
        self.client.acknowledge_channel_split_view_of(which(channel)?.as_ref()).map_err(|e| error(&e))
    }

    /// The user-created channels followed, in the order they were followed.
    #[wasm_bindgen(js_name = followedChannels, unchecked_return_type = "ChannelStatusView[]")]
    pub fn followed_channels(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.followed_channels())
    }

    /// Follows the channel a link (`https://<server>/ch/#channel=<id>`) or
    /// a bare id names; resolves to its id. `invalid` for a bad link or a
    /// root key that does not match, `tooLarge` at 64 channels.
    #[wasm_bindgen(js_name = followChannel)]
    pub async fn follow_channel(&mut self, link: String) -> Result<String, JsValue> {
        let id = self.client.follow_channel(&link).await.map_err(|e| error(&e))?;
        Ok(base64url(&id))
    }

    #[wasm_bindgen(js_name = unfollowChannel)]
    pub async fn unfollow_channel(&mut self, channel: String) -> Result<(), JsValue> {
        let id = id_of(&channel)?;
        if self.channel.as_ref().is_some_and(|c| c.log == Some(id)) {
            if let Some(conn) = self.channel.take() {
                self.client.close_channel(conn).await;
            }
        }
        self.client.unfollow_channel(&id).map_err(|e| error(&e))
    }

    /// Creates a channel (a `channel-create` token: two a day) and follows
    /// it; resolves to its id. `listed`: the server lists it publicly.
    #[wasm_bindgen(js_name = createChannel)]
    pub async fn create_channel(&mut self, name: String, description: String, listed: bool) -> Result<String, JsValue> {
        let id = self.client.create_channel(&name, &description, listed).await.map_err(|e| error(&e))?;
        Ok(base64url(&id))
    }

    #[wasm_bindgen(js_name = channelLink)]
    pub fn channel_link(&self, channel: String) -> Result<String, JsValue> {
        self.client.channel_link(&id_of(&channel)?).map_err(|e| error(&e))
    }

    /// `"owner"`, `"moderator"` or `null`: the keys this account holds.
    #[wasm_bindgen(js_name = channelRole, unchecked_return_type = "\"owner\" | \"moderator\" | null")]
    pub fn channel_role(&self, channel: String) -> Result<JsValue, JsValue> {
        Ok(match self.client.channel_role(&id_of(&channel)?) {
            Some(true) => JsValue::from_str("owner"),
            Some(false) => JsValue::from_str("moderator"),
            None => JsValue::NULL,
        })
    }

    /// Posts under our moderator key; resolves to the post's index.
    #[wasm_bindgen(js_name = channelPost)]
    pub async fn channel_post(
        &mut self,
        channel: String,
        text: String,
        #[wasm_bindgen(unchecked_param_type = "number | undefined")] reply_to: JsValue,
    ) -> Result<f64, JsValue> {
        let reply_to: Option<u64> = serde_wasm_bindgen::from_value(reply_to).map_err(|_| error(&CoreError::Invalid))?;
        let index = self.client.channel_post(&id_of(&channel)?, &text, reply_to).await.map_err(|e| error(&e))?;
        #[allow(clippy::cast_precision_loss)]
        Ok(index as f64)
    }

    #[wasm_bindgen(js_name = channelRetract)]
    pub async fn channel_retract(&mut self, channel: String, index: f64) -> Result<(), JsValue> {
        if !(index >= 0.0 && index.fract() == 0.0 && index < 9_007_199_254_740_992.0) {
            return Err(error(&CoreError::Invalid));
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let index = index as u64;
        self.client.channel_retract(&id_of(&channel)?, index).await.map_err(|e| error(&e))
    }

    /// Our moderator key for a channel, to hand to its owner.
    #[wasm_bindgen(js_name = channelModeratorKey)]
    pub fn channel_moderator_key(&mut self, channel: String) -> Result<String, JsValue> {
        self.client.channel_moderator_key(&id_of(&channel)?).map_err(|e| error(&e))
    }

    #[wasm_bindgen(js_name = channelModerators, unchecked_return_type = "ChannelModeratorView[]")]
    pub fn channel_moderators(&self, channel: String) -> Result<JsValue, JsValue> {
        let list: Vec<ChannelModeratorView> = self.client.channel_moderators(&id_of(&channel)?).map_err(|e| error(&e))?;
        to_js(&list)
    }

    /// Certifies a moderator key (owner only).
    #[wasm_bindgen(js_name = channelAddModerator)]
    pub async fn channel_add_moderator(&mut self, channel: String, key: String, name: String) -> Result<(), JsValue> {
        self.client.channel_add_moderator(&id_of(&channel)?, &key, &name).await.map_err(|e| error(&e))
    }

    /// Revokes a moderator by its base64url id (owner only).
    #[wasm_bindgen(js_name = channelRevokeModerator)]
    pub async fn channel_revoke_moderator(&mut self, channel: String, moderator: String) -> Result<(), JsValue> {
        let raw = parse_channel_link(&moderator).map_err(|e| error(&e))?;
        self.client.channel_revoke_moderator(&id_of(&channel)?, raw.0).await.map_err(|e| error(&e))
    }

    /// The root key sealed under `passphrase` (owner only).
    #[wasm_bindgen(js_name = exportChannelRootKey)]
    pub fn export_channel_root_key(&self, channel: String, passphrase: String) -> Result<Vec<u8>, JsValue> {
        self.client.export_channel_root_key(&id_of(&channel)?, &passphrase).map_err(|e| error(&e))
    }
}

fn base64url(id: &ChannelId) -> String {
    qxp_core::client::channel::channel_id_text(id)
}
