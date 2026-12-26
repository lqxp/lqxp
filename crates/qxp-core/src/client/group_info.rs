//! The description and the image of a held group. A member who may
//! manage the policy changes them with a `GroupEvent::Metadata` that
//! every member judges against the policy of its epoch (`GroupDevice`);
//! a joiner gets them in the group snapshot. The image is one sealed
//! avatar object on the Poste, a WebP of at most 512 pixels without
//! metadata, as a profile picture is; members fetch it in the background.
//!
//! The object lives a week (48 hours past 16 devices). Every device that
//! may manage the policy keeps the image (`StateExt::group_images`) and
//! puts it again at a time drawn uniformly in the third quarter of the
//! object's life, then sends the new manifest in a `Metadata` change:
//! members judge it as any other, a joiner gets the live object. The
//! first admin to renew wins; the others see the same image (the media
//! cache keys a group image by its content) and draw again. A member
//! that has the image fetches nothing again.

use super::profile::{bounded, checked_image, clean, AVATAR_MAX_PX};
use serde::{Deserialize, Serialize};

use super::maintenance::random_in;
use super::messaging::is_transient;
use super::{Client, ClientEvent};
use crate::attachment::{ClaimedMime, ExpiryHour, Manifest, ReplicaCount, Upload, AVATAR_TTL_HOURS};
use crate::model::{ConversationId, FileKind, GroupEvent, GroupInfoView, MediaPart, MessageId, Permissions, MAX_DESCRIPTION_BYTES};
use crate::{kdf, CoreError, Result};

const HOUR_MS: u64 = 3_600_000;
/// Past this many pseudo readers an image object is kept 48 hours, not a
/// week. The Poste no longer asks for it; the client still does.
const WEEK_READERS: u32 = 32;

/// The media cache key of a group image: one entry per group and
/// content (hash and length the manifest commits to), so a renewed
/// object of the same image is not fetched again. A manifest that does
/// not decode keys by its bytes (it is never fetched).
fn cache_id(conversation: ConversationId, manifest: &[u8]) -> MessageId {
    let content = Manifest::decode(manifest).map(|m| [m.content_hash().as_bytes().as_slice(), &m.len().to_be_bytes()].concat());
    let hash = kdf::sha256(&[b"qxp group image v2".as_slice(), conversation.as_bytes(), content.as_deref().unwrap_or(manifest)]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash[..16]);
    MessageId::from_bytes(id)
}

/// A group's image as this device, which may manage the policy, holds it
/// to put again.
#[derive(Clone, Serialize, Deserialize)]
pub struct GroupImageCopy {
    pub conversation: ConversationId,
    /// The WebP as sent.
    pub image: Vec<u8>,
    /// The manifest of the object it was last seen in.
    pub manifest: Vec<u8>,
    /// When it is put again (see [`renew_at`]).
    pub renew_at_ms: u64,
}

impl core::fmt::Debug for GroupImageCopy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GroupImageCopy").field("renew_at_ms", &self.renew_at_ms).finish_non_exhaustive()
    }
}

/// A time drawn uniformly (CSPRNG) between half and three quarters of
/// the life the object has left at `now_ms`: never fixed by the upload
/// time alone, and at least a quarter of its life before it expires. An
/// expired object (or one whose manifest does not decode) is due now.
fn renew_at(manifest: &[u8], now_ms: u64) -> u64 {
    let Ok(m) = Manifest::decode(manifest) else { return now_ms };
    let expires = u64::from(m.expiry().hours()) * HOUR_MS;
    let life = expires.saturating_sub(now_ms);
    expires.saturating_sub(random_in((life / 4, life / 2)))
}

impl Client {
    /// The description and the image of a group.
    ///
    /// # Errors
    /// `NotFound` for a conversation that is not a held group.
    pub fn group_info(&self, conversation: ConversationId) -> Result<GroupInfoView> {
        let g = self.held(conversation)?;
        let info = g.device.info();
        let may_edit = match (g.device.policy(), g.device.own_member()) {
            (Ok(policy), Ok(me)) => policy.permissions_of(me).contains(Permissions::MANAGE_POLICY),
            _ => false,
        };
        let image = info.icon.as_ref().and_then(|m| self.media().cache.find(&cache_id(conversation, m), MediaPart::Full)).map(|e| e.media);
        Ok(GroupInfoView { description: clean(&info.description, true), image, has_image: info.icon.is_some(), may_edit })
    }

    /// Sets the description of a group (empty: none), at most
    /// [`MAX_DESCRIPTION_BYTES`] after control characters are removed.
    ///
    /// # Errors
    /// `TooLarge` past the bound, `Conflict` when our role may not manage
    /// the group's policy, `NotFound`.
    pub async fn set_group_description(&mut self, conversation: ConversationId, description: &str) -> Result<()> {
        let description = bounded(Some(description.to_owned()), MAX_DESCRIPTION_BYTES, true)?.unwrap_or_default();
        let icon = self.held(conversation)?.device.info().icon.clone();
        self.send_group_info(conversation, description, icon).await
    }

    /// Sets the image of a group, or removes it with `None`: a WebP of at
    /// most 512 × 512 pixels that fits one object, its metadata removed
    /// here. It is put on the Poste before the change is sent.
    ///
    /// # Errors
    /// `Conflict` when our role may not manage the group's policy (checked
    /// before anything is put), those of [`Client::set_avatar`] for the
    /// image, and those of the Poste.
    pub async fn set_group_image(&mut self, conversation: ConversationId, image: Option<Vec<u8>>) -> Result<()> {
        if !self.group_info(conversation)?.may_edit {
            return Err(CoreError::Conflict("refused by the group policy"));
        }
        let icon = match image {
            None => None,
            Some(bytes) => {
                let image = checked_image(&bytes, (AVATAR_MAX_PX, AVATAR_MAX_PX))?;
                let manifest = self.put_group_image(conversation, &image).await?;
                self.cache_part(conversation, cache_id(conversation, &manifest), MediaPart::Full, FileKind::Avatar, &image)?;
                Some((manifest, image))
            }
        };
        let description = self.held(conversation)?.device.info().description.clone();
        self.send_group_info(conversation, description, icon.as_ref().map(|(m, _)| m.clone())).await?;
        match icon {
            Some((manifest, image)) => self.keep_group_image(conversation, image, manifest),
            None => self.drop_group_image(conversation),
        }
        Ok(())
    }

    /// Puts `image` as a new object of the group; its manifest.
    async fn put_group_image(&mut self, conversation: ConversationId, image: &[u8]) -> Result<Vec<u8>> {
        let mut upload = self.prepare_group_image(conversation, image)?;
        self.upload_chunks(&mut upload, image).await?;
        Ok(upload.manifest().encode().to_vec())
    }

    fn keep_group_image(&mut self, conversation: ConversationId, image: Vec<u8>, manifest: Vec<u8>) {
        let copy = GroupImageCopy { conversation, image, renew_at_ms: renew_at(&manifest, self.now()), manifest };
        let copies = &mut self.state.ext.group_images;
        copies.retain(|c| c.conversation != conversation);
        copies.push(copy);
        self.dirty = true;
    }

    pub(super) fn drop_group_image(&mut self, conversation: ConversationId) {
        let before = self.state.ext.group_images.len();
        self.state.ext.group_images.retain(|c| c.conversation != conversation);
        self.dirty |= self.state.ext.group_images.len() != before;
    }

    /// Puts our copy of a group's image again once due, and sends its new
    /// manifest. A copy we may no longer send, of an image changed or
    /// removed since, or of a group we left, is dropped; one another
    /// admin renewed already takes its manifest and draws again.
    async fn renew_group_image(&mut self, conversation: ConversationId) -> Result<()> {
        let Some(copy) = self.state.ext.group_images.iter().find(|c| c.conversation == conversation).cloned() else {
            return Ok(());
        };
        let Ok(info) = self.group_info(conversation) else {
            self.drop_group_image(conversation);
            return Ok(());
        };
        let icon = self.held(conversation)?.device.info().icon.clone();
        match icon {
            Some(_) if !info.may_edit => {}
            Some(current) if current == copy.manifest => {
                let manifest = self.put_group_image(conversation, &copy.image).await?;
                let description = self.held(conversation)?.device.info().description.clone();
                self.send_group_info(conversation, description, Some(manifest.clone())).await?;
                self.keep_group_image(conversation, copy.image, manifest);
                return Ok(());
            }
            Some(current) if cache_id(conversation, &current) == cache_id(conversation, &copy.manifest) => {
                self.keep_group_image(conversation, copy.image, current);
                return Ok(());
            }
            _ => {}
        }
        self.drop_group_image(conversation);
        Ok(())
    }

    /// Our copy of a group's image is due now (tests: the clock cannot
    /// jump a week). False when this device holds none.
    #[cfg(feature = "hostile")]
    pub fn renew_group_image_now(&mut self, conversation: ConversationId) -> bool {
        self.state.ext.group_images.iter_mut().find(|c| c.conversation == conversation).map(|c| c.renew_at_ms = 0).is_some()
    }

    /// The manifest of a group's image as this device knows it (tests).
    #[cfg(feature = "hostile")]
    #[must_use]
    pub fn group_image_manifest(&self, conversation: ConversationId) -> Option<Vec<u8>> {
        self.held(conversation).ok()?.device.info().icon.clone()
    }

    /// One object, one replica, read by every device of the group and the
    /// joiners to come: twice the devices as pseudo readers, at least
    /// [`WEEK_READERS`] (kept a week), else kept 48 hours.
    fn prepare_group_image(&self, conversation: ConversationId, image: &[u8]) -> Result<Upload> {
        let devices = u32::try_from(self.held(conversation)?.device.devices()).map_err(|_| CoreError::TooLarge)?;
        let readers = devices.saturating_mul(2).clamp(WEEK_READERS, 1_024);
        let hours = if readers <= WEEK_READERS { AVATAR_TTL_HOURS } else { 48 };
        let end = self.now().saturating_add(u64::from(hours) * HOUR_MS).div_ceil(HOUR_MS);
        let expiry = ExpiryHour::from_hours(u32::try_from(end).map_err(|_| CoreError::Invalid)?);
        let readers: Vec<u32> = (0..readers).collect();
        let mime = ClaimedMime::parse(crate::content::AVATAR_MIME)?;
        Ok(Upload::prepare(image, FileKind::Avatar, mime, None, &readers, ReplicaCount::ONE, expiry)?)
    }

    async fn send_group_info(&mut self, conversation: ConversationId, description: String, icon: Option<Vec<u8>>) -> Result<()> {
        let event = GroupEvent::Metadata { title: String::new(), description, icon };
        self.moderate(conversation, event).await?;
        self.push_event(ClientEvent::GroupChanged { conversation: conversation.to_text() });
        Ok(())
    }

    /// When [`Self::group_images_due`] has work.
    pub(super) fn group_images_due_at(&self, due: &mut impl FnMut(u64)) {
        self.state.ext.group_images.iter().for_each(|c| due(c.renew_at_ms));
        for g in &self.held_groups {
            if let (Some(at), Some(m)) = (g.device.icon_retry_at(), g.device.info().icon.as_ref()) {
                if self.media().cache.find(&cache_id(g.conversation, m), MediaPart::Full).is_none() {
                    due(at);
                }
            }
        }
    }

    /// Renews our copies of group images that are due, then fetches the
    /// group images not in the media cache.
    pub(super) async fn group_images_due(&mut self) -> Result<()> {
        let now = self.now();
        let renew: Vec<ConversationId> = self.state.ext.group_images.iter().filter(|c| c.renew_at_ms <= now).map(|c| c.conversation).collect();
        for conversation in renew {
            match self.renew_group_image(conversation).await {
                Err(e) if is_transient(&e) => return Ok(()),
                // Refused (our role changed in between): nothing to renew.
                Err(_) => self.drop_group_image(conversation),
                Ok(()) => {}
            }
        }
        let due: Vec<(ConversationId, Vec<u8>)> = self
            .held_groups
            .iter()
            .filter_map(|g| g.device.icon_to_fetch(now).map(|m| (g.conversation, m.to_vec())))
            .filter(|(c, m)| self.media().cache.find(&cache_id(*c, m), MediaPart::Full).is_none())
            .collect();
        for (conversation, manifest) in due {
            let fetched = match self.fetch_image_object(&manifest, (AVATAR_MAX_PX, AVATAR_MAX_PX)).await {
                Ok(data) => {
                    if self.group_info(conversation).is_ok_and(|i| i.may_edit) {
                        self.keep_group_image(conversation, data.to_vec(), manifest.clone());
                    }
                    self.cache_part(conversation, cache_id(conversation, &manifest), MediaPart::Full, FileKind::Avatar, &data)
                }
                Err(e) => Err(e),
            };
            match fetched {
                Ok(()) => self.push_event(ClientEvent::GroupChanged { conversation: conversation.to_text() }),
                Err(e) if is_transient(&e) => return Ok(()),
                Err(_) => {
                    if let Ok(i) = self.held_index(conversation) {
                        self.held_groups[i].device.icon_failed(now);
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(now_ms: u64, hours: u64) -> Vec<u8> {
        let expiry = ExpiryHour::from_hours(u32::try_from((now_ms + hours * HOUR_MS).div_ceil(HOUR_MS)).unwrap());
        let mime = ClaimedMime::parse(crate::content::AVATAR_MIME).unwrap();
        Upload::prepare(b"RIFF....WEBP", FileKind::Avatar, mime, None, &[0], ReplicaCount::ONE, expiry).unwrap().manifest().encode().to_vec()
    }

    #[test]
    fn a_renewal_falls_between_half_and_three_quarters_of_the_life_left() {
        let now = 1_800_000_000_000;
        for hours in [168, 48] {
            let m = manifest(now, hours);
            let expires = u64::from(Manifest::decode(&m).unwrap().expiry().hours()) * HOUR_MS;
            let life = expires - now;
            let draws: Vec<u64> = (0..200).map(|_| renew_at(&m, now)).collect();
            assert!(draws.iter().all(|&t| t >= expires - life / 2 && t <= expires - life / 4), "{hours} h");
            // Drawn, not fixed: a fixed time would link the new object to the old one.
            assert!(draws.iter().any(|&t| t != draws[0]));
        }
        // Expired, or not a manifest: due at once.
        let m = manifest(now, 48);
        assert_eq!(renew_at(&m, now + 49 * HOUR_MS), u64::from(Manifest::decode(&m).unwrap().expiry().hours()) * HOUR_MS);
        assert_eq!(renew_at(b"junk", now), now);
    }

    #[test]
    fn a_group_image_is_cached_by_group_and_content_not_by_object() {
        let a = ConversationId::from_bytes([1; ConversationId::LEN]);
        let b = ConversationId::from_bytes([2; ConversationId::LEN]);
        let (one, two) = (manifest(0, 168), manifest(5 * HOUR_MS, 168));
        assert_ne!(one, two);
        assert_eq!(cache_id(a, &one), cache_id(a, &two));
        assert_ne!(cache_id(a, &one), cache_id(b, &one));
        let mime = ClaimedMime::parse(crate::content::AVATAR_MIME).unwrap();
        let other = Upload::prepare(b"RIFF....WEBQ", FileKind::Avatar, mime, None, &[0], ReplicaCount::ONE, ExpiryHour::from_hours(168)).unwrap();
        assert_ne!(cache_id(a, &one), cache_id(a, &other.manifest().encode()));
    }
}
