//! Badges shown to a group (`client::group_trust`): a profile message in
//! a group carries only badge proofs, checked against the group and the
//! sender's member. A one-to-one profile never reaches this handler (the
//! inbox reads it first).

use super::super::Client;
use crate::model::{AppContent, Author, ContentType, MemberRef};
use crate::seams::{ContentHandler, IncomingContent};
use crate::Result;

pub(super) struct GroupBadges;
pub(super) static FEATURE: GroupBadges = GroupBadges;

impl ContentHandler for GroupBadges {
    fn types(&self) -> &'static [ContentType] {
        &[ContentType::Profile]
    }

    fn receive(&self, client: &mut Client, message: IncomingContent) -> Result<()> {
        let (AppContent::Profile(profile), Author::Peer { contact_key, .. }) = (message.content, message.author) else {
            client.drops.malformed += 1;
            return Ok(());
        };
        if !client.is_group(message.conversation) {
            client.drops.malformed += 1;
            return Ok(());
        }
        client.on_group_badges(message.conversation, MemberRef(contact_key), profile.badges)
    }
}
