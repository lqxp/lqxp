//! Content features, one file each in this directory. The build script
//! lists every `*.rs` file here other than this one: a file `pin.rs` is
//! declared as `mod pin` and must define
//! `pub(super) static FEATURE: impl ContentHandler`. Adding a feature
//! never edits a shared file.
//!
//! Content of a type no feature claims is kept and shown as unsupported.

use super::Client;
use crate::content;
use crate::model::{AppContent, ContentType, ConversationId, MessageId};
use crate::seams::{ContentHandler, IncomingContent};
use crate::{CoreError, Result};

include!(concat!(env!("OUT_DIR"), "/features.rs"));

/// The feature that reads content type `t`, if one does.
pub(crate) fn handler(t: ContentType) -> Option<&'static dyn ContentHandler> {
    FEATURES.iter().copied().find(|f| f.types().contains(&t))
}

impl Client {
    /// Hands received content to the feature that claims its type; gives
    /// it back when none does.
    pub(super) fn give_to_feature(&mut self, message: IncomingContent) -> Result<Option<IncomingContent>> {
        match message.content.content_type().and_then(handler) {
            Some(feature) => feature.receive(self, message).map(|()| None),
            None => Ok(Some(message)),
        }
    }

    /// Sends content to a conversation, one-to-one or group, checked as
    /// its receivers will check it. Features send through this.
    pub async fn send_app_content(&mut self, conversation: ConversationId, content: &AppContent) -> Result<MessageId> {
        if let Some(id) = self.send_to_held_group(conversation, content).await? {
            return Ok(id);
        }
        let new = self.new_message(conversation)?;
        let (t, schema, body) = content::encode_content(content, new.id).map_err(|_| CoreError::Invalid)?;
        self.send_app_schema(&conversation.to_text(), t, schema, body, None, new).await?;
        Ok(new.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_file_is_registered_and_types_are_claimed_once() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/client/features");
        let mut files: Vec<String> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("{dir}: {e}"))
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter_map(|n| n.strip_suffix(".rs").map(str::to_owned))
            .filter(|n| n != "mod")
            .collect();
        files.sort_unstable();
        assert_eq!(MODULES, files.as_slice());
        assert_eq!(FEATURES.len(), MODULES.len());
        let mut claimed: Vec<ContentType> = FEATURES.iter().flat_map(|f| f.types().iter().copied()).collect();
        let all = claimed.len();
        claimed.sort_unstable_by_key(|t| t.code());
        claimed.dedup();
        assert_eq!(claimed.len(), all, "a content type is claimed by two features");
    }
}
