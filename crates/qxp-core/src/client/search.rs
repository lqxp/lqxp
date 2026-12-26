//! Local search over the message store and the contact names (SRC).

use super::Client;
use crate::model::{ConversationId, MessageRecord, SearchQuery, SearchResults};
use crate::search::{matches_all, query_terms, terms, MAX_QUERY_BYTES};
use crate::{CoreError, Result};

/// Most messages one search returns.
pub const MAX_SEARCH_RESULTS: u32 = 200;
/// Most matches a search skips.
pub const MAX_SEARCH_OFFSET: u32 = 10_000;

impl Client {
    /// Messages kept on this device that match the query, newest first,
    /// and the conversations whose contact name matches. `TooLarge` for a
    /// query over 256 bytes, `Invalid` for a limit outside 1 to 200 or an
    /// offset over 10 000, `NotFound` for an unknown conversation. Messages
    /// deleted (for me or for everyone) or expired are never found.
    pub fn search(&self, query: &SearchQuery) -> Result<SearchResults> {
        if query.text.len() > MAX_QUERY_BYTES {
            return Err(CoreError::TooLarge);
        }
        if query.limit == 0 || query.limit > MAX_SEARCH_RESULTS {
            return Err(CoreError::Invalid);
        }
        if query.offset > MAX_SEARCH_OFFSET {
            return Err(CoreError::Invalid);
        }
        let known =
            |c: ConversationId| self.is_group(c) || self.state.contacts.iter().any(|x| Self::conversation_of(&x.id).ok() == Some(c));
        if query.conversation.is_some_and(|c| !known(c)) {
            return Err(CoreError::NotFound);
        }
        let q = query_terms(&query.text);
        let limit = usize::try_from(query.limit).map_err(|_| CoreError::Invalid)?;
        let offset = usize::try_from(query.offset).map_err(|_| CoreError::Invalid)?;
        let records: Vec<MessageRecord> = self
            .messages
            .index
            .search(&q, query.conversation, offset.saturating_add(limit))
            .into_iter()
            .skip(offset)
            .filter_map(|(c, id)| self.messages.find(c, &id).cloned())
            .collect();
        let conversations = match query.conversation {
            Some(_) => Vec::new(),
            None => self
                .state
                .contacts
                .iter()
                .filter(|c| matches_all(&terms(&c.display_name), &q))
                .filter_map(|c| Self::conversation_of(&c.id).ok())
                .collect(),
        };
        Ok(SearchResults { conversations, messages: self.message_views(&records) })
    }
}
