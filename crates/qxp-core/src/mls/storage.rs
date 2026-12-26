//! MLS storage that never panics on what it reads back.
//!
//! Same map as `openmls_memory_storage` 0.6 (keys `label || JSON(key) ||
//! u16 version`), so the keys of earlier states still match. Values are
//! written in CBOR behind a `0x00` byte ([`cbor`]); a value without it is
//! the JSON that `MemoryStorage` wrote, still read, and replaced by CBOR
//! the next time OpenMLS writes it. The persisted state is under the
//! user's control (disk, IndexedDB), so a damaged value must refuse the
//! state, not kill the client: every read returns `SerializationError`.
//!
//! Every write keyed by a group bumps that group's stamp, which tells the
//! group cache of [`super::Provider`] whether a decoded group is still the
//! stored one. Values are wiped when replaced or deleted.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use openmls_memory_storage::MemoryStorageError;
use openmls_traits::storage::{traits, StorageProvider, CURRENT_VERSION};
use serde::de::DeserializeOwned;
use serde::Serialize;
use zeroize::Zeroizing;

use super::cbor;
use crate::kdf::SecretBuf;

// Labels of openmls_memory_storage 0.6.0 (src/lib.rs).
const KEY_PACKAGE_LABEL: &[u8] = b"KeyPackage";
const PSK_LABEL: &[u8] = b"Psk";
const ENCRYPTION_KEY_PAIR_LABEL: &[u8] = b"EncryptionKeyPair";
const SIGNATURE_KEY_PAIR_LABEL: &[u8] = b"SignatureKeyPair";
const EPOCH_KEY_PAIRS_LABEL: &[u8] = b"EpochKeyPairs";
const TREE_LABEL: &[u8] = b"Tree";
const GROUP_CONTEXT_LABEL: &[u8] = b"GroupContext";
const INTERIM_TRANSCRIPT_HASH_LABEL: &[u8] = b"InterimTranscriptHash";
const CONFIRMATION_TAG_LABEL: &[u8] = b"ConfirmationTag";
const JOIN_CONFIG_LABEL: &[u8] = b"MlsGroupJoinConfig";
const OWN_LEAF_NODES_LABEL: &[u8] = b"OwnLeafNodes";
const GROUP_STATE_LABEL: &[u8] = b"GroupState";
const QUEUED_PROPOSAL_LABEL: &[u8] = b"QueuedProposal";
const PROPOSAL_QUEUE_REFS_LABEL: &[u8] = b"ProposalQueueRefs";
const OWN_LEAF_NODE_INDEX_LABEL: &[u8] = b"OwnLeafNodeIndex";
const EPOCH_SECRETS_LABEL: &[u8] = b"EpochSecrets";
const RESUMPTION_PSK_STORE_LABEL: &[u8] = b"ResumptionPsk";
const MESSAGE_SECRETS_LABEL: &[u8] = b"MessageSecrets";

/// First byte of a CBOR value; JSON never starts with it.
const CBOR_TAG: u8 = 0;

type Error = MemoryStorageError;

pub(super) type Values = HashMap<Vec<u8>, Zeroizing<Vec<u8>>>;

#[derive(Debug, Default)]
pub struct MlsStorage {
    values: RwLock<Values>,
    stamps: Mutex<Stamps>,
}

#[derive(Debug, Default)]
struct Stamps {
    last: u64,
    by_group: HashMap<Vec<u8>, u64>,
}

impl MlsStorage {
    pub(super) fn from_values(values: Values) -> Self {
        Self {
            values: RwLock::new(values),
            ..Self::default()
        }
    }

    // A plain map: a panic while it was locked leaves it usable.
    pub(super) fn map(&self) -> RwLockReadGuard<'_, Values> {
        self.values.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn map_mut(&self) -> RwLockWriteGuard<'_, Values> {
        self.values.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stamp of the last write to the group whose JSON id is `group_key`:
    /// 0 before any write since the storage was loaded, never reused.
    pub(super) fn stamp(&self, group_key: &[u8]) -> u64 {
        let stamps = self.stamps.lock().unwrap_or_else(PoisonError::into_inner);
        stamps.by_group.get(group_key).copied().unwrap_or(0)
    }

    fn touch(&self, group_key: &[u8]) {
        let mut stamps = self.stamps.lock().unwrap_or_else(PoisonError::into_inner);
        stamps.last += 1;
        let stamp = stamps.last;
        match stamps.by_group.get_mut(group_key) {
            Some(s) => *s = stamp,
            None => {
                stamps.by_group.insert(group_key.to_vec(), stamp);
            }
        }
    }

    /// The stored message secrets of a group, as bytes: a commit judged
    /// and refused for now can be decrypted again once they are put back
    /// ([`Self::put_message_secrets_bytes`]).
    pub(crate) fn message_secrets_bytes(&self, group_id: &openmls::prelude::GroupId) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        Ok(self.map().get(&storage_key(MESSAGE_SECRETS_LABEL, &json(group_id)?)).cloned())
    }

    pub(crate) fn put_message_secrets_bytes(&self, group_id: &openmls::prelude::GroupId, bytes: Option<Zeroizing<Vec<u8>>>) -> Result<(), Error> {
        let key = json(group_id)?;
        let storage_key = storage_key(MESSAGE_SECRETS_LABEL, &key);
        match bytes {
            Some(bytes) => self.map_mut().insert(storage_key, bytes),
            None => self.map_mut().remove(&storage_key),
        };
        self.touch(&key);
        Ok(())
    }

    fn get<V: DeserializeOwned>(&self, label: &[u8], key: &[u8]) -> Result<Option<V>, Error> {
        match self.map().get(&storage_key(label, key)) {
            Some(value) => decode(value).map(Some),
            None => Ok(None),
        }
    }

    fn get_list<V: DeserializeOwned>(&self, label: &[u8], key: &[u8]) -> Result<Vec<V>, Error> {
        let items: Vec<Zeroizing<Vec<u8>>> = match self.map().get(&storage_key(label, key)) {
            Some(list) => decode::<Vec<Vec<u8>>>(list)?.into_iter().map(Zeroizing::new).collect(),
            None => return Ok(Vec::new()),
        };
        items.iter().map(|item| decode(item)).collect()
    }

    /// Writes `value` under `(label, key)`. The buffer is sized after the
    /// value it replaces, which keeps its size across writes, so that the
    /// encoding seldom grows (each growth is wiped anyway).
    fn put<V: Serialize + ?Sized>(&self, label: &[u8], key: &[u8], value: &V, group: Option<&[u8]>) -> Result<(), Error> {
        let storage_key = storage_key(label, key);
        let mut map = self.map_mut();
        let mut buf = SecretBuf::with_capacity(map.get(&storage_key).map_or(64, |old| old.len()));
        self.encode_into(value, &mut buf)?;
        map.insert(storage_key, Zeroizing::new(buf.into_vec()));
        drop(map);
        if let Some(group) = group {
            self.touch(group);
        }
        Ok(())
    }

    fn encode_into<V: Serialize + ?Sized>(&self, value: &V, buf: &mut SecretBuf) -> Result<(), Error> {
        encode_into(value, buf)
    }

    fn encode<V: Serialize + ?Sized>(&self, value: &V) -> Result<SecretBuf, Error> {
        let mut buf = SecretBuf::default();
        self.encode_into(value, &mut buf)?;
        Ok(buf)
    }

    fn delete(&self, label: &[u8], key: &[u8], group: Option<&[u8]>) {
        self.map_mut().remove(&storage_key(label, key));
        if let Some(group) = group {
            self.touch(group);
        }
    }

    /// Changes the list under `(label, group)`; an empty list is removed.
    fn edit_list(&self, label: &[u8], group: &[u8], edit: impl FnOnce(&mut Vec<Zeroizing<Vec<u8>>>) -> Result<(), Error>) -> Result<(), Error> {
        let mut items: Vec<Zeroizing<Vec<u8>>> = match self.map().get(&storage_key(label, group)) {
            Some(list) => decode::<Vec<Vec<u8>>>(list)?.into_iter().map(Zeroizing::new).collect(),
            None => Vec::new(),
        };
        edit(&mut items)?;
        // A sequence of `u8` sequences: CBOR byte strings.
        let lists: Vec<&[u8]> = items.iter().map(|item| item.as_slice()).collect();
        self.put(label, group, &lists, Some(group))
    }
}

fn storage_key(label: &[u8], key: &[u8]) -> Vec<u8> {
    [label, key, &CURRENT_VERSION.to_be_bytes()].concat()
}

fn json<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|_| Error::SerializationError)
}

fn encode_into<V: Serialize + ?Sized>(value: &V, buf: &mut SecretBuf) -> Result<(), Error> {
    buf.push(CBOR_TAG);
    cbor::encode(value, buf).map_err(|_| Error::SerializationError)
}

/// A value as stored: CBOR behind its tag.
pub(super) fn decode<V: DeserializeOwned>(value: &[u8]) -> Result<V, Error> {
    match value.split_first() {
        Some((&CBOR_TAG, mut cbor)) => {
            let decoded = ciborium::from_reader(&mut cbor).map_err(|_| Error::SerializationError)?;
            if cbor.is_empty() {
                Ok(decoded)
            } else {
                Err(Error::SerializationError)
            }
        }
        _ => Err(Error::SerializationError),
    }
}

/// Whether `value` is well formed in its encoding, without knowing its
/// type.
pub(super) fn well_formed(value: &[u8]) -> bool {
    decode::<serde::de::IgnoredAny>(value).is_ok()
}

fn epoch_key_pairs_key<GroupId: Serialize, EpochKey: Serialize>(group_id: &GroupId, epoch: &EpochKey, leaf_index: u32) -> Result<Vec<u8>, Error> {
    Ok([json(group_id)?, json(epoch)?, json(&leaf_index)?].concat())
}

impl StorageProvider<CURRENT_VERSION> for MlsStorage {
    type Error = Error;

    fn write_mls_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        config: &MlsGroupJoinConfig,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.put(JOIN_CONFIG_LABEL, &key, config, Some(&key))
    }

    fn append_own_leaf_node<GroupId: traits::GroupId<CURRENT_VERSION>, LeafNode: traits::LeafNode<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), Error> {
        let item = self.encode(leaf_node)?.into_zeroizing();
        self.edit_list(OWN_LEAF_NODES_LABEL, &json(group_id)?, |items| {
            items.push(item);
            Ok(())
        })
    }

    fn queue_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), Error> {
        let group = json(group_id)?;
        self.put(QUEUED_PROPOSAL_LABEL, &json(&(group_id, proposal_ref))?, proposal, Some(&group))?;
        let item = self.encode(proposal_ref)?.into_zeroizing();
        self.edit_list(PROPOSAL_QUEUE_REFS_LABEL, &group, |items| {
            items.push(item);
            Ok(())
        })
    }

    fn write_tree<GroupId: traits::GroupId<CURRENT_VERSION>, TreeSync: traits::TreeSync<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.put(TREE_LABEL, &key, tree, Some(&key))
    }

    fn write_interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        interim_transcript_hash: &InterimTranscriptHash,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.put(INTERIM_TRANSCRIPT_HASH_LABEL, &key, interim_transcript_hash, Some(&key))
    }

    fn write_context<GroupId: traits::GroupId<CURRENT_VERSION>, GroupContext: traits::GroupContext<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
        group_context: &GroupContext,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.put(GROUP_CONTEXT_LABEL, &key, group_context, Some(&key))
    }

    fn write_confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        confirmation_tag: &ConfirmationTag,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.put(CONFIRMATION_TAG_LABEL, &key, confirmation_tag, Some(&key))
    }

    fn write_group_state<GroupState: traits::GroupState<CURRENT_VERSION>, GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.put(GROUP_STATE_LABEL, &key, group_state, Some(&key))
    }

    fn write_message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.put(MESSAGE_SECRETS_LABEL, &key, message_secrets, Some(&key))
    }

    fn write_resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.put(RESUMPTION_PSK_STORE_LABEL, &key, resumption_psk_store, Some(&key))
    }

    fn write_own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.put(OWN_LEAF_NODE_INDEX_LABEL, &key, own_leaf_index, Some(&key))
    }

    fn write_group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.put(EPOCH_SECRETS_LABEL, &key, group_epoch_secrets, Some(&key))
    }

    fn write_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), Error> {
        self.put(SIGNATURE_KEY_PAIR_LABEL, &json(public_key)?, signature_key_pair, None)
    }

    fn write_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), Error> {
        self.put(ENCRYPTION_KEY_PAIR_LABEL, &json(public_key)?, key_pair, None)
    }

    fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Error> {
        let key = epoch_key_pairs_key(group_id, epoch, leaf_index)?;
        self.put(EPOCH_KEY_PAIRS_LABEL, &key, key_pairs, Some(&json(group_id)?))
    }

    fn write_key_package<
        HashReference: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &HashReference,
        key_package: &KeyPackage,
    ) -> Result<(), Error> {
        self.put(KEY_PACKAGE_LABEL, &json(hash_ref)?, key_package, None)
    }

    fn write_psk<PskId: traits::PskId<CURRENT_VERSION>, PskBundle: traits::PskBundle<CURRENT_VERSION>>(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), Error> {
        self.put(PSK_LABEL, &json(psk_id)?, psk, None)
    }

    fn mls_group_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, Error> {
        self.get(JOIN_CONFIG_LABEL, &json(group_id)?)
    }

    fn own_leaf_nodes<GroupId: traits::GroupId<CURRENT_VERSION>, LeafNode: traits::LeafNode<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Error> {
        self.get_list(OWN_LEAF_NODES_LABEL, &json(group_id)?)
    }

    fn queued_proposal_refs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Error> {
        self.get_list(PROPOSAL_QUEUE_REFS_LABEL, &json(group_id)?)
    }

    fn queued_proposals<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Error> {
        let refs: Vec<ProposalRef> = self.get_list(PROPOSAL_QUEUE_REFS_LABEL, &json(group_id)?)?;
        refs.into_iter()
            .map(|proposal_ref| {
                // A listed proposal that is missing is a damaged state too.
                let proposal = self
                    .get(QUEUED_PROPOSAL_LABEL, &json(&(group_id, &proposal_ref))?)?
                    .ok_or(Error::SerializationError)?;
                Ok((proposal_ref, proposal))
            })
            .collect()
    }

    fn tree<GroupId: traits::GroupId<CURRENT_VERSION>, TreeSync: traits::TreeSync<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Error> {
        Ok(self.get(TREE_LABEL, &json(group_id)?)?.flatten())
    }

    fn group_context<GroupId: traits::GroupId<CURRENT_VERSION>, GroupContext: traits::GroupContext<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Error> {
        Ok(self.get(GROUP_CONTEXT_LABEL, &json(group_id)?)?.flatten())
    }

    fn interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Error> {
        Ok(self.get(INTERIM_TRANSCRIPT_HASH_LABEL, &json(group_id)?)?.flatten())
    }

    fn confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Error> {
        Ok(self.get(CONFIRMATION_TAG_LABEL, &json(group_id)?)?.flatten())
    }

    fn group_state<GroupState: traits::GroupState<CURRENT_VERSION>, GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, Error> {
        self.get(GROUP_STATE_LABEL, &json(group_id)?)
    }

    fn message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, Error> {
        self.get(MESSAGE_SECRETS_LABEL, &json(group_id)?)
    }

    fn resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, Error> {
        self.get(RESUMPTION_PSK_STORE_LABEL, &json(group_id)?)
    }

    fn own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, Error> {
        self.get(OWN_LEAF_NODE_INDEX_LABEL, &json(group_id)?)
    }

    fn group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, Error> {
        self.get(EPOCH_SECRETS_LABEL, &json(group_id)?)
    }

    fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, Error> {
        Ok(self.get(SIGNATURE_KEY_PAIR_LABEL, &json(public_key)?)?.flatten())
    }

    fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, Error> {
        self.get(ENCRYPTION_KEY_PAIR_LABEL, &json(public_key)?)
    }

    fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Error> {
        let key = epoch_key_pairs_key(group_id, epoch, leaf_index)?;
        Ok(self.get(EPOCH_KEY_PAIRS_LABEL, &key)?.unwrap_or_default())
    }

    fn key_package<
        KeyPackageRef: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, Error> {
        self.get(KEY_PACKAGE_LABEL, &json(hash_ref)?)
    }

    fn psk<PskBundle: traits::PskBundle<CURRENT_VERSION>, PskId: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, Error> {
        self.get(PSK_LABEL, &json(psk_id)?)
    }

    fn remove_proposal<GroupId: traits::GroupId<CURRENT_VERSION>, ProposalRef: traits::ProposalRef<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), Error> {
        let group = json(group_id)?;
        // Items are compared decoded: a JSON item and its CBOR are one ref.
        let wanted = self.encode(proposal_ref)?;
        self.edit_list(PROPOSAL_QUEUE_REFS_LABEL, &group, |items| {
            let mut found = None;
            for (i, item) in items.iter().enumerate() {
                let stored: ProposalRef = decode(item)?;
                if self.encode(&stored)?.as_slice() == wanted.as_slice() {
                    found = Some(i);
                    break;
                }
            }
            if let Some(i) = found {
                items.remove(i);
            }
            Ok(())
        })?;
        self.delete(QUEUED_PROPOSAL_LABEL, &json(&(group_id, proposal_ref))?, Some(&group));
        Ok(())
    }

    fn delete_own_leaf_nodes<GroupId: traits::GroupId<CURRENT_VERSION>>(&self, group_id: &GroupId) -> Result<(), Error> {
        let key = json(group_id)?;
        self.delete(OWN_LEAF_NODES_LABEL, &key, Some(&key));
        Ok(())
    }

    fn delete_group_config<GroupId: traits::GroupId<CURRENT_VERSION>>(&self, group_id: &GroupId) -> Result<(), Error> {
        let key = json(group_id)?;
        self.delete(JOIN_CONFIG_LABEL, &key, Some(&key));
        Ok(())
    }

    fn delete_tree<GroupId: traits::GroupId<CURRENT_VERSION>>(&self, group_id: &GroupId) -> Result<(), Error> {
        let key = json(group_id)?;
        self.delete(TREE_LABEL, &key, Some(&key));
        Ok(())
    }

    fn delete_confirmation_tag<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.delete(CONFIRMATION_TAG_LABEL, &key, Some(&key));
        Ok(())
    }

    fn delete_group_state<GroupId: traits::GroupId<CURRENT_VERSION>>(&self, group_id: &GroupId) -> Result<(), Error> {
        let key = json(group_id)?;
        self.delete(GROUP_STATE_LABEL, &key, Some(&key));
        Ok(())
    }

    fn delete_context<GroupId: traits::GroupId<CURRENT_VERSION>>(&self, group_id: &GroupId) -> Result<(), Error> {
        let key = json(group_id)?;
        self.delete(GROUP_CONTEXT_LABEL, &key, Some(&key));
        Ok(())
    }

    fn delete_interim_transcript_hash<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.delete(INTERIM_TRANSCRIPT_HASH_LABEL, &key, Some(&key));
        Ok(())
    }

    fn delete_message_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.delete(MESSAGE_SECRETS_LABEL, &key, Some(&key));
        Ok(())
    }

    fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.delete(RESUMPTION_PSK_STORE_LABEL, &key, Some(&key));
        Ok(())
    }

    fn delete_own_leaf_index<GroupId: traits::GroupId<CURRENT_VERSION>>(&self, group_id: &GroupId) -> Result<(), Error> {
        let key = json(group_id)?;
        self.delete(OWN_LEAF_NODE_INDEX_LABEL, &key, Some(&key));
        Ok(())
    }

    fn delete_group_epoch_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Error> {
        let key = json(group_id)?;
        self.delete(EPOCH_SECRETS_LABEL, &key, Some(&key));
        Ok(())
    }

    fn clear_proposal_queue<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Error> {
        let group = json(group_id)?;
        let refs: Vec<ProposalRef> = self.get_list(PROPOSAL_QUEUE_REFS_LABEL, &group)?;
        // MemoryStorage 0.6 looks the proposals up without label and
        // version and so never removes them; removed here.
        for proposal_ref in &refs {
            self.delete(QUEUED_PROPOSAL_LABEL, &json(&(group_id, proposal_ref))?, None);
        }
        self.delete(PROPOSAL_QUEUE_REFS_LABEL, &group, Some(&group));
        Ok(())
    }

    fn delete_signature_key_pair<SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>>(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), Error> {
        self.delete(SIGNATURE_KEY_PAIR_LABEL, &json(public_key)?, None);
        Ok(())
    }

    fn delete_encryption_key_pair<EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), Error> {
        self.delete(ENCRYPTION_KEY_PAIR_LABEL, &json(public_key)?, None);
        Ok(())
    }

    fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Error> {
        let key = epoch_key_pairs_key(group_id, epoch, leaf_index)?;
        self.delete(EPOCH_KEY_PAIRS_LABEL, &key, Some(&json(group_id)?));
        Ok(())
    }

    fn delete_key_package<KeyPackageRef: traits::HashReference<CURRENT_VERSION>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Error> {
        self.delete(KEY_PACKAGE_LABEL, &json(hash_ref)?, None);
        Ok(())
    }

    fn delete_psk<PskKey: traits::PskId<CURRENT_VERSION>>(&self, psk_id: &PskKey) -> Result<(), Error> {
        self.delete(PSK_LABEL, &json(psk_id)?, None);
        Ok(())
    }
}
