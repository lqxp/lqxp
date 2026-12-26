//! Groups API (GRP, MOD, EPH, POL): create, invite by KeyPackage, by link
//! or a contact directly, join, decide join requests, add and remove
//! members, leave, roles, the policy and the disappearing-message timer,
//! bans, mutes, moderator deletes, lock, slow mode, admin log, list, polls.
//! Sending uses `send` like any conversation.
//! Methods throw / reject with a `QxpError` (`{ error: ErrorCode }`).

use qxp_core::model::{ExpiryTimer, GroupKind, GroupPolicyChange, GroupRole, InviteId, MemberRef, MessageId, PollCreate};
use qxp_core::CoreError;
use serde::de::DeserializeOwned;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

use crate::api_typed::{conversation, error, to_js};
use crate::QxpClient;

fn from_js<T: DeserializeOwned>(value: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|_| error(&CoreError::Invalid))
}

#[wasm_bindgen]
impl QxpClient {
    /// Creates a group with this device as its only member and owner.
    #[wasm_bindgen(js_name = createGroup, unchecked_return_type = "ConversationId")]
    pub fn create_group(&mut self, name: String, #[wasm_bindgen(unchecked_param_type = "GroupKind")] kind: JsValue) -> Result<JsValue, JsValue> {
        let kind: GroupKind = from_js(kind)?;
        let id = self.client.create_group(&name, kind).map_err(|e| error(&e))?;
        to_js(&id)
    }

    /// Makes the next group's leaf ahead (about 1 s in WASM, one SLH-DSA
    /// signature), so `createGroup` returns at once; call it when the user
    /// starts making a group. No-op when one is ready for today.
    #[wasm_bindgen(js_name = prepareGroup)]
    pub fn prepare_group(&mut self) -> Result<(), JsValue> {
        self.client.prepare_group_leaf().map_err(|e| error(&e))
    }

    /// The group id a joiner needs for `groupKeyPackage`.
    #[wasm_bindgen(js_name = groupId)]
    pub fn group_id(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<Vec<u8>, JsValue> {
        let id = conversation(&id)?;
        self.client.group_id(id).map_err(|e| error(&e))
    }

    /// A KeyPackage to be added to the group `groupId` (a fresh contact
    /// key and device leaf for that group only), carrying the name the
    /// user chose for that group.
    #[wasm_bindgen(js_name = groupKeyPackage)]
    pub fn group_key_package(&mut self, group_id: Vec<u8>, display_name: String) -> Result<Vec<u8>, JsValue> {
        self.client.group_key_package(&group_id, &display_name).map_err(|e| error(&e))
    }

    /// Joins from an invitation made by `groupInvitations` of a member.
    #[wasm_bindgen(js_name = joinGroup, unchecked_return_type = "ConversationId")]
    pub async fn join_group(&mut self, invitation: Vec<u8>, name: String) -> Result<JsValue, JsValue> {
        let id = self.client.join_group(&invitation, &name).await.map_err(|e| error(&e))?;
        to_js(&id)
    }

    /// Adds the devices of the KeyPackages in one commit; their invitations
    /// are ready once the feed has ordered it (`groupChanged` event).
    #[wasm_bindgen(js_name = addGroupMembers)]
    pub async fn add_group_members(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array[]")] key_packages: js_sys::Array,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let mut kps = Vec::with_capacity(key_packages.length() as usize);
        for value in key_packages.iter() {
            let bytes = value.dyn_into::<js_sys::Uint8Array>().map_err(|_| error(&CoreError::Invalid))?;
            kps.push(bytes.to_vec());
        }
        let key_packages = kps;
        self.client.add_group_members(id, &key_packages).await.map_err(|e| error(&e))
    }

    /// Takes the invitations of the last ordered add, in the order of its
    /// KeyPackages: hand each to its joiner.
    #[wasm_bindgen(js_name = groupInvitations, unchecked_return_type = "Uint8Array[]")]
    pub fn group_invitations(&mut self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let invitations = self.client.group_invitations(id).map_err(|e| error(&e))?;
        let array = js_sys::Array::new();
        for invitation in invitations {
            array.push(&js_sys::Uint8Array::from(invitation.as_slice()));
        }
        Ok(array.into())
    }

    /// Removes every device of a member.
    #[wasm_bindgen(js_name = removeGroupMember)]
    pub async fn remove_group_member(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MemberRef")] member: JsValue,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let member: MemberRef = from_js(member)?;
        self.client.remove_group_member(id, member).await.map_err(|e| error(&e))
    }

    /// Gives a member a role, or takes it back (`null`).
    #[wasm_bindgen(js_name = setGroupRole)]
    pub async fn set_group_role(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MemberRef")] member: JsValue,
        #[wasm_bindgen(unchecked_param_type = "GroupRole | null")] role: JsValue,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let member: MemberRef = from_js(member)?;
        let role: Option<GroupRole> = from_js(role)?;
        self.client.set_group_role(id, member, role).await.map_err(|e| error(&e))
    }

    /// Creates an invite link: `uses` 0 for unlimited, `approval` to decide
    /// each request, valid `days` (1 to 7).
    #[wasm_bindgen(js_name = createGroupInvite)]
    pub async fn create_group_invite(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        uses: u16,
        approval: bool,
        days: u32,
    ) -> Result<String, JsValue> {
        let id = conversation(&id)?;
        self.client.create_group_invite(id, uses, approval, days).await.map_err(|e| error(&e))
    }

    /// Revokes an invite link.
    #[wasm_bindgen(js_name = revokeGroupInvite)]
    pub async fn revoke_group_invite(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "InviteId")] invite: JsValue,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let invite: InviteId = from_js(invite)?;
        self.client.revoke_group_invite(id, invite).await.map_err(|e| error(&e))
    }

    /// Asks to join the group of an invite link; resolves to the group's
    /// title. The group appears (`contactAdded`) once an admin accepts.
    #[wasm_bindgen(js_name = joinGroupByLink)]
    pub async fn join_group_by_link(&mut self, link: String, display_name: String) -> Result<String, JsValue> {
        self.client.join_group_by_link(&link, &display_name).await.map_err(|e| error(&e))
    }

    /// Our open invite links (not revoked, expired or used up).
    #[wasm_bindgen(js_name = groupInviteLinks, unchecked_return_type = "InviteLinkView[]")]
    pub fn group_invite_links(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        to_js(&self.client.group_invite_links(id).map_err(|e| error(&e))?)
    }

    /// Requests waiting for our decision.
    #[wasm_bindgen(js_name = groupJoinRequests, unchecked_return_type = "JoinRequestView[]")]
    pub fn group_join_requests(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        to_js(&self.client.group_join_requests(id).map_err(|e| error(&e))?)
    }

    /// Accepts or denies a request (`JoinRequestView.request`).
    #[wasm_bindgen(js_name = decideJoinRequest)]
    pub async fn decide_join_request(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        request: String,
        accept: bool,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.decide_join_request(id, &request, accept).await.map_err(|e| error(&e))
    }

    /// Asks to leave a group; any member commits it.
    #[wasm_bindgen(js_name = leaveGroup)]
    pub async fn leave_group(&mut self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.leave_group(id).await.map_err(|e| error(&e))
    }

    /// Sets the disappearing-message timer of the group (one commit,
    /// effective when the feed orders it).
    #[wasm_bindgen(js_name = setGroupTimer)]
    pub async fn set_group_timer(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "ExpiryTimer")] timer: JsValue,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let timer: ExpiryTimer = from_js(timer)?;
        self.client.set_group_timer(id, timer).await.map_err(|e| error(&e))
    }

    /// The policy of the group's current epoch.
    #[wasm_bindgen(js_name = groupPolicy, unchecked_return_type = "GroupPolicyView")]
    pub fn group_policy(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        to_js(&self.client.group_policy(id).map_err(|e| error(&e))?)
    }

    /// Changes the policy fields given in one commit (effective when the
    /// feed orders it).
    #[wasm_bindgen(js_name = setGroupPolicy)]
    pub async fn set_group_policy(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "GroupPolicyChange")] change: JsValue,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let change: GroupPolicyChange = from_js(change)?;
        self.client.set_group_policy(id, change).await.map_err(|e| error(&e))
    }

    /// Invites contacts to a group: each gets the invitation in its
    /// one-to-one conversation and joins with it.
    #[wasm_bindgen(js_name = inviteContactsToGroup)]
    pub async fn invite_contacts_to_group(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        contacts: Vec<String>,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        self.client.invite_contacts_to_group(id, &contacts).await.map_err(|e| error(&e))
    }

    /// Bans members (or requesters): removed, and never added again.
    #[wasm_bindgen(js_name = banGroupMembers)]
    pub async fn ban_group_members(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MemberRef[]")] members: JsValue,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let members: Vec<MemberRef> = from_js(members)?;
        self.client.ban_group_members(id, &members).await.map_err(|e| error(&e))
    }

    /// Lifts bans.
    #[wasm_bindgen(js_name = unbanGroupMembers)]
    pub async fn unban_group_members(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MemberRef[]")] members: JsValue,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let members: Vec<MemberRef> = from_js(members)?;
        self.client.unban_group_members(id, &members).await.map_err(|e| error(&e))
    }

    /// Members banned from a group.
    #[wasm_bindgen(js_name = groupBans, unchecked_return_type = "MemberRef[]")]
    pub fn group_bans(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        to_js(&self.client.group_bans(id).map_err(|e| error(&e))?)
    }

    /// Mutes a member until `untilMs` (`null`: unmute). For "until
    /// unmuted" pass `Number.MAX_SAFE_INTEGER`.
    #[wasm_bindgen(js_name = muteGroupMember)]
    pub async fn mute_group_member(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MemberRef")] member: JsValue,
        until_ms: Option<f64>,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let member: MemberRef = from_js(member)?;
        let until = match until_ms {
            Some(ms) if ms.is_finite() && ms >= 0.0 => Some(ms as u64),
            Some(_) => return Err(error(&CoreError::Invalid)),
            None => None,
        };
        self.client.mute_group_member(id, member, until).await.map_err(|e| error(&e))
    }

    /// Deletes messages for everyone, as a moderator.
    #[wasm_bindgen(js_name = moderatorDelete)]
    pub async fn moderator_delete(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId[]")] targets: JsValue,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let targets: Vec<MessageId> = from_js(targets)?;
        self.client.moderator_delete(id, targets).await.map_err(|e| error(&e))
    }

    /// The admin log, oldest first.
    #[wasm_bindgen(js_name = groupAdminLog, unchecked_return_type = "AdminLogEntry[]")]
    pub fn group_admin_log(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        to_js(&self.client.group_admin_log(id).map_err(|e| error(&e))?)
    }

    /// Groups of this client.
    #[wasm_bindgen(js_name = groupList, unchecked_return_type = "GroupView[]")]
    pub fn group_list(&self) -> Result<JsValue, JsValue> {
        to_js(&self.client.groups())
    }

    /// Members of a group with their roles.
    #[wasm_bindgen(js_name = groupMembers, unchecked_return_type = "GroupMemberView[]")]
    pub fn group_members(&self, #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        to_js(&self.client.group_members(id).map_err(|e| error(&e))?)
    }

    /// Posts a poll; its message (`content.type == "pollCreate"`) appears in
    /// the conversation, its tally comes from `pollView`.
    #[wasm_bindgen(js_name = createPoll, unchecked_return_type = "MessageId")]
    pub async fn create_poll(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "PollCreate")] poll: JsValue,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let poll: PollCreate = from_js(poll)?;
        let message = self.client.create_poll(id, poll).await.map_err(|e| error(&e))?;
        to_js(&message)
    }

    /// Votes (`choices`: bit set of option indices), replacing our earlier
    /// vote.
    #[wasm_bindgen(js_name = votePoll)]
    pub async fn vote_poll(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] poll: String,
        choices: u16,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let poll = MessageId::from_text(&poll).map_err(|e| error(&e))?;
        self.client.vote_poll(id, poll, choices).await.map_err(|e| error(&e))
    }

    /// Closes one of our polls.
    #[wasm_bindgen(js_name = closePoll)]
    pub async fn close_poll(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] poll: String,
    ) -> Result<(), JsValue> {
        let id = conversation(&id)?;
        let poll = MessageId::from_text(&poll).map_err(|e| error(&e))?;
        self.client.close_poll(id, poll).await.map_err(|e| error(&e))
    }

    /// A poll with its tally (refresh on `pollUpdated`).
    #[wasm_bindgen(js_name = pollView, unchecked_return_type = "PollView")]
    pub fn poll_view(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ConversationId")] id: String,
        #[wasm_bindgen(unchecked_param_type = "MessageId")] poll: String,
    ) -> Result<JsValue, JsValue> {
        let id = conversation(&id)?;
        let poll = MessageId::from_text(&poll).map_err(|e| error(&e))?;
        to_js(&self.client.poll_view(id, poll).map_err(|e| error(&e))?)
    }
}
