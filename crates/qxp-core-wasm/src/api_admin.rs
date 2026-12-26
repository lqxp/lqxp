//! Server admin: the admin section signs each request to the
//! admin listener with the operator key; the page sends it. Badge grants
//! and revocations go only this way.

use std::collections::BTreeMap;

use qxp_core::admin;
use wasm_bindgen::prelude::*;

use crate::api_typed::{error, to_js};

/// The four signed headers of one admin request, valid one minute. `key`
/// is the operator key as `base64 admin.key`; nothing keeps it.
#[wasm_bindgen(js_name = adminSign, unchecked_return_type = "Record<string, string>")]
pub fn admin_sign(key: &str, method: &str, path: &str, body: &[u8]) -> Result<JsValue, JsValue> {
    let key = admin::operator_key(key).map_err(|e| error(&e))?;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let now = js_sys::Date::now() as u64;
    let headers = admin::sign_request(&key, method, path, body, now, admin::REQUEST_TTL_MS).map_err(|e| error(&e))?;
    to_js(&headers.into_iter().collect::<BTreeMap<_, _>>())
}

/// Path of an account's badges (`badge` absent) or of one of them.
#[wasm_bindgen(js_name = adminAccountBadgesPath)]
#[must_use]
pub fn admin_account_badges_path(login: &str, badge: Option<String>) -> String {
    admin::account_badges_path(login, badge.as_deref())
}
