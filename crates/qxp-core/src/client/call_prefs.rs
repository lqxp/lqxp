//! How this device shows our own picture in a call (the self view): hidden
//! or not, and the corner it was moved to. Kept with the device's state,
//! never synced and never sent.

use serde::{Deserialize, Serialize};

use super::Client;

/// Corner of the call stage that holds the self view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum SelfViewCorner {
    TopStart,
    TopEnd,
    BottomStart,
    #[default]
    BottomEnd,
}

/// The user's choice for the self view of calls on this device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(default, rename_all = "camelCase")]
pub struct CallSelfView {
    pub hidden: bool,
    pub corner: SelfViewCorner,
}

impl Client {
    #[must_use]
    pub fn call_self_view(&self) -> CallSelfView {
        self.state.ext.call_self_view.unwrap_or_default()
    }

    /// Keeps the choice; the default one leaves the state as it was
    /// before any choice.
    pub fn set_call_self_view(&mut self, view: CallSelfView) {
        let next = (view != CallSelfView::default()).then_some(view);
        if self.state.ext.call_self_view != next {
            self.state.ext.call_self_view = next;
            self.dirty = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::state::StateExt;

    #[test]
    fn the_self_view_choice_is_absent_until_made_and_survives_a_round_trip() {
        let fresh = serde_json::to_value(StateExt::default()).unwrap();
        assert!(fresh.get("call_self_view").is_none(), "older states write back the same bytes");

        let chosen = CallSelfView { hidden: true, corner: SelfViewCorner::TopStart };
        let ext = StateExt { call_self_view: Some(chosen), ..StateExt::default() };
        let json = serde_json::to_string(&ext).unwrap();
        let back: StateExt = serde_json::from_str(&json).unwrap();
        assert_eq!(back.call_self_view, Some(chosen));
    }

    #[test]
    fn only_a_real_choice_is_kept_and_marks_the_state_to_save() {
        let mut client = crate::client::bench::client().unwrap();
        assert_eq!(client.call_self_view(), CallSelfView::default());

        client.set_call_self_view(CallSelfView::default());
        assert!(!client.is_dirty(), "the default choice changes nothing");
        assert_eq!(client.state.ext.call_self_view, None);

        let chosen = CallSelfView { hidden: false, corner: SelfViewCorner::TopEnd };
        client.set_call_self_view(chosen);
        assert!(client.is_dirty());
        assert_eq!(client.call_self_view(), chosen);

        client.set_call_self_view(CallSelfView::default());
        assert_eq!(client.state.ext.call_self_view, None, "back to the default writes the state of before");
        assert_eq!(client.call_self_view(), CallSelfView::default());
    }

    #[test]
    fn the_boundary_shape_is_camel_case_and_refuses_an_unknown_corner() {
        let view = CallSelfView { hidden: true, corner: SelfViewCorner::BottomStart };
        assert_eq!(serde_json::to_string(&view).unwrap(), r#"{"hidden":true,"corner":"bottomStart"}"#);
        assert_eq!(serde_json::from_str::<CallSelfView>("{}").unwrap(), CallSelfView::default());
        assert!(serde_json::from_str::<CallSelfView>(r#"{"hidden":false,"corner":"middle"}"#).is_err());
    }
}
