//! Reports to the server's admins ([`crate::report`]). One leaves alone, on
//! a connection of its own, a random time after Send: neither the moment
//! nor the connection ties it to what the person was doing. It is paid
//! with a token taken at once, so the person learns right away when none is
//! left today.

use qxp_wire::body::{Report as Wire, ReportAck, ReportKeys, REPORT_MAX_LEN};
use qxp_wire::{op, Plane};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::maintenance::random_in;
use super::messaging::{is_transient, is_transport};
use super::rpc::Rpc;
use super::state::StoredToken;
use super::Client;
use crate::report::{self, Report, ReportKind};
use crate::tokens::Context;
use crate::{kdf, CoreError, Result};

/// From Send to the first attempt, and between two attempts.
pub const DELAY_MS: (u64, u64) = (5 * 60_000, 60 * 60_000);
/// The delay doubles after each failure, this many times.
const MAX_DOUBLINGS: u8 = 3;
/// Reports waiting at once: each keeps its sealed body in the state.
pub const MAX_WAITING: usize = 4;
/// The readers may change between the list and the report.
const MAX_SEALS: usize = 3;

/// A report waiting to leave.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingReport {
    pub number: [u8; 16],
    /// The padded text ([`Report::encode`]).
    #[serde(with = "base64_bytes")]
    pub text: Vec<u8>,
    /// Absent once the Poste refused it: another one is taken when there
    /// is one.
    pub token: Option<StoredToken>,
    /// The request, once sealed. Kept until answered: sent again byte for
    /// byte, it cannot be stored twice.
    #[serde(default, with = "base64_bytes", skip_serializing_if = "Vec::is_empty")]
    pub body: Vec<u8>,
    pub send_at: u64,
    #[serde(default)]
    pub failures: u8,
    /// Why the last attempt failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Delay>,
}

/// Why a report has not left yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[serde(rename_all = "camelCase")]
pub enum Delay {
    /// No connection to the server.
    Offline,
    /// The server takes no report just now.
    Busy,
    /// The server keeps as many reports as it can.
    Full,
    /// No admin device reads reports.
    Nobody,
    /// Its token was refused or is too old, and none is left today.
    NoToken,
    Other,
}

impl Delay {
    fn of(e: &CoreError) -> Self {
        use qxp_wire::body::ErrorCode;
        match e {
            e if is_transport(e) => Self::Offline,
            CoreError::NoToken => Self::NoToken,
            CoreError::Remote(c) if [ErrorCode::Quota as u16, ErrorCode::Unavailable as u16].contains(c) => Self::Busy,
            _ => Self::Other,
        }
    }
}

/// A report not sent yet, for the page that lists them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingReport {
    pub report: Report,
    /// Time of the next attempt.
    pub send_at: u64,
    pub failures: u8,
    /// `None` before the first attempt.
    pub reason: Option<Delay>,
}

/// The state's extension is JSON, where a list of numbers takes four times
/// its bytes.
mod base64_bytes {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        B64.decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl Drop for PendingReport {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

enum Outcome {
    Sent,
    /// Tried again later; the same request when it is sealed.
    Later(Delay),
}

impl Client {
    /// Takes a report to send. `Invalid` when it is not as the person saw
    /// it ([`Report::prepare`]), `Conflict` when nobody reads reports or
    /// [`MAX_WAITING`] wait already, `NoToken` when none is left today. The
    /// last token of the day is kept for a person, a message or a room:
    /// bugs never use up the right to report a threat.
    pub fn queue_report(&mut self, mut report: Report) -> Result<[u8; 16]> {
        if self.state.session.is_none() {
            return Err(CoreError::NotLoggedIn);
        }
        if report.kind == ReportKind::Contest {
            return Err(CoreError::Invalid);
        }
        report.number = kdf::random()?;
        let text = report.encode()?.to_vec();
        if self.report_readers() == Some(0) {
            return Err(CoreError::Conflict("nobody reads reports"));
        }
        if self.state.ext.reports_out.len() >= MAX_WAITING {
            return Err(CoreError::Conflict("too many reports waiting"));
        }
        if report.kind == ReportKind::Bug && self.token_count(Context::Report) < 2 {
            return Err(CoreError::NoToken);
        }
        let token = Some(self.take_token_entry_now(Context::Report)?);
        let send_at = self.now().saturating_add(random_in(DELAY_MS));
        self.state.ext.reports_out.push(PendingReport { number: report.number, text, token, body: Vec::new(), send_at, failures: 0, reason: None });
        self.dirty = true;
        Ok(report.number)
    }

    /// Reports not sent yet.
    #[must_use]
    pub fn pending_reports(&self) -> Vec<WaitingReport> {
        let view = |p: &PendingReport| {
            Some(WaitingReport { report: Report::decode(&p.text).ok()?, send_at: p.send_at, failures: p.failures, reason: p.reason })
        };
        self.state.ext.reports_out.iter().filter_map(view).collect()
    }

    /// Withdraws a waiting report. True when it was never tried: an
    /// attempt that failed may have reached the server. Its token serves
    /// again unless a sealed request holds it.
    ///
    /// Limit: the app saves the state after the maintenance, not between
    /// sealing and sending. One that dies in between forgets the attempt:
    /// this says true, and the report may arrive twice with one number.
    pub fn cancel_report(&mut self, number: &[u8; 16]) -> Result<bool> {
        let at = self.state.ext.reports_out.iter().position(|p| p.number == *number).ok_or(CoreError::NotFound)?;
        let mut gone = self.state.ext.reports_out.remove(at);
        self.dirty = true;
        if gone.body.is_empty() {
            self.state.tokens.extend(gone.token.take());
        }
        Ok(gone.body.is_empty() && gone.failures == 0)
    }

    /// Admin devices that read reports, when last heard of: `Some(0)` means
    /// nobody does. That answer holds for its day only: an admin may have
    /// come since, and it stops every new report.
    #[must_use]
    pub fn report_readers(&self) -> Option<u8> {
        self.state.ext.report_readers.filter(|(day, n)| *n > 0 || *day == self.today()).map(|(_, n)| n)
    }

    /// Sends the first report due.
    pub(crate) async fn reports_due(&mut self) -> Result<()> {
        self.learn_report_readers().await;
        let now = self.now();
        let Some(at) = self.state.ext.reports_out.iter().position(|p| p.send_at <= now) else {
            return Ok(());
        };
        let outcome = self.send_report(at).await;
        self.dirty = true;
        if matches!(outcome, Ok(Outcome::Sent)) {
            self.state.ext.reports_out.remove(at);
            return Ok(());
        }
        let p = &mut self.state.ext.reports_out[at];
        p.send_at = now.saturating_add(random_in((DELAY_MS.0, DELAY_MS.1 << p.failures.min(MAX_DOUBLINGS))));
        p.failures = p.failures.saturating_add(1);
        p.reason = match &outcome {
            Ok(Outcome::Later(reason)) => Some(*reason),
            Ok(Outcome::Sent) => None,
            Err(e) => Some(Delay::of(e)),
        };
        match outcome {
            Err(e) if !is_transport(&e) && !is_transient(&e) => Err(e),
            _ => Ok(()),
        }
    }

    pub(super) fn reports_due_at(&self, due: &mut impl FnMut(u64)) {
        self.state.ext.reports_out.iter().for_each(|p| due(p.send_at));
    }

    /// Once a day, on a request connection already open for something
    /// else: no wake-up and no connection of its own, and the question
    /// never follows the opening of the report page.
    async fn learn_report_readers(&mut self) {
        let today = self.today();
        if self.state.ext.report_readers.is_some_and(|(day, _)| day >= today) || self.poste.is_none() || !self.poste_reusable() {
            return;
        }
        let Ok(answer) = self.poste_call_once(op::REPORT_KEYS, &[]).await else { return };
        if let Ok(keys) = ReportKeys::decode(&answer.body) {
            self.note_report_readers(keys.iter().len());
        }
    }

    fn note_report_readers(&mut self, n: usize) {
        self.state.ext.report_readers = Some((self.today(), u8::try_from(n).unwrap_or(u8::MAX)));
        self.dirty = true;
    }

    /// A token still good for `at`, its own or a new one.
    async fn report_token(&mut self, at: usize) -> Result<Vec<u8>> {
        self.fresh_token_keys().await?;
        let today = self.today();
        if let Some(t) = &self.state.ext.reports_out[at].token {
            if t.day.saturating_add(1) >= today && self.token_key_current(Context::Report, &t.token) {
                return Ok(t.token.clone());
            }
        }
        // The sealed request held the old token.
        self.state.ext.reports_out[at].body.clear();
        self.state.ext.reports_out[at].token = None;
        let new = self.take_token_entry_now(Context::Report)?;
        let token = new.token.clone();
        self.state.ext.reports_out[at].token = Some(new);
        Ok(token)
    }

    async fn send_report(&mut self, at: usize) -> Result<Outcome> {
        let token = self.report_token(at).await?;
        let mut rpc = Rpc::open(self.platform.as_ref(), &self.config.poste_rpc_url, Plane::Poste, &self.keys.poste).await?;
        self.note_welcome(&rpc.welcome);
        let result = self.send_report_on(&mut rpc, at, &token).await;
        rpc.close().await;
        if let Err(CoreError::Remote(code)) = &result {
            // Refused for good: spent, or of a key the Poste does not have.
            if [qxp_wire::body::ErrorCode::DoubleSpend as u16, qxp_wire::body::ErrorCode::Unauthorized as u16].contains(code) {
                self.state.ext.reports_out[at].body.clear();
                self.state.ext.reports_out[at].token = None;
                return Ok(Outcome::Later(Delay::Other));
            }
        }
        result
    }

    async fn send_report_on(&mut self, rpc: &mut Rpc, at: usize, token: &[u8]) -> Result<Outcome> {
        for _ in 0..MAX_SEALS {
            if self.state.ext.reports_out[at].body.is_empty() {
                let answer = rpc.call(op::REPORT_KEYS, &[]).await?;
                if answer.op != op::REPORT_KEYS {
                    return Err(CoreError::Invalid);
                }
                let keys: Vec<&[u8]> = ReportKeys::decode(&answer.body)?.iter().collect();
                self.note_report_readers(keys.len());
                if keys.is_empty() {
                    return Ok(Outcome::Later(Delay::Nobody));
                }
                let (list_hash, parts) =
                    report::seal(&self.state.ext.reports_out[at].text, &keys, &report::server_hash(&self.keys.guichet))?;
                let mut body = Box::new([0u8; REPORT_MAX_LEN]);
                let len = Wire { token, list_hash, parts: &parts }.encode(&mut body)?;
                self.state.ext.reports_out[at].body = body[..len].to_vec();
            }
            let body = self.state.ext.reports_out[at].body.clone();
            let answer = rpc.call(op::REPORT, &body).await?;
            if answer.op != op::REPORT_ACK {
                return Err(CoreError::Invalid);
            }
            match ReportAck::decode(&answer.body)? {
                ReportAck::Kept => return Ok(Outcome::Sent),
                ReportAck::ListChanged => self.state.ext.reports_out[at].body.clear(),
                ReportAck::Full => return Ok(Outcome::Later(Delay::Full)),
                ReportAck::Nobody => {
                    self.note_report_readers(0);
                    self.state.ext.reports_out[at].body.clear();
                    return Ok(Outcome::Later(Delay::Nobody));
                }
            }
        }
        Ok(Outcome::Later(Delay::Busy))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_waiting_report_keeps_its_stored_form() {
        let json = r#"{"number":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"text":"AQID","token":{"context":9,"day":20800,"token":[7,8]},"body":"BAU=","send_at":5,"failures":2,"reason":"noToken"}"#;
        let p: PendingReport = serde_json::from_str(json).unwrap();
        assert_eq!((&p.text[..], &p.body[..], p.send_at, p.failures, p.reason), (&[1, 2, 3][..], &[4, 5][..], 5, 2, Some(Delay::NoToken)));
        assert_eq!(p.token.as_ref().map(|t| (t.context, t.day, &t.token[..])), Some((9, 20_800, &[7, 8][..])));
        assert_eq!(serde_json::to_string(&p).unwrap(), json);
        // Not sealed yet, and its token refused.
        let bare: PendingReport = serde_json::from_str(r#"{"number":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"text":"","token":null,"send_at":5}"#).unwrap();
        assert!(bare.body.is_empty() && bare.token.is_none() && bare.failures == 0 && bare.reason.is_none());
        // Older states hold neither key, and none is written while empty.
        let empty = serde_json::to_string(&super::super::state::StateExt::default()).unwrap();
        assert!(!empty.contains("report") && !empty.contains("fixed_asked"), "{empty}");
    }

    #[test]
    fn a_failure_is_told_by_its_cause() {
        use qxp_wire::body::ErrorCode;
        for (e, reason) in [
            (CoreError::Timeout, Delay::Offline),
            (CoreError::NoToken, Delay::NoToken),
            (CoreError::Remote(ErrorCode::Quota as u16), Delay::Busy),
            (CoreError::Remote(ErrorCode::Unavailable as u16), Delay::Busy),
            (CoreError::Remote(ErrorCode::Invalid as u16), Delay::Other),
        ] {
            assert_eq!(Delay::of(&e), reason, "{e:?}");
        }
    }
}
