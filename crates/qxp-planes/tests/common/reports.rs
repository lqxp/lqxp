//! Reports to the admins, for the tests: a threat as an app writes it, and
//! an admin device that reads.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use qxp_core::client::rpc::{Response, Rpc};
use qxp_core::noise::StaticPublic;
use qxp_core::report::{self, ReportedMessage, ReaderKey, Report, ReportKind, ReportPlace, ReportReason};
use qxp_core::sig::MlDsa65Key;
use qxp_wire::body::{Report as Wire, ReportAck, REPORT_MAX_LEN};
use qxp_wire::{op, Plane};

use super::{NativePlatform, Planes};

pub fn threat() -> Report {
    Report {
        number: [0; 16],
        kind: ReportKind::Person,
        reason: ReportReason::Harassment,
        place: ReportPlace::Private,
        name: "Yann Le Bihan".into(),
        at_name: "yann.lb".into(),
        room: String::new(),
        post: None,
        messages: vec![ReportedMessage { text: "I know where you live".into(), ..ReportedMessage::default() }],
        words: "He writes to my sister too".into(),
        diagnostics: String::new(),
    }
}

pub fn server(planes: &Planes) -> [u8; 32] {
    report::server_hash(&StaticPublic::from_bytes(&B64.decode(&planes.pinned.guichet_static).unwrap()).unwrap())
}

pub async fn poste_rpc(planes: &Planes) -> Rpc {
    let key = StaticPublic::from_bytes(&B64.decode(&planes.pinned.poste_static).unwrap()).unwrap();
    Rpc::open(NativePlatform::boxed().as_ref(), &format!("{}/v2/poste/rpc", planes.ws_base), Plane::Poste, &key).await.unwrap()
}

/// The request of `report`, sealed for `keys`.
pub fn request(planes: &Planes, token: &[u8], keys: &[&[u8]], report: &Report) -> Vec<u8> {
    let (list_hash, parts) = report::seal(&report.encode().unwrap(), keys, &server(planes)).unwrap();
    let mut body = Box::new([0u8; REPORT_MAX_LEN]);
    let len = Wire { token, list_hash, parts: &parts }.encode(&mut body).unwrap();
    body[..len].to_vec()
}

pub async fn send(planes: &Planes, body: &[u8]) -> Result<ReportAck, qxp_core::CoreError> {
    let mut rpc = poste_rpc(planes).await;
    let answer: Result<Response, _> = rpc.call(op::REPORT, body).await;
    rpc.close().await;
    answer.map(|a| {
        assert_eq!(a.op, op::REPORT_ACK);
        ReportAck::decode(&a.body).unwrap()
    })
}

/// An admin device that reads reports.
pub struct Reader {
    pub id: [u8; 32],
    pub key: ReaderKey,
}

impl Reader {
    pub fn of(admin: &MlDsa65Key) -> Self {
        Self { id: admin.key_id(), key: ReaderKey::derive(admin).unwrap() }
    }

    pub async fn join(planes: &Planes) -> Self {
        let reader = Self::of(&MlDsa65Key::generate().unwrap());
        assert_eq!(planes.poste.set_report_reader(&reader.id, reader.key.public()).await.unwrap(), Some(true));
        reader
    }

    /// Everything this device can read, newest first.
    pub async fn read(&self, planes: &Planes) -> Vec<Report> {
        let page = planes.poste.report_page(&self.id, None, 30).await.unwrap();
        page.reports.iter().map(|r| self.key.open(&r.part, &r.list, &server(planes)).unwrap()).collect()
    }
}
