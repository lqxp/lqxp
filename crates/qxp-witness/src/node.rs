//! The `qxp-witness` service: one key, up to three logs.
//!
//! * the Vitrine log and the channel heads are pulled every `interval`;
//! * feed checkpoints are pushed by the Poste to `POST /add-checkpoint`
//!   (200 with the cosignature, 409 with the size to prove from, 403 when
//!   the checkpoint is refused);
//! * `GET /latest` serves the last cosignature of each log and the count
//!   of refusals, for auditors and gossip. Clients never call a witness:
//!   cosignatures reach them through the QxChat server.
//!
//! It speaks plain HTTP on the address it is given; TLS is terminated in
//! front of it, as for the QxChat server.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;

use crate::{Added, AddCheckpoint, ChannelCosigned, ChannelPuller, CosignBody, FeedWitness, SizeJson, Step, Witness};
use qxp_core::translog::CosignatureJson;

/// Largest `POST /add-checkpoint` body: a checkpoint, a consistency proof
/// of at most 64 hashes, base64 and JSON overhead.
const MAX_ADD_BODY: usize = 16 * 1024;

/// Refusals since start, by log (a refusal is a fork, a rollback or a
/// malformed answer: the operator should be asked why).
#[derive(Debug, Default)]
pub struct Refusals {
    pub log: AtomicU64,
    pub feed: AtomicU64,
    pub channel: AtomicU64,
}

/// One witness service.
pub struct Node {
    pub log: Option<Witness>,
    pub feed: Option<FeedWitness>,
    pub channel: Option<ChannelPuller>,
    pub refusals: Refusals,
    latest_feed: std::sync::Mutex<Option<FeedCosigned>>,
}

/// A feed checkpoint and this witness's cosignature of it.
#[derive(Debug, Clone, Serialize)]
pub struct FeedCosigned {
    pub checkpoint: String,
    pub cosignature: CosignatureJson,
}

/// `GET /latest`.
#[derive(Debug, Serialize)]
pub struct Latest {
    pub log: Option<CosignBody>,
    pub feed: Option<FeedCosigned>,
    pub channel: Option<ChannelCosigned>,
    pub refused: [u64; 3],
}

impl Node {
    #[must_use]
    pub fn new(log: Option<Witness>, feed: Option<FeedWitness>, channel: Option<ChannelPuller>) -> Arc<Self> {
        Arc::new(Self { log, feed, channel, refusals: Refusals::default(), latest_feed: std::sync::Mutex::new(None) })
    }

    #[must_use]
    pub fn latest(&self) -> Latest {
        Latest {
            log: self.log.as_ref().and_then(Witness::latest),
            feed: self.latest_feed.lock().ok().and_then(|l| l.clone()),
            channel: self.channel.as_ref().and_then(ChannelPuller::latest),
            refused: [&self.refusals.log, &self.refusals.feed, &self.refusals.channel].map(|c| c.load(Ordering::Relaxed)),
        }
    }

    /// One pull of the log and of the channel.
    pub async fn pull(&self) {
        if let Some(log) = &self.log {
            match log.step().await {
                Ok(Step::Cosigned(size)) => tracing::info!(size, "log head cosigned"),
                Ok(Step::Unchanged) => {}
                Err(e) => {
                    self.refusals.log.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(error = %e, "log head not cosigned");
                }
            }
        }
        if let Some(channel) = &self.channel {
            match channel.step().await {
                Ok(Step::Cosigned(size)) => tracing::info!(size, "channel head cosigned"),
                Ok(Step::Unchanged) => {}
                Err(e) => {
                    self.refusals.channel.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(error = %e, "channel head not cosigned");
                }
            }
            match channel.step_logs().await {
                Ok((cosigned, failed)) => {
                    self.refusals.channel.fetch_add(failed, Ordering::Relaxed);
                    if cosigned > 0 {
                        tracing::info!(cosigned, "log heads cosigned");
                    }
                }
                Err(e) => {
                    self.refusals.channel.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(error = %e, "logs not listed");
                }
            }
        }
    }

    /// Pulls every `interval` until the process exits.
    pub async fn run_pulls(self: Arc<Self>, interval: Duration) {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            self.pull().await;
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/add-checkpoint", post(add_checkpoint))
            .route("/latest", get(latest))
            .layer(axum::extract::DefaultBodyLimit::max(MAX_ADD_BODY))
            .with_state(self)
    }
}

async fn add_checkpoint(State(node): State<Arc<Node>>, Json(request): Json<AddCheckpoint>) -> Response {
    let Some(feed) = &node.feed else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match feed.add_checkpoint(&request) {
        Ok(Added::Cosigned(cosignature)) => {
            if let Ok(mut latest) = node.latest_feed.lock() {
                *latest = Some(FeedCosigned { checkpoint: request.checkpoint, cosignature: cosignature.clone() });
            }
            Json(cosignature).into_response()
        }
        Ok(Added::Conflict(size)) => (StatusCode::CONFLICT, Json(SizeJson { size })).into_response(),
        Err(e) => {
            node.refusals.feed.fetch_add(1, Ordering::Relaxed);
            tracing::error!(error = %e, "feed checkpoint not cosigned");
            StatusCode::FORBIDDEN.into_response()
        }
    }
}

async fn latest(State(node): State<Arc<Node>>) -> Response {
    Json(node.latest()).into_response()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::FeedPusher;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use qxp_core::checkpoint::CheckpointSigner;
    use qxp_core::merkle::{leaf_data_from_digest, ProofTree};
    use qxp_core::sig::{MlDsa65Key, MlDsa65Public};
    use qxp_core::translog::WitnessPolicy;

    fn tree(n: u64, salt: u8) -> ProofTree {
        let mut t = ProofTree::new();
        for i in 0..n {
            t.push(leaf_data_from_digest(i, &[salt; 32], &[2; 32])).unwrap();
        }
        t
    }

    /// A feed witness service on a loopback port.
    async fn serve(seed: u8, feed_key: &MlDsa65Public, dir: &std::path::Path) -> String {
        let witness = FeedWitness::new(MlDsa65Key::from_seed(&[seed; 32]), feed_key.clone(), dir.join(format!("feed-{seed}.json"))).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let router = Node::new(None, Some(witness), None).router();
        tokio::spawn(async move { axum::serve(listener, router).await });
        url
    }

    /// Three witnesses, two required: one down still leaves enough; a fork
    /// shown after the true head gets only the lying witness's signature.
    /// But an operator that shows each honest witness only one branch from
    /// the start gets each branch cosigned by one honest witness and the
    /// liar: with 3 witnesses and a threshold of 2, a split view needs one
    /// corrupt witness (quorums of 2 among 3 share a single witness).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_of_three_feed_witnesses_over_http() {
        let dir = std::env::temp_dir().join(format!("qxp-node-{}", hex::encode(qxp_core::kdf::random::<6>().unwrap())));
        std::fs::create_dir_all(&dir).unwrap();
        let signer = CheckpointSigner::new(MlDsa65Key::generate().unwrap());
        let feed_key = MlDsa65Public::from_bytes(&signer.public()).unwrap();
        let (a, b) = (serve(1, &feed_key, &dir).await, serve(2, &feed_key, &dir).await);
        let down = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        let liar = MlDsa65Key::from_seed(&[3; 32]);
        let keys: Vec<String> = (1..=3u8).map(|s| B64.encode(MlDsa65Key::from_seed(&[s; 32]).public())).collect();
        let policy = WitnessPolicy::new(&keys, 2).unwrap();
        let pushers: Vec<FeedPusher> = [&a, &b, &down].iter().map(|u| FeedPusher::new(u).unwrap()).collect();

        let (t4, t9) = (tree(4, 1), tree(9, 1));
        let cp4 = signer.sign(1, 0, 0, 4, t4.root(), 10).unwrap();
        let mut cosigs = Vec::new();
        for p in &pushers {
            if let Ok(c) = p.push(&cp4, p.held_size(0), &[]).await {
                cosigs.push(c);
            }
        }
        assert_eq!(cosigs.len(), 2, "the third witness is down");
        policy.check_checkpoint(&cp4, &cosigs).unwrap();
        assert!(policy.check_checkpoint(&cp4, &cosigs[..1]).is_err(), "one cosignature is below the threshold");

        // A pusher that does not know the witness's size learns it from
        // the 409 and proves the next checkpoint from there.
        let fresh = FeedPusher::new(&a).unwrap();
        let cp9 = signer.sign(1, 0, 0, 9, t9.root(), 11).unwrap();
        assert!(fresh.push(&cp9, 0, &[]).await.is_err());
        assert_eq!(fresh.held_size(0), 4);
        fresh.push(&cp9, 4, &t9.consistency_between(4, 9).unwrap()).await.unwrap();

        // Split view: a fork of size 9 after the true one. Both honest
        // witnesses refuse it; the liar's cosignature alone is not enough.
        let forked = signer.sign(1, 0, 0, 9, tree(9, 7).root(), 12).unwrap();
        let p_b = &pushers[1];
        assert!(p_b.push(&forked, 4, &tree(9, 7).consistency_between(4, 9).unwrap()).await.is_err());
        assert!(fresh.push(&forked, 9, &[]).await.is_err());
        let lie = CosignatureJson {
            witness: B64.encode(liar.public()),
            time_ms: 12,
            signature: B64.encode(liar.sign(&qxp_core::checkpoint::feed_cosigned_message(&forked, 12), qxp_core::checkpoint::FEED_COSIGNATURE_SIG_CONTEXT).unwrap()),
        };
        assert!(policy.check_checkpoint(&forked, std::slice::from_ref(&lie)).is_err(), "split view caught");
        let other_dir = dir.join("b-saw-only-the-fork");
        std::fs::create_dir_all(&other_dir).unwrap();
        let b_fooled = FeedPusher::new(&serve(2, &feed_key, &other_dir).await).unwrap();
        let fooled = b_fooled.push(&forked, 0, &[]).await.unwrap();
        policy.check_checkpoint(&forked, &[lie, fooled]).unwrap();

        let latest = Node::new(None, None, None).latest();
        assert!(latest.feed.is_none());
        let answer: serde_json::Value = reqwest::get(format!("{a}/latest")).await.unwrap().json().await.unwrap();
        assert_eq!(answer["refused"][1], 1, "the fork shown to witness a is counted");
        assert_eq!(answer["feed"]["cosignature"]["witness"], keys[0]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
