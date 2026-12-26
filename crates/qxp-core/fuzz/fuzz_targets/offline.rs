//! A platform without network and the configuration of the committed
//! version-1 fixtures: decoding a state or a configuration needs neither.
// Each target uses only part of this module.
#![allow(dead_code)]

use std::sync::OnceLock;

use futures::future::LocalBoxFuture;
use qxp_core::client::{ClientConfig, Platform, Socket};
use qxp_core::{CoreError, Result};

pub struct Offline;

#[async_trait::async_trait(?Send)]
impl Platform for Offline {
    async fn connect(&self, _url: &str) -> Result<Box<dyn Socket>> {
        Err(CoreError::Network("offline"))
    }
    async fn http_get(&self, _url: &str) -> Result<Vec<u8>> {
        Err(CoreError::Network("offline"))
    }
    fn now_ms(&self) -> u64 {
        1_761_264_000_000
    }
    fn sleep(&self, _ms: u64) -> LocalBoxFuture<'static, ()> {
        Box::pin(async {})
    }
}

const CONFIG_JSON: &[u8] = include_bytes!("../../tests/data/v1/client-config.json");

pub fn config() -> ClientConfig {
    static CONFIG: OnceLock<ClientConfig> = OnceLock::new();
    CONFIG
        .get_or_init(|| serde_json::from_slice(CONFIG_JSON).expect("fixture configuration"))
        .clone()
}
