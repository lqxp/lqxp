use std::{path::Path, sync::Arc};

use crate::{
    config::Config,
    web::{release, WebContent, WebError, WebFailureKind},
};

fn configuration_error(detail: impl ToString) -> WebError {
    WebError::simple(WebFailureKind::Configuration, "web configuration", detail.to_string())
}

/// Prepares what `/app/*` will serve, before any other side effect of the
/// server (listening socket): the configured release, verified from the
/// local cache and downloaded only when missing. `LQXP_SKIP_WEB_PREPARE`
/// serves the local files of `publicDir` instead (development).
pub async fn startup_preflight(config: Config, root: &Path) -> Result<(Config, WebContent), WebError> {
    if std::env::var("LQXP_SKIP_WEB_PREPARE").is_ok() {
        tracing::info!(
            "skipping the web release, serving local files from {}",
            config.network.public_dir
        );
        let content = WebContent::Directory {
            root: config.network.public_dir.clone().into(),
            index: config.network.webchat_index.clone(),
        };
        return Ok((config, content));
    }

    let settings = config.web.release_settings().map_err(configuration_error)?;
    let web_dir = config.web.checkout_path(root).map_err(configuration_error)?;
    let loaded = release::prepare_release(&settings, &web_dir).await?;
    tracing::info!(directory = %loaded.dir.display(), "web release ready");
    Ok((config, WebContent::Bundle(Arc::new(loaded.bundle))))
}
