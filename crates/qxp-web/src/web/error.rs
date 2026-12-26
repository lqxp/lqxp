use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebFailureKind {
    External,
    System,
    Configuration,
    /// Signature, digest, manifest or archive-structure verification failed.
    Integrity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebError {
    kind: WebFailureKind,
    stage: String,
    detail: String,
}

impl WebError {
    pub fn simple(kind: WebFailureKind, stage: impl Into<String>, detail: impl AsRef<str>) -> Self {
        Self {
            kind,
            stage: stage.into(),
            detail: detail.as_ref().to_owned(),
        }
    }

    pub fn kind(&self) -> WebFailureKind {
        self.kind
    }
}

impl fmt::Display for WebError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "web preparation failed during {}", self.stage)?;
        if !self.detail.trim().is_empty() {
            write!(formatter, ": {}", self.detail.trim())?;
        }
        Ok(())
    }
}

impl std::error::Error for WebError {}
