//! OPAQUE (RFC 9807) with the `TripleDhKem` key exchange (3DH + ML-KEM-768),
//! library: `opaque-ke` 4.1.0-pre.2, the only release
//! with `TripleDhKem`.
//!
//! The password never leaves the client; the client stretches with
//! Argon2id (m = 64 MiB, t = 3) inside OPAQUE.

use argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, Identifiers, RegistrationRequest, RegistrationResponse,
    RegistrationUpload, Ristretto255, ServerLogin, ServerLoginParameters, ServerRegistration,
    ServerSetup, TripleDhKem,
};
use rand_core::OsRng;
use zeroize::Zeroizing;

use crate::{CoreError, Result};

/// The ciphersuite of `qxp.2` accounts.
pub struct Suite;

impl opaque_ke::CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDhKem<Ristretto255, sha2::Sha512, opaque_ke::ml_kem::MlKem768>;
    type Ksf = Argon2<'static>;
}

/// Context string bound into every OPAQUE transcript.
pub const CONTEXT: &[u8] = b"qxp.2 opaque v1";
/// Server identifier bound into every transcript.
pub const SERVER_ID: &[u8] = b"qxp-guichet";

/// Argon2id parameters of the key stretching (protocol constants).
pub const ARGON2_M_KIB: u32 = 64 * 1024;
pub const ARGON2_T: u32 = 3;
pub const ARGON2_P: u32 = 1;

fn ksf() -> Result<Argon2<'static>> {
    let params = Params::new(ARGON2_M_KIB, ARGON2_T, ARGON2_P, None).map_err(|_| CoreError::Opaque)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Canonical form of a login name: NFKC, then lowercase, then NFC again
/// (lowercasing `İ` can leave its marks out of order). (The server keys
/// accounts by an HMAC of a confusable skeleton of this form.)
#[must_use]
pub fn canonical_login(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    name.trim().nfkc().collect::<String>().to_lowercase().nfc().collect()
}

fn identifiers(login: &str) -> Identifiers<'_> {
    Identifiers {
        client: Some(login.as_bytes()),
        server: Some(SERVER_ID),
    }
}

/// Client registration in progress.
pub struct ClientRegistrationState(ClientRegistration<Suite>);

/// Starts a registration: returns the `RegistrationRequest`.
pub fn client_register_start(password: &[u8]) -> Result<(Vec<u8>, ClientRegistrationState)> {
    let start = ClientRegistration::<Suite>::start(&mut OsRng, password).map_err(|_| CoreError::Opaque)?;
    Ok((
        start.message.serialize().to_vec(),
        ClientRegistrationState(start.state),
    ))
}

/// Finishes a registration: returns `(RegistrationUpload, export_key)`.
pub fn client_register_finish(
    state: ClientRegistrationState,
    password: &[u8],
    login: &str,
    response: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let response = RegistrationResponse::<Suite>::deserialize(response).map_err(|_| CoreError::Opaque)?;
    let ksf = ksf()?;
    let login = canonical_login(login);
    let result = state
        .0
        .finish(
            &mut OsRng,
            password,
            response,
            ClientRegistrationFinishParameters::new(identifiers(&login), Some(&ksf)),
        )
        .map_err(|_| CoreError::Opaque)?;
    Ok((
        result.message.serialize().to_vec(),
        Zeroizing::new(result.export_key.to_vec()),
    ))
}

/// Client login in progress.
pub struct ClientLoginState(ClientLogin<Suite>);

/// Result of a successful login.
pub struct LoginOutcome {
    /// `CredentialFinalization` (KE3) to send.
    pub ke3: Vec<u8>,
    pub session_key: Zeroizing<Vec<u8>>,
    pub export_key: Zeroizing<Vec<u8>>,
}

/// Starts a login: returns KE1.
pub fn client_login_start(password: &[u8]) -> Result<(Vec<u8>, ClientLoginState)> {
    let start = ClientLogin::<Suite>::start(&mut OsRng, password).map_err(|_| CoreError::Opaque)?;
    Ok((start.message.serialize().to_vec(), ClientLoginState(start.state)))
}

/// Finishes a login from KE2. A wrong password or a server that does not
/// hold the right record fails here (indistinguishably).
pub fn client_login_finish(
    state: ClientLoginState,
    password: &[u8],
    login: &str,
    ke2: &[u8],
) -> Result<LoginOutcome> {
    let response = CredentialResponse::<Suite>::deserialize(ke2).map_err(|_| CoreError::AuthFailed)?;
    let ksf = ksf()?;
    let login = canonical_login(login);
    let result = state
        .0
        .finish(
            &mut OsRng,
            password,
            response,
            ClientLoginFinishParameters::new(Some(CONTEXT), identifiers(&login), Some(&ksf)),
        )
        .map_err(|_| CoreError::AuthFailed)?;
    Ok(LoginOutcome {
        ke3: result.message.serialize().to_vec(),
        session_key: Zeroizing::new(result.session_key.to_vec()),
        export_key: Zeroizing::new(result.export_key.to_vec()),
    })
}

/// Server OPAQUE setup (OPRF seed + AKE key pair): the most sensitive
/// server secret.
pub struct ServerKeys(ServerSetup<Suite>);

impl ServerKeys {
    #[must_use]
    pub fn generate() -> Self {
        Self(ServerSetup::<Suite>::new(&mut OsRng))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(
            ServerSetup::<Suite>::deserialize(bytes).map_err(|_| CoreError::Invalid)?,
        ))
    }

    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.serialize().to_vec())
    }

    /// Registration step 1: evaluates the OPRF for `credential_id`.
    pub fn register_start(&self, request: &[u8], credential_id: &[u8]) -> Result<Vec<u8>> {
        let request = RegistrationRequest::<Suite>::deserialize(request).map_err(|_| CoreError::Opaque)?;
        let result = ServerRegistration::<Suite>::start(&self.0, request, credential_id)
            .map_err(|_| CoreError::Opaque)?;
        Ok(result.message.serialize().to_vec())
    }

    /// Registration step 2: the password file to store.
    pub fn register_finish(upload: &[u8]) -> Result<Vec<u8>> {
        let upload = RegistrationUpload::<Suite>::deserialize(upload).map_err(|_| CoreError::Opaque)?;
        Ok(ServerRegistration::<Suite>::finish(upload).serialize().to_vec())
    }

    /// Login step 1. With `password_file = None` (unknown account) OPAQUE
    /// answers with a fake record, so accounts cannot be enumerated.
    pub fn login_start(
        &self,
        password_file: Option<&[u8]>,
        ke1: &[u8],
        credential_id: &[u8],
        login: &str,
    ) -> Result<(Vec<u8>, ServerLoginState)> {
        let file = match password_file {
            Some(bytes) => Some(ServerRegistration::<Suite>::deserialize(bytes).map_err(|_| CoreError::Invalid)?),
            None => None,
        };
        let request = CredentialRequest::<Suite>::deserialize(ke1).map_err(|_| CoreError::Opaque)?;
        let login = canonical_login(login);
        let result = ServerLogin::start(
            &mut OsRng,
            &self.0,
            file,
            request,
            credential_id,
            ServerLoginParameters {
                context: Some(CONTEXT),
                identifiers: identifiers(&login),
            },
        )
        .map_err(|_| CoreError::Opaque)?;
        Ok((
            result.message.serialize().to_vec(),
            ServerLoginState {
                state: result.state,
                login,
            },
        ))
    }
}

/// Server login in progress (kept in memory for one connection).
pub struct ServerLoginState {
    state: ServerLogin<Suite>,
    login: String,
}

impl ServerLoginState {
    /// Login step 2: verifies KE3; returns the session key.
    pub fn finish(self, ke3: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let message = CredentialFinalization::<Suite>::deserialize(ke3).map_err(|_| CoreError::AuthFailed)?;
        let result = self
            .state
            .finish(
                message,
                ServerLoginParameters {
                    context: Some(CONTEXT),
                    identifiers: identifiers(&self.login),
                },
            )
            .map_err(|_| CoreError::AuthFailed)?;
        Ok(Zeroizing::new(result.session_key.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn register(server: &ServerKeys, login: &str, password: &[u8]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        let (req, state) = client_register_start(password).unwrap();
        let resp = server.register_start(&req, login.as_bytes()).unwrap();
        let (upload, export) = client_register_finish(state, password, login, &resp).unwrap();
        (ServerKeys::register_finish(&upload).unwrap(), export)
    }

    fn login(
        server: &ServerKeys,
        file: Option<&[u8]>,
        login: &str,
        password: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, LoginOutcome)> {
        let (ke1, state) = client_login_start(password)?;
        let (ke2, server_state) = server.login_start(file, &ke1, login.as_bytes(), login)?;
        let outcome = client_login_finish(state, password, login, &ke2)?;
        let key = server_state.finish(&outcome.ke3)?;
        Ok((key, outcome))
    }

    #[test]
    fn register_then_login_and_reject_wrong_password() {
        let server = ServerKeys::generate();
        let (file, export) = register(&server, "lea_07", b"correct horse");
        let (server_key, outcome) = login(&server, Some(&file), "lea_07", b"correct horse").unwrap();
        assert_eq!(&server_key[..], &outcome.session_key[..]);
        assert_eq!(&outcome.export_key[..], &export[..]);

        assert!(login(&server, Some(&file), "lea_07", b"wrong").is_err());
        // Unknown account: fake record, same failure.
        assert!(login(&server, None, "nobody", b"correct horse").is_err());
        // Persisted server keys keep working.
        let restored = ServerKeys::from_bytes(&server.to_bytes()).unwrap();
        assert!(login(&restored, Some(&file), "lea_07", b"correct horse").is_ok());
        // A record registered under another login does not open.
        assert!(login(&server, Some(&file), "lea_08", b"correct horse").is_err());
    }

    #[test]
    fn canonical_login_normalizes() {
        assert_eq!(canonical_login("  Léa_07 "), "léa_07");
        assert_eq!(canonical_login("ＬＥＡ"), "lea");
        // Lowercasing `İ` leaves a dot above that sorts after the marks
        // following it: the client logs in with the form it kept.
        let once = canonical_login("\u{130}\u{650}");
        assert_eq!(canonical_login(&once), once);
    }
}
