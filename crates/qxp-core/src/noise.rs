//! Inner post-quantum channel of the request planes:
//! Noise `hybridNK` (X25519 + ML-KEM-768 in the same messages), server
//! static keys pinned by the client. Implementation: `clatter`.
//!
//! `clatter`'s own RustCrypto ML-KEM backend depends on `ml-kem 0.2`, whose
//! `kem` requirement resolves to a version it does not compile with next to
//! OpenMLS and opaque-ke (`ml-kem 0.3`). [`MlKem768`] implements clatter's
//! `Kem` trait over the `ml-kem 0.3` crate already in the dependency graph:
//! FIPS 203 key generation from a 64-byte seed and encapsulation from a
//! 32-byte message, both drawn from clatter's RNG. No primitive is
//! re-implemented.

use clatter::bytearray::{ByteArray, HeapArray, SensitiveByteArray};
use clatter::crypto::cipher::ChaChaPoly;
use clatter::crypto::dh::X25519;
use clatter::crypto::hash::Sha256;
use clatter::error::{KemError, KemResult};
use clatter::handshakepattern::noise_hybrid_nk;
use clatter::traits::{CryptoComponent, Dh, Handshaker, Kem, Rng};
use clatter::transportstate::TransportState;
use clatter::{HybridHandshake, HybridHandshakeParams, KeyPair};
use ml_kem::kem::{Decapsulate, KeyExport};
use zeroize::Zeroize;

use crate::{CoreError, Result};

/// ML-KEM-768 sizes (FIPS 203).
pub const MLKEM768_PK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
/// Seed form of the decapsulation key (`d ‖ z`).
pub const MLKEM768_SEED_LEN: usize = 64;
/// X25519 public key length.
pub const X25519_LEN: usize = 32;

/// Largest Noise transport message (Noise limit).
pub const NOISE_MAX: usize = 65_535;
/// ChaCha20-Poly1305 tag carried by every transport message.
const TAG_LEN: usize = 16;

/// ML-KEM-768 for clatter, backed by `ml-kem 0.3`.
#[derive(Clone)]
pub struct MlKem768;

impl CryptoComponent for MlKem768 {
    fn name() -> &'static str {
        "MLKEM768"
    }
}

impl Kem for MlKem768 {
    type SecretKey = SensitiveByteArray<HeapArray<MLKEM768_SEED_LEN>>;
    type PubKey = HeapArray<MLKEM768_PK_LEN>;
    type Ct = HeapArray<MLKEM768_CT_LEN>;
    type Ss = SensitiveByteArray<[u8; 32]>;

    fn genkey_rng<R: Rng>(rng: &mut R) -> KemResult<KeyPair<Self::PubKey, Self::SecretKey>> {
        let mut seed = [0u8; MLKEM768_SEED_LEN];
        rng.fill_bytes(&mut seed);
        let dk = ml_kem::DecapsulationKey768::from_seed(seed.into());
        let pk = dk.encapsulation_key().to_bytes();
        let pair = KeyPair {
            public: Self::PubKey::from_slice(pk.as_slice()),
            secret: Self::SecretKey::from_slice(&seed),
        };
        seed.zeroize();
        Ok(pair)
    }

    fn encapsulate<R: Rng>(pk: &[u8], rng: &mut R) -> KemResult<(Self::Ct, Self::Ss)> {
        let encoded: &ml_kem::array::Array<u8, _> = pk.try_into().map_err(|_| KemError::Input)?;
        let ek = ml_kem::EncapsulationKey768::new(encoded).map_err(|_| KemError::Input)?;
        let mut m = [0u8; 32];
        rng.fill_bytes(&mut m);
        let (ct, mut ss) = ek.encapsulate_deterministic(&m.into());
        m.zeroize();
        let out = (
            Self::Ct::from_slice(ct.as_slice()),
            Self::Ss::from_slice(ss.as_slice()),
        );
        ss.zeroize();
        Ok(out)
    }

    fn decapsulate(ct: &[u8], sk: &[u8]) -> KemResult<Self::Ss> {
        let mut seed: [u8; MLKEM768_SEED_LEN] = sk.try_into().map_err(|_| KemError::Input)?;
        let dk = ml_kem::DecapsulationKey768::from_seed(seed.into());
        seed.zeroize();
        let encoded: &ml_kem::array::Array<u8, _> = ct.try_into().map_err(|_| KemError::Input)?;
        let mut ss = dk.decapsulate(encoded);
        let out = Self::Ss::from_slice(ss.as_slice());
        ss.zeroize();
        Ok(out)
    }
}

type Handshake = HybridHandshake<X25519, MlKem768, MlKem768, ChaChaPoly, Sha256>;

/// Prologue binding the handshake to the protocol and the plane.
fn prologue(plane: &str) -> Vec<u8> {
    let mut out = b"qxp.2 hybridNK v1 ".to_vec();
    out.extend_from_slice(plane.as_bytes());
    out
}

/// Server static keys (secret part only on the server).
pub struct StaticKeys {
    dh: KeyPair<<X25519 as Dh>::PubKey, <X25519 as Dh>::PrivateKey>,
    kem: KeyPair<<MlKem768 as Kem>::PubKey, <MlKem768 as Kem>::SecretKey>,
}

/// Public half of the server static keys, pinned by clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticPublic {
    pub dh: [u8; X25519_LEN],
    pub kem: Vec<u8>,
}

impl StaticPublic {
    /// `x25519 (32) ‖ ml-kem-768 (1184)`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.dh.to_vec();
        out.extend_from_slice(&self.kem);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != X25519_LEN + MLKEM768_PK_LEN {
            return Err(CoreError::Invalid);
        }
        let mut dh = [0u8; X25519_LEN];
        dh.copy_from_slice(&bytes[..X25519_LEN]);
        Ok(Self {
            dh,
            kem: bytes[X25519_LEN..].to_vec(),
        })
    }
}

impl StaticKeys {
    /// Fresh static keys.
    pub fn generate() -> Result<Self> {
        let mut rng = clatter::crypto::rng::DefaultRng;
        Ok(Self {
            dh: X25519::genkey_rng(&mut rng).map_err(|_| CoreError::Random)?,
            kem: MlKem768::genkey_rng(&mut rng).map_err(|_| CoreError::Random)?,
        })
    }

    /// Restores from `x25519 secret (32) ‖ ml-kem seed (64)`.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 + MLKEM768_SEED_LEN {
            return Err(CoreError::Invalid);
        }
        let dh_secret = <X25519 as Dh>::PrivateKey::from_slice(&bytes[..32]);
        let dh_public = X25519::pubkey(&dh_secret);
        let seed: [u8; MLKEM768_SEED_LEN] = bytes[32..].try_into().map_err(|_| CoreError::Invalid)?;
        let dk = ml_kem::DecapsulationKey768::from_seed(seed.into());
        let pk = dk.encapsulation_key().to_bytes();
        Ok(Self {
            dh: KeyPair {
                public: dh_public,
                secret: dh_secret,
            },
            kem: KeyPair {
                public: <MlKem768 as Kem>::PubKey::from_slice(pk.as_slice()),
                secret: <MlKem768 as Kem>::SecretKey::from_slice(&seed),
            },
        })
    }

    /// Secret bytes for encrypted storage (`x25519 ‖ ml-kem seed`).
    #[must_use]
    pub fn secret_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        let mut out = self.dh.secret.as_slice().to_vec();
        out.extend_from_slice(self.kem.secret.as_slice());
        zeroize::Zeroizing::new(out)
    }

    #[must_use]
    pub fn public(&self) -> StaticPublic {
        let mut dh = [0u8; X25519_LEN];
        dh.copy_from_slice(self.dh.public.as_slice());
        StaticPublic {
            dh,
            kem: self.kem.public.as_slice().to_vec(),
        }
    }
}

/// Established channel (transport phase).
pub struct Channel {
    transport: TransportState<ChaChaPoly, Sha256>,
}

impl Channel {
    /// Encrypts one message (max `NOISE_MAX - 16` bytes of plaintext).
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() + TAG_LEN > NOISE_MAX {
            return Err(CoreError::TooLarge);
        }
        self.transport.send_vec(plaintext).map_err(|_| CoreError::Noise)
    }

    /// Decrypts one message; any failure is fatal for the channel.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() > NOISE_MAX {
            return Err(CoreError::TooLarge);
        }
        // clatter's `receive_vec` subtracts the tag length unchecked.
        if ciphertext.len() < TAG_LEN {
            return Err(CoreError::Noise);
        }
        self.transport.receive_vec(ciphertext).map_err(|_| CoreError::Noise)
    }

    /// Handshake hash, for channel binding of session proofs.
    #[must_use]
    pub fn handshake_hash(&self) -> [u8; 32] {
        let hash = self.transport.get_handshake_hash();
        let mut out = [0u8; 32];
        out.copy_from_slice(hash.as_slice());
        out
    }
}

/// Client side of the handshake.
pub struct Initiator {
    hs: Handshake,
}

impl Initiator {
    /// Starts a handshake towards a server whose static keys are pinned.
    pub fn new(plane: &str, server: &StaticPublic) -> Result<Self> {
        let pro = prologue(plane);
        if server.kem.len() != MLKEM768_PK_LEN {
            return Err(CoreError::Invalid);
        }
        let params = HybridHandshakeParams::<X25519, MlKem768, MlKem768>::new(noise_hybrid_nk(), true)
            .with_prologue(&pro)
            .with_rs(<X25519 as Dh>::PubKey::from_slice(&server.dh))
            .with_rs_kem(<MlKem768 as Kem>::PubKey::from_slice(&server.kem));
        Ok(Self {
            hs: Handshake::new(params).map_err(|_| CoreError::Noise)?,
        })
    }

    /// First message, carrying `payload` (the `HELLO` message).
    pub fn write_first(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; NOISE_MAX];
        let n = self
            .hs
            .write_message(payload, &mut buf)
            .map_err(|_| CoreError::Noise)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Reads the second message; returns its payload (the `WELCOME`
    /// message) and the established channel.
    pub fn read_second(mut self, message: &[u8]) -> Result<(Vec<u8>, Channel)> {
        if message.len() > NOISE_MAX {
            return Err(CoreError::TooLarge);
        }
        let mut buf = vec![0u8; NOISE_MAX];
        let n = self
            .hs
            .read_message(message, &mut buf)
            .map_err(|_| CoreError::Noise)?;
        buf.truncate(n);
        if !self.hs.is_finished() {
            return Err(CoreError::Noise);
        }
        let transport = self.hs.finalize().map_err(|_| CoreError::Noise)?;
        Ok((buf, Channel { transport }))
    }
}

/// Server side of the handshake.
pub struct Responder {
    hs: Handshake,
}

impl Responder {
    pub fn new(plane: &str, keys: &StaticKeys) -> Result<Self> {
        let pro = prologue(plane);
        let params = HybridHandshakeParams::<X25519, MlKem768, MlKem768>::new(noise_hybrid_nk(), false)
            .with_prologue(&pro)
            .with_s(keys.dh.clone())
            .with_s_kem(keys.kem.clone());
        Ok(Self {
            hs: Handshake::new(params).map_err(|_| CoreError::Noise)?,
        })
    }

    /// Reads the first message and returns its payload.
    pub fn read_first(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        if message.len() > NOISE_MAX {
            return Err(CoreError::TooLarge);
        }
        let mut buf = vec![0u8; NOISE_MAX];
        let n = self
            .hs
            .read_message(message, &mut buf)
            .map_err(|_| CoreError::Noise)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Writes the second message carrying `payload`.
    pub fn write_second(mut self, payload: &[u8]) -> Result<(Vec<u8>, Channel)> {
        let mut buf = vec![0u8; NOISE_MAX];
        let n = self
            .hs
            .write_message(payload, &mut buf)
            .map_err(|_| CoreError::Noise)?;
        buf.truncate(n);
        if !self.hs.is_finished() {
            return Err(CoreError::Noise);
        }
        let transport = self.hs.finalize().map_err(|_| CoreError::Noise)?;
        Ok((buf, Channel { transport }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake(keys: &StaticKeys, pinned: &StaticPublic) -> Result<(Channel, Channel)> {
        let mut client = Initiator::new("guichet", pinned)?;
        let m1 = client.write_first(b"HELLO")?;
        let mut server = Responder::new("guichet", keys)?;
        assert_eq!(server.read_first(&m1)?, b"HELLO");
        let (m2, server_channel) = server.write_second(b"WELCOME")?;
        let (payload, client_channel) = client.read_second(&m2)?;
        assert_eq!(payload, b"WELCOME");
        Ok((client_channel, server_channel))
    }

    #[test]
    fn hybrid_nk_round_trip_and_sizes() {
        let keys = StaticKeys::generate().unwrap();
        let (mut c, mut s) = handshake(&keys, &keys.public()).unwrap();
        assert_eq!(c.handshake_hash(), s.handshake_hash());
        let ct = c.seal(b"DEPOSIT").unwrap();
        assert_eq!(s.open(&ct).unwrap(), b"DEPOSIT");
        let ct = s.seal(b"ACK").unwrap();
        assert_eq!(c.open(&ct).unwrap(), b"ACK");
        // Replay of a transport message is refused (nonce).
        let ct = c.seal(b"once").unwrap();
        s.open(&ct).unwrap();
        assert!(s.open(&ct).is_err());
    }

    #[test]
    fn first_message_fits_the_handshake_budget() {
        // First message <= 4096 bytes with a 512-byte HELLO message.
        let keys = StaticKeys::generate().unwrap();
        let mut client = Initiator::new("poste", &keys.public()).unwrap();
        let m1 = client.write_first(&[0u8; 512]).unwrap();
        assert!(m1.len() <= 4096, "{}", m1.len());
    }

    #[test]
    fn wrong_pinned_key_fails() {
        let keys = StaticKeys::generate().unwrap();
        let other = StaticKeys::generate().unwrap();
        // Client pins `other`: the server cannot read the first message.
        let mut client = Initiator::new("guichet", &other.public()).unwrap();
        let m1 = client.write_first(b"HELLO").unwrap();
        let mut server = Responder::new("guichet", &keys).unwrap();
        assert!(server.read_first(&m1).is_err());
    }

    #[test]
    fn plane_is_bound_by_the_prologue() {
        let keys = StaticKeys::generate().unwrap();
        let mut client = Initiator::new("poste", &keys.public()).unwrap();
        let m1 = client.write_first(b"HELLO").unwrap();
        let mut server = Responder::new("guichet", &keys).unwrap();
        assert!(server.read_first(&m1).is_err());
    }

    #[test]
    fn tampered_or_truncated_messages_fail() {
        let keys = StaticKeys::generate().unwrap();
        let mut client = Initiator::new("guichet", &keys.public()).unwrap();
        let m1 = client.write_first(b"HELLO").unwrap();
        let mut bad = m1.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(Responder::new("guichet", &keys).unwrap().read_first(&bad).is_err());
        assert!(Responder::new("guichet", &keys).unwrap().read_first(&m1[..m1.len() - 10]).is_err());
    }

    #[test]
    fn replayed_first_message_gives_the_attacker_nothing() {
        let keys = StaticKeys::generate().unwrap();
        let mut client = Initiator::new("guichet", &keys.public()).unwrap();
        let m1 = client.write_first(b"HELLO").unwrap();
        // Legitimate session.
        let mut server = Responder::new("guichet", &keys).unwrap();
        server.read_first(&m1).unwrap();
        let (m2, _s) = server.write_second(b"WELCOME").unwrap();
        let (_, mut c) = client.read_second(&m2).unwrap();
        // Replay: the server answers with fresh ephemerals; the replayer
        // cannot read the reply nor produce valid transport messages.
        let mut replay = Responder::new("guichet", &keys).unwrap();
        replay.read_first(&m1).unwrap();
        let (_m2b, mut s2) = replay.write_second(b"WELCOME").unwrap();
        let forged = c.seal(b"DEPOSIT").unwrap();
        assert!(s2.open(&forged).is_err());
    }

    #[test]
    fn transport_messages_shorter_than_a_tag_are_refused() {
        let keys = StaticKeys::generate().unwrap();
        let (mut c, mut s) = handshake(&keys, &keys.public()).unwrap();
        for len in 0..16 {
            assert_eq!(s.open(&vec![0u8; len]).unwrap_err(), CoreError::Noise, "{len} bytes");
            assert_eq!(c.open(&vec![0u8; len]).unwrap_err(), CoreError::Noise, "{len} bytes");
        }
    }

    #[test]
    fn static_keys_persist() {
        let keys = StaticKeys::generate().unwrap();
        let restored = StaticKeys::from_secret_bytes(&keys.secret_bytes()).unwrap();
        assert_eq!(restored.public(), keys.public());
        let encoded = keys.public().to_bytes();
        assert_eq!(StaticPublic::from_bytes(&encoded).unwrap(), keys.public());
    }
}
