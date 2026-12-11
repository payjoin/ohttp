#![deny(warnings, clippy::pedantic)]
#![allow(clippy::missing_errors_doc)] // I'm too lazy
#![cfg_attr(
    not(all(feature = "client", feature = "server")),
    allow(dead_code, unused_imports)
)]

mod config;
mod err;
pub mod hpke;
#[cfg(feature = "nss")]
mod nss;
#[cfg(feature = "rust-hpke")]
mod rand;
#[cfg(feature = "rust-hpke")]
mod rh;

pub use crate::{
    config::{KeyConfig, SymmetricSuite},
    err::Error,
};

use crate::{
    err::Res,
    hpke::{Aead as AeadId, Kdf, Kem},
};
use byteorder::{NetworkEndian, ReadBytesExt, WriteBytesExt};
use log::trace;
use std::{
    cmp::max,
    convert::TryFrom,
    io::{BufReader, Read},
    mem::size_of,
};

#[cfg(feature = "nss")]
use crate::nss::random;
#[cfg(feature = "nss")]
use crate::nss::{
    aead::{Aead, Mode, NONCE_LEN},
    hkdf::{Hkdf, KeyMechanism},
    hpke::{Config as HpkeConfig, Exporter, HpkeR, HpkeS},
};

#[cfg(feature = "rust-hpke")]
use crate::rand::random;
#[cfg(feature = "rust-hpke")]
use crate::rh::{
    aead::{Aead, Mode, NONCE_LEN},
    hkdf::{Hkdf, KeyMechanism},
    hpke::{Config as HpkeConfig, Exporter, HpkeR, HpkeS},
};

/// The request header is a `KeyId` and 2 each for KEM, KDF, and AEAD identifiers
const REQUEST_HEADER_LEN: usize = size_of::<KeyId>() + 6;
const INFO_REQUEST: &[u8] = b"message/bhttp request";
/// The info used for HPKE export is `INFO_REQUEST`, a zero byte, and the header.
const INFO_LEN: usize = INFO_REQUEST.len() + 1 + REQUEST_HEADER_LEN;
const LABEL_RESPONSE: &[u8] = b"message/bhttp response";
const INFO_KEY: &[u8] = b"key";
const INFO_NONCE: &[u8] = b"nonce";

/// The type of a key identifier.
pub type KeyId = u8;

pub fn init() {
    #[cfg(feature = "nss")]
    nss::init();
}

/// Construct the info parameter we use to initialize an `HpkeS` instance.
fn build_info(key_id: KeyId, config: HpkeConfig) -> Res<Vec<u8>> {
    let mut info = Vec::with_capacity(INFO_LEN);
    info.extend_from_slice(INFO_REQUEST);
    info.push(0);
    info.write_u8(key_id)?;
    info.write_u16::<NetworkEndian>(u16::from(config.kem()))?;
    info.write_u16::<NetworkEndian>(u16::from(config.kdf()))?;
    info.write_u16::<NetworkEndian>(u16::from(config.aead()))?;
    trace!("HPKE info: {}", hex::encode(&info));
    Ok(info)
}

/// This is the sort of information we expect to receive from the receiver.
/// This might not be necessary if we agree on a format.
#[cfg(feature = "client")]
pub struct ClientRequest {
    hpke: HpkeS,
    header: Vec<u8>,
}

#[cfg(feature = "client")]
impl ClientRequest {
    /// Construct a `ClientRequest` from a specific `KeyConfig` instance.
    pub fn from_config(config: &KeyConfig) -> Res<Self> {
        // TODO(mt) choose the best config, not just the first.
        let selected = config.select(config.symmetric[0])?;

        // Build the info, which contains the message header.
        let info = build_info(config.key_id, selected)?;
        let hpke = HpkeS::new(selected, &config.pk, &info)?;

        let header = Vec::from(&info[INFO_REQUEST.len() + 1..]);
        debug_assert_eq!(header.len(), REQUEST_HEADER_LEN);
        Ok(Self { hpke, header })
    }

    /// Reads an encoded configuration and constructs a single use client sender.
    /// See `KeyConfig::decode` for the structure details.
    pub fn from_encoded_config(encoded_config: &[u8]) -> Res<Self> {
        let config = KeyConfig::decode(encoded_config)?;
        Self::from_config(&config)
    }

    /// Reads an encoded list of configurations and constructs a single use client sender
    /// from the first supported configuration.
    /// See `KeyConfig::decode_list` for the structure details.
    pub fn from_encoded_config_list(encoded_config_list: &[u8]) -> Res<Self> {
        let configs = KeyConfig::decode_list(encoded_config_list)?;
        configs
            .first()
            .map_or(Err(Error::Unsupported), Self::from_config)
    }

    /// Encapsulate a request.  This consumes this object.
    /// This produces a response handler and the bytes of an encapsulated request.
    pub fn encapsulate(mut self, request: &[u8]) -> Res<(Vec<u8>, ClientResponse)> {
        let extra =
            self.hpke.config().kem().n_enc() + self.hpke.config().aead().n_t() + request.len();
        let expected_len = self.header.len() + extra;

        let mut enc_request = self.header;
        enc_request.reserve_exact(extra);

        let enc = self.hpke.enc()?;
        enc_request.extend_from_slice(&enc);

        let mut ct = self.hpke.seal(&[], request)?;
        enc_request.append(&mut ct);

        debug_assert_eq!(expected_len, enc_request.len());
        Ok((enc_request, ClientResponse::new(self.hpke, enc)))
    }
}

/// A server can handle multiple requests.
/// It holds one or more key pairs, each with its own key identifier, and decapsulates
/// a request with the key pair its key identifier names.
#[cfg(feature = "server")]
#[derive(Debug, Clone)]
pub struct Server {
    configs: Vec<KeyConfig>,
}

#[cfg(feature = "server")]
impl Server {
    /// Create a new server configuration.
    /// # Panics
    /// If the configuration doesn't include a private key.
    pub fn new(config: KeyConfig) -> Res<Self> {
        Self::new_with_configs(vec![config])
    }

    /// Create a server that holds several configurations, for instance an old and a new
    /// key during rotation, or keys for different KEMs.
    /// # Panics
    /// If the list is empty, if a configuration doesn't include a private key, or if two
    /// configurations share a key identifier.
    pub fn new_with_configs(configs: Vec<KeyConfig>) -> Res<Self> {
        assert!(!configs.is_empty());
        for (i, config) in configs.iter().enumerate() {
            assert!(config.sk.is_some());
            assert!(
                configs[..i].iter().all(|c| c.key_id != config.key_id),
                "duplicate key_id {}",
                config.key_id
            );
        }
        Ok(Self { configs })
    }

    /// Get every configuration that this server uses, in the order given at construction.
    /// `KeyConfig::encode_list` encodes them as an "application/ohttp-keys" list.
    #[must_use]
    pub fn configs(&self) -> &[KeyConfig] {
        &self.configs
    }

    /// Remove encapsulation on a message.
    /// # Panics
    /// Not as a consequence of this code, but Rust won't know that for sure.
    #[allow(clippy::similar_names)] // for kem_id and key_id
    pub fn decapsulate(&self, enc_request: &[u8]) -> Res<(Vec<u8>, ServerResponse)> {
        if enc_request.len() < REQUEST_HEADER_LEN {
            return Err(Error::Truncated);
        }
        let mut r = BufReader::new(enc_request);
        let key_id = r.read_u8()?;
        let config = self
            .configs
            .iter()
            .find(|c| c.key_id == key_id)
            .ok_or(Error::KeyId)?;
        let kem_id = Kem::try_from(r.read_u16::<NetworkEndian>()?)?;
        if kem_id != config.kem {
            return Err(Error::InvalidKem);
        }
        let kdf_id = Kdf::try_from(r.read_u16::<NetworkEndian>()?)?;
        let aead_id = AeadId::try_from(r.read_u16::<NetworkEndian>()?)?;
        let sym = SymmetricSuite::new(kdf_id, aead_id);

        let info = build_info(key_id, HpkeConfig::new(config.kem, sym.kdf(), sym.aead()))?;

        let cfg = config.select(sym)?;
        let mut enc = vec![0; cfg.kem().n_enc()];
        r.read_exact(&mut enc)?;
        let mut hpke = HpkeR::new(cfg, &config.pk, config.sk.as_ref().unwrap(), &enc, &info)?;

        let mut ct = Vec::new();
        r.read_to_end(&mut ct)?;

        let request = hpke.open(&[], &ct)?;
        Ok((request, ServerResponse::new(&hpke, enc)?))
    }
}

fn entropy(config: HpkeConfig) -> usize {
    max(config.aead().n_n(), config.aead().n_k())
}

fn make_aead(
    mode: Mode,
    cfg: HpkeConfig,
    exp: &impl Exporter,
    enc: Vec<u8>,
    response_nonce: &[u8],
) -> Res<Aead> {
    let secret = exp.export(LABEL_RESPONSE, entropy(cfg))?;
    let mut salt = enc;
    salt.extend_from_slice(response_nonce);

    let hkdf = Hkdf::new(cfg.kdf());
    let prk = hkdf.extract(&salt, &secret)?;

    let key = hkdf.expand_key(&prk, INFO_KEY, KeyMechanism::Aead(cfg.aead()))?;
    let iv = hkdf.expand_data(&prk, INFO_NONCE, cfg.aead().n_n())?;
    let nonce_base = <[u8; NONCE_LEN]>::try_from(iv).unwrap();

    Aead::new(mode, cfg.aead(), &key, nonce_base)
}

/// An object for encapsulating responses.
/// The only way to obtain one of these is through `Server::decapsulate()`.
#[cfg(feature = "server")]
pub struct ServerResponse {
    response_nonce: Vec<u8>,
    aead: Aead,
}

#[cfg(feature = "server")]
impl ServerResponse {
    fn new(hpke: &HpkeR, enc: Vec<u8>) -> Res<Self> {
        let response_nonce = random(entropy(hpke.config()));
        let aead = make_aead(Mode::Encrypt, hpke.config(), hpke, enc, &response_nonce)?;
        Ok(Self {
            response_nonce,
            aead,
        })
    }

    /// Consume this object by encapsulating a response.
    pub fn encapsulate(mut self, response: &[u8]) -> Res<Vec<u8>> {
        let mut enc_response = self.response_nonce;
        let mut ct = self.aead.seal(&[], response)?;
        enc_response.append(&mut ct);
        Ok(enc_response)
    }
}

#[cfg(feature = "server")]
impl std::fmt::Debug for ServerResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerResponse")
    }
}

/// An object for decapsulating responses.
/// The only way to obtain one of these is through `ClientRequest::encapsulate()`.
#[cfg(feature = "client")]
pub struct ClientResponse {
    hpke: HpkeS,
    enc: Vec<u8>,
}

#[cfg(feature = "client")]
impl ClientResponse {
    /// Private method for constructing one of these.
    /// Doesn't do anything because we don't have the nonce yet, so
    /// the work that can be done is limited.
    fn new(hpke: HpkeS, enc: Vec<u8>) -> Self {
        Self { hpke, enc }
    }

    /// Consume this object by decapsulating a response.
    pub fn decapsulate(self, enc_response: &[u8]) -> Res<Vec<u8>> {
        let mid = entropy(self.hpke.config());
        if mid >= enc_response.len() {
            return Err(Error::Truncated);
        }
        let (response_nonce, ct) = enc_response.split_at(mid);
        let mut aead = make_aead(
            Mode::Decrypt,
            self.hpke.config(),
            &self.hpke,
            self.enc,
            response_nonce,
        )?;
        aead.open(&[], 0, ct) // 0 is the sequence number
    }
}

#[cfg(all(test, feature = "client", feature = "server"))]
mod test {
    use crate::{
        ClientRequest, Error, KeyConfig, KeyId, Server,
        config::SymmetricSuite,
        err::Res,
        hpke::{Aead, Kdf, Kem},
    };
    use log::trace;
    use std::{fmt::Debug, io::ErrorKind};

    const KEY_ID: KeyId = 1;
    const KEM: Kem = Kem::K256Sha256;
    const SYMMETRIC: &[SymmetricSuite] =
        &[SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305)];

    const REQUEST: &[u8] = &[
        0x00, 0x03, 0x47, 0x45, 0x54, 0x05, 0x68, 0x74, 0x74, 0x70, 0x73, 0x0b, 0x65, 0x78, 0x61,
        0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x01, 0x2f,
    ];
    const RESPONSE: &[u8] = &[0x01, 0x40, 0xc8];
    /// RFC 9458 Section 4.4: the response nonce is max(Nn, Nk) bytes, 32 for `ChaCha20Poly1305`.
    const RESPONSE_NONCE_LEN: usize = 32;

    fn init() {
        crate::init();
        _ = env_logger::try_init(); // ignore errors here
    }

    #[test]
    fn request_response() {
        init();

        let server_config = KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap();
        let encoded_config = server_config.encode().unwrap();
        let server = Server::new(server_config).unwrap();
        trace!("Config: {}", hex::encode(&encoded_config));

        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (enc_request, client_response) = client.encapsulate(REQUEST).unwrap();
        trace!("Request: {}", hex::encode(REQUEST));
        trace!("Encapsulated Request: {}", hex::encode(&enc_request));

        let (request, server_response) = server.decapsulate(&enc_request).unwrap();
        assert_eq!(&request[..], REQUEST);

        let enc_response = server_response.encapsulate(RESPONSE).unwrap();
        trace!("Encapsulated Response: {}", hex::encode(&enc_response));

        let response = client_response.decapsulate(&enc_response).unwrap();
        assert_eq!(&response[..], RESPONSE);
        trace!("Response: {}", hex::encode(RESPONSE));
    }

    #[test]
    fn two_requests() {
        init();

        let server_config = KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap();
        let encoded_config = server_config.encode().unwrap();
        let server = Server::new(server_config).unwrap();

        let client1 = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (enc_request1, client_response1) = client1.encapsulate(REQUEST).unwrap();
        let client2 = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (enc_request2, client_response2) = client2.encapsulate(REQUEST).unwrap();
        assert_ne!(enc_request1, enc_request2);

        let (request1, server_response1) = server.decapsulate(&enc_request1).unwrap();
        assert_eq!(&request1[..], REQUEST);
        let (request2, server_response2) = server.decapsulate(&enc_request2).unwrap();
        assert_eq!(&request2[..], REQUEST);

        let enc_response1 = server_response1.encapsulate(RESPONSE).unwrap();
        let enc_response2 = server_response2.encapsulate(RESPONSE).unwrap();
        assert_ne!(enc_response1, enc_response2);

        let response1 = client_response1.decapsulate(&enc_response1).unwrap();
        assert_eq!(&response1[..], RESPONSE);
        let response2 = client_response2.decapsulate(&enc_response2).unwrap();
        assert_eq!(&response2[..], RESPONSE);
    }

    fn assert_truncated<T: Debug>(res: Res<T>) {
        match res.unwrap_err() {
            Error::Truncated => {}
            #[cfg(feature = "rust-hpke")]
            Error::Aead => {}
            #[cfg(feature = "nss")]
            Error::Crypto(_) => {}
            Error::Io(e) => assert_eq!(e.kind(), ErrorKind::UnexpectedEof),
            e => panic!("unexpected error type: {e:?}"),
        }
    }

    fn request_truncated(cut: usize) {
        init();

        let server_config = KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap();
        let encoded_config = server_config.encode().unwrap();
        let server = Server::new(server_config).unwrap();

        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (enc_request, _) = client.encapsulate(REQUEST).unwrap();

        let res = server.decapsulate(&enc_request[..cut]);
        assert_truncated(res);
    }

    #[test]
    fn request_truncated_header() {
        request_truncated(4);
    }

    #[test]
    fn request_truncated_enc() {
        request_truncated(7 + KEM.n_enc() / 2);
    }

    /// A ciphertext shorter than the 16-byte AEAD tag is truncated, not a failed open.
    #[test]
    fn request_truncated_ct() {
        init();

        let server =
            Server::new(KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap()).unwrap();
        let client = ClientRequest::from_config(&server.configs()[0]).unwrap();
        let (enc_request, _) = client.encapsulate(REQUEST).unwrap();

        let res = server.decapsulate(&enc_request[..7 + KEM.n_enc() + 8]);
        assert!(matches!(res, Err(Error::Truncated)));
    }

    /// A ciphertext of exactly one tag is an empty request, not a truncated one.
    #[test]
    fn empty_request() {
        init();

        let server =
            Server::new(KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap()).unwrap();
        let client = ClientRequest::from_config(&server.configs()[0]).unwrap();
        let (enc_request, _) = client.encapsulate(&[]).unwrap();
        assert_eq!(enc_request.len(), 7 + KEM.n_enc() + 16);

        let (request, _) = server.decapsulate(&enc_request).unwrap();
        assert_eq!(request, b"");
    }

    fn response_truncated(cut: usize) {
        init();

        let server_config = KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap();
        let encoded_config = server_config.encode().unwrap();
        let server = Server::new(server_config).unwrap();

        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (enc_request, client_response) = client.encapsulate(REQUEST).unwrap();

        let (request, server_response) = server.decapsulate(&enc_request).unwrap();
        assert_eq!(&request[..], REQUEST);

        let enc_response = server_response.encapsulate(RESPONSE).unwrap();

        let res = client_response.decapsulate(&enc_response[..cut]);
        assert_truncated(res);
    }

    /// A ciphertext shorter than the 16-byte AEAD tag is truncated, not a failed open.
    #[test]
    fn response_truncated_ct() {
        init();

        let server =
            Server::new(KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap()).unwrap();
        let client = ClientRequest::from_config(&server.configs()[0]).unwrap();
        let (enc_request, client_response) = client.encapsulate(REQUEST).unwrap();
        let (_, server_response) = server.decapsulate(&enc_request).unwrap();
        let enc_response = server_response.encapsulate(RESPONSE).unwrap();

        let res = client_response.decapsulate(&enc_response[..RESPONSE_NONCE_LEN + 8]);
        assert!(matches!(res, Err(Error::Truncated)));
    }

    /// A ciphertext of exactly one tag is an empty response, not a truncated one.
    #[test]
    fn empty_response() {
        init();

        let server =
            Server::new(KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap()).unwrap();
        let client = ClientRequest::from_config(&server.configs()[0]).unwrap();
        let (enc_request, client_response) = client.encapsulate(REQUEST).unwrap();
        let (_, server_response) = server.decapsulate(&enc_request).unwrap();
        let enc_response = server_response.encapsulate(&[]).unwrap();
        assert_eq!(enc_response.len(), RESPONSE_NONCE_LEN + 16);

        let response = client_response.decapsulate(&enc_response).unwrap();
        assert_eq!(response, b"");
    }

    #[test]
    fn response_truncated_nonce() {
        response_truncated(7);
    }

    #[cfg(feature = "rust-hpke")]
    #[test]
    fn derive_key_pair() {
        const IKM: &[u8] = &[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        ];
        // key_id 0x01, KEM 0x0016 (DHKEM secp256k1, HKDF-SHA256), a 65-byte uncompressed
        // public key, then a 4-byte suite list of HKDF-SHA256 + ChaCha20Poly1305.
        const EXPECTED_CONFIG: &[u8] = &[
            0x01, 0x00, 0x16, 0x04, 0x43, 0xa4, 0xf2, 0x16, 0x79, 0xd7, 0x31, 0x3b, 0x32, 0xbf,
            0xc9, 0x8c, 0xb7, 0x75, 0xbd, 0xa9, 0xf8, 0x76, 0xb6, 0x0c, 0xe8, 0x92, 0xd1, 0xaf,
            0xc9, 0xf6, 0xcf, 0x74, 0xb8, 0x15, 0xd3, 0x42, 0x74, 0xe3, 0xce, 0x9d, 0x68, 0x24,
            0xa8, 0xc8, 0xa5, 0xf5, 0x45, 0x1c, 0x2a, 0x1c, 0xda, 0xda, 0x5d, 0x2d, 0x87, 0x48,
            0xd5, 0x40, 0xdd, 0xb6, 0xa8, 0x37, 0x70, 0xca, 0x47, 0x13, 0x62, 0x27, 0x00, 0x04,
            0x00, 0x01, 0x00, 0x03,
        ];

        init();

        let config = KeyConfig::decode(EXPECTED_CONFIG).unwrap();

        let new_config = KeyConfig::derive(KEY_ID, KEM, Vec::from(SYMMETRIC), IKM).unwrap();
        assert_eq!(config.key_id, new_config.key_id);
        assert_eq!(config.kem, new_config.kem);
        assert_eq!(config.symmetric, new_config.symmetric);

        let encoded_config = new_config.encode().unwrap();
        assert_eq!(EXPECTED_CONFIG, encoded_config);
    }

    #[test]
    fn request_from_config_list() {
        init();

        let server_config = KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap();
        let encoded_config = server_config.encode().unwrap();
        let server = Server::new(server_config).unwrap();

        let mut header: [u8; 2] = [0; 2];
        header[0] = u8::try_from((encoded_config.len() & 0xFF00) >> 8).unwrap();
        header[1] = u8::try_from(encoded_config.len() & 0xFF).unwrap();
        let mut encoded_config_list = Vec::new();
        encoded_config_list.extend(header.to_vec());
        encoded_config_list.extend(encoded_config);

        let client = ClientRequest::from_encoded_config_list(&encoded_config_list).unwrap();
        let (enc_request, client_response) = client.encapsulate(REQUEST).unwrap();

        let (request, server_response) = server.decapsulate(&enc_request).unwrap();
        assert_eq!(&request[..], REQUEST);

        let enc_response = server_response.encapsulate(RESPONSE).unwrap();

        let response = client_response.decapsulate(&enc_response).unwrap();
        assert_eq!(&response[..], RESPONSE);
    }

    /// With several supported configs in a list, the client uses the first, as
    /// `from_encoded_config_list` documents.
    #[test]
    fn request_from_config_list_uses_first_config() {
        init();

        let first_config = KeyConfig::new(1, KEM, Vec::from(SYMMETRIC)).unwrap();
        let second_config = KeyConfig::new(2, KEM, Vec::from(SYMMETRIC)).unwrap();
        let list = KeyConfig::encode_list(&[&first_config, &second_config]).unwrap();
        let first = Server::new(first_config).unwrap();

        let client = ClientRequest::from_encoded_config_list(&list).unwrap();
        let (enc_request, _) = client.encapsulate(REQUEST).unwrap();

        assert!(first.decapsulate(&enc_request).is_ok());
    }

    /// RFC 9458 §4.3: the gateway finds the private key by the request's key identifier, and
    /// its response is encrypted under that request's context.
    #[test]
    fn server_selects_config_by_key_id() {
        init();

        let server = Server::new_with_configs(vec![
            KeyConfig::new(1, KEM, Vec::from(SYMMETRIC)).unwrap(),
            KeyConfig::new(2, KEM, Vec::from(SYMMETRIC)).unwrap(),
        ])
        .unwrap();
        let client = ClientRequest::from_config(&server.configs()[1]).unwrap();
        let (enc_request, client_response) = client.encapsulate(REQUEST).unwrap();

        let (request, server_response) = server.decapsulate(&enc_request).unwrap();
        assert_eq!(&request[..], REQUEST);

        let enc_response = server_response.encapsulate(RESPONSE).unwrap();
        let response = client_response.decapsulate(&enc_response).unwrap();
        assert_eq!(&response[..], RESPONSE);
    }

    #[test]
    fn unknown_key_id_is_rejected() {
        init();

        let server = Server::new(KeyConfig::new(1, KEM, Vec::from(SYMMETRIC)).unwrap()).unwrap();
        let other = KeyConfig::new(2, KEM, Vec::from(SYMMETRIC)).unwrap();
        let (enc_request, _) = ClientRequest::from_config(&other)
            .unwrap()
            .encapsulate(REQUEST)
            .unwrap();

        assert!(matches!(
            server.decapsulate(&enc_request),
            Err(Error::KeyId)
        ));
    }

    #[test]
    #[should_panic(expected = "duplicate key_id")]
    fn duplicate_key_ids_are_rejected() {
        let _ = Server::new_with_configs(vec![
            KeyConfig::new(1, KEM, Vec::from(SYMMETRIC)).unwrap(),
            KeyConfig::new(1, KEM, Vec::from(SYMMETRIC)).unwrap(),
        ]);
    }

    #[cfg(feature = "mlkem")]
    #[test]
    fn mlkem768_request_response() {
        init();

        let server =
            Server::new(KeyConfig::new(KEY_ID, Kem::MlKem768, Vec::from(SYMMETRIC)).unwrap())
                .unwrap();
        // key_id, KEM ID, Npk = 1184, suite list length, one suite
        let encoded_config = server.configs()[0].encode().unwrap();
        assert_eq!(encoded_config.len(), 1 + 2 + 1184 + 2 + 4);

        let client = ClientRequest::from_encoded_config(&encoded_config).unwrap();
        let (enc_request, client_response) = client.encapsulate(REQUEST).unwrap();
        // header, Nenc = 1088, ciphertext, tag
        assert_eq!(enc_request.len(), 7 + 1088 + REQUEST.len() + 16);

        let (request, server_response) = server.decapsulate(&enc_request).unwrap();
        assert_eq!(&request[..], REQUEST);
        let enc_response = server_response.encapsulate(RESPONSE).unwrap();
        let response = client_response.decapsulate(&enc_response).unwrap();
        assert_eq!(&response[..], RESPONSE);
    }

    /// A gateway moving to ML-KEM-768 serves its secp256k1 key and its ML-KEM-768 key at
    /// once, under different key IDs.
    #[cfg(feature = "mlkem")]
    #[test]
    fn server_holds_configs_for_two_kems() {
        init();

        let server = Server::new_with_configs(vec![
            KeyConfig::new(1, KEM, Vec::from(SYMMETRIC)).unwrap(),
            KeyConfig::new(2, Kem::MlKem768, Vec::from(SYMMETRIC)).unwrap(),
        ])
        .unwrap();
        let secp = ClientRequest::from_config(&server.configs()[0]).unwrap();
        let mlkem = ClientRequest::from_config(&server.configs()[1]).unwrap();
        let (secp_request, _) = secp.encapsulate(REQUEST).unwrap();
        let (mlkem_request, _) = mlkem.encapsulate(REQUEST).unwrap();

        assert_eq!(&server.decapsulate(&secp_request).unwrap().0[..], REQUEST);
        assert_eq!(&server.decapsulate(&mlkem_request).unwrap().0[..], REQUEST);
    }

    /// An encoded list with an ML-KEM-768 config (key ID 2) first and a secp256k1 config
    /// (key ID 1) second, and the server that holds the secp256k1 key.
    fn mixed_kem_config_list() -> (Vec<u8>, Vec<u8>, Server) {
        // HKDF-SHA256 + ChaCha20Poly1305 and an all-zero encapsulation key, which the
        // Wycheproof HPKE ML-KEM-768 vectors list as valid
        let mut mlkem_config = vec![2, 0x00, 0x41];
        mlkem_config.resize(3 + 1184, 0);
        mlkem_config.extend_from_slice(&[0x00, 0x04, 0x00, 0x01, 0x00, 0x03]);
        let secp = Server::new(KeyConfig::new(1, KEM, Vec::from(SYMMETRIC)).unwrap()).unwrap();

        let mut list = Vec::new();
        list.extend_from_slice(&u16::try_from(mlkem_config.len()).unwrap().to_be_bytes());
        list.extend_from_slice(&mlkem_config);
        list.extend_from_slice(&KeyConfig::encode_list(secp.configs()).unwrap());
        (list, mlkem_config, secp)
    }

    /// A client built with `mlkem` uses the ML-KEM-768 config, since it comes first.
    #[cfg(feature = "mlkem")]
    #[test]
    fn mixed_kem_config_list_uses_mlkem768() {
        init();

        let (list, mlkem_config, _) = mixed_kem_config_list();
        let configs = KeyConfig::decode_list(&list).unwrap();
        assert_eq!(configs.len(), 2);
        assert_eq!(configs[0].encode().unwrap(), mlkem_config);

        let client = ClientRequest::from_encoded_config_list(&list).unwrap();
        let (enc_request, _) = client.encapsulate(REQUEST).unwrap();
        assert_eq!(enc_request[..3], [2, 0x00, 0x41]);
    }

    /// A client built without `mlkem` skips the ML-KEM-768 config and uses the next one.
    #[cfg(not(feature = "mlkem"))]
    #[test]
    fn mixed_kem_config_list_skips_mlkem768() {
        init();

        let (list, _, secp) = mixed_kem_config_list();
        assert_eq!(KeyConfig::decode_list(&list).unwrap().len(), 1);

        let client = ClientRequest::from_encoded_config_list(&list).unwrap();
        let (enc_request, _) = client.encapsulate(REQUEST).unwrap();
        assert!(secp.decapsulate(&enc_request).is_ok());
    }

    /// RFC 9458 §4.3 step 1a: a key ID that names a key of another KEM is an error.
    #[cfg(feature = "mlkem")]
    #[test]
    fn request_for_other_kem_is_rejected() {
        init();

        let server =
            Server::new(KeyConfig::new(KEY_ID, Kem::MlKem768, Vec::from(SYMMETRIC)).unwrap())
                .unwrap();
        let secp = KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap();
        let (enc_request, _) = ClientRequest::from_config(&secp)
            .unwrap()
            .encapsulate(REQUEST)
            .unwrap();

        assert!(matches!(
            server.decapsulate(&enc_request),
            Err(Error::InvalidKem)
        ));
    }
}
