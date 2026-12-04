//! RFC 9458 §4.3 (requests) and §4.4 (responses) for KEM 0x0041, HKDF-SHA256 (0x0001),
//! ChaCha20Poly1305 (0x0003), written from the RFC text without bitcoin-ohttp's code.

use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::Aead};
use hkdf::Hkdf;
use hpke::{
    Deserializable, Kem as _, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305 as HpkeChaCha,
    kdf::HkdfSha256, kem::MlKem768,
};
use sha2::Sha256;

type Pk = <MlKem768 as hpke::Kem>::PublicKey;
type Enc = <MlKem768 as hpke::Kem>::EncappedKey;

const NPK: usize = 1184;
const NENC: usize = 1088;

fn hdr(key_id: u8) -> Vec<u8> {
    vec![key_id, 0x00, 0x41, 0x00, 0x01, 0x00, 0x03]
}

fn request_info(hdr: &[u8]) -> Vec<u8> {
    [b"message/bhttp request".as_slice(), &[0], hdr].concat()
}

/// §4.4: secret = context.Export("message/bhttp response", max(Nn, Nk)); salt = enc || nonce;
/// prk = Extract(salt, secret); key = Expand(prk, "key", Nk); nonce = Expand(prk, "nonce", Nn)
fn response_aead(
    secret: &[u8; 32],
    enc: &[u8],
    response_nonce: &[u8],
) -> (ChaCha20Poly1305, [u8; 12]) {
    let salt = [enc, response_nonce].concat();
    let hk = Hkdf::<Sha256>::new(Some(&salt), secret);
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    hk.expand(b"key", &mut key).unwrap();
    hk.expand(b"nonce", &mut nonce).unwrap();
    (ChaCha20Poly1305::new_from_slice(&key).unwrap(), nonce)
}

pub struct IndependentClient {
    ctx: hpke::aead::AeadCtxS<HpkeChaCha, HkdfSha256, MlKem768>,
    enc: Vec<u8>,
}

/// §3.1 config parse, then §4.3 encapsulation
pub fn independent_encapsulate(config: &[u8], request: &[u8]) -> (Vec<u8>, IndependentClient) {
    let key_id = config[0];
    assert_eq!(&config[1..3], &[0x00, 0x41]);
    let pk = Pk::from_bytes(&config[3..3 + NPK]).unwrap();
    let suites = &config[3 + NPK..];
    assert_eq!(suites, &[0x00, 0x04, 0x00, 0x01, 0x00, 0x03]);

    let hdr = hdr(key_id);
    let (enc, mut ctx) = hpke::setup_sender::<HpkeChaCha, HkdfSha256, MlKem768>(
        &OpModeS::Base,
        &pk,
        &request_info(&hdr),
    )
    .unwrap();
    let enc = enc.to_bytes().to_vec();
    let ct = ctx.seal(request, b"").unwrap();
    (
        [hdr, enc.clone(), ct].concat(),
        IndependentClient { ctx, enc },
    )
}

impl IndependentClient {
    pub fn decapsulate(self, enc_response: &[u8]) -> Vec<u8> {
        let mut secret = [0u8; 32];
        self.ctx
            .export(b"message/bhttp response", &mut secret)
            .unwrap();
        let (nonce, ct) = enc_response.split_at(32);
        let (aead, n) = response_aead(&secret, &self.enc, nonce);
        aead.decrypt(&n.into(), ct).unwrap()
    }
}

/// §4.3 decapsulation and §4.4 response encapsulation, with a fixed response nonce
pub fn independent_gateway(
    ikm: &[u8],
    key_id: u8,
    enc_request: &[u8],
    response: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let (sk, _) = MlKem768::derive_keypair(ikm);
    let (h, rest) = enc_request.split_at(7);
    assert_eq!(h, hdr(key_id).as_slice());
    let (enc, ct) = rest.split_at(NENC);
    let mut ctx = hpke::setup_receiver::<HpkeChaCha, HkdfSha256, MlKem768>(
        &OpModeR::Base,
        &sk,
        &Enc::from_bytes(enc).unwrap(),
        &request_info(h),
    )
    .unwrap();
    let request = ctx.open(ct, b"").unwrap();

    let mut secret = [0u8; 32];
    ctx.export(b"message/bhttp response", &mut secret).unwrap();
    let response_nonce = [0x5a; 32];
    let (aead, n) = response_aead(&secret, enc, &response_nonce);
    let ct = aead.encrypt(&n.into(), response).unwrap();
    (request, [response_nonce.as_slice(), &ct].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ohttp::{
        ClientRequest, KeyConfig, Server, SymmetricSuite,
        hpke::{Aead as AeadId, Kdf, Kem},
    };

    const REQUEST: &[u8] = b"\x00\x03GET\x05https\x0bexample.com\x01/";
    const RESPONSE: &[u8] = &[0x01, 0x40, 0xc8];
    const IKM: [u8; 32] = [7; 32];
    const SUITES: [SymmetricSuite; 1] = [SymmetricSuite::new(
        Kdf::HkdfSha256,
        AeadId::ChaCha20Poly1305,
    )];

    #[test]
    fn independent_client_bitcoin_ohttp_gateway() {
        for _ in 0..8 {
            let server =
                Server::new(KeyConfig::new(3, Kem::MlKem768, SUITES.to_vec()).unwrap()).unwrap();
            let (enc_request, client) =
                independent_encapsulate(&server.configs()[0].encode().unwrap(), REQUEST);
            let (request, server_response) = server.decapsulate(&enc_request).unwrap();
            assert_eq!(request, REQUEST);
            let enc_response = server_response.encapsulate(RESPONSE).unwrap();
            assert_eq!(client.decapsulate(&enc_response), RESPONSE);
        }
    }

    #[test]
    fn bitcoin_ohttp_client_independent_gateway() {
        // DeriveKeyPair (draft-ietf-hpke-pq) gives the same key pair in both libraries
        let config = KeyConfig::derive(9, Kem::MlKem768, SUITES.to_vec(), &IKM).unwrap();
        let encoded = config.encode().unwrap();
        let (_, pk) = MlKem768::derive_keypair(&IKM);
        assert_eq!(&encoded[3..3 + NPK], pk.to_bytes().as_slice());
        for _ in 0..8 {
            let (enc_request, client_response) = ClientRequest::from_encoded_config(&encoded)
                .unwrap()
                .encapsulate(REQUEST)
                .unwrap();
            let (request, enc_response) = independent_gateway(&IKM, 9, &enc_request, RESPONSE);
            assert_eq!(request, REQUEST);
            assert_eq!(
                client_response.decapsulate(&enc_response).unwrap(),
                RESPONSE
            );
        }
    }
}
