//! Interoperability of the ML-KEM-768, HKDF-SHA256, ChaCha20Poly1305 suite with upstream
//! rust-hpke. Upstream has its own key schedule, PSK handling and exporter but calls the same
//! `ml-kem` crate, so these tests check the HPKE layer. The KEM itself is checked by the
//! known-answer tests.

#![cfg(all(feature = "mlkem", feature = "alloc"))]

use bitcoin_hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::MlKem768, Deserializable, Kem as _, OpModeR,
    OpModeS, PskBundle, Serializable,
};
use hpke::{
    aead::ChaCha20Poly1305 as UpChaCha20Poly1305, kdf::HkdfSha256 as UpHkdfSha256,
    kem::MlKem768 as UpMlKem768, Deserializable as _, Kem as _, Serializable as _,
};
use rand::{rngs::StdRng, RngCore, SeedableRng};

type UpPrivateKey = <UpMlKem768 as hpke::Kem>::PrivateKey;
type UpPublicKey = <UpMlKem768 as hpke::Kem>::PublicKey;
type UpEncappedKey = <UpMlKem768 as hpke::Kem>::EncappedKey;
type PrivateKey = <MlKem768 as bitcoin_hpke::Kem>::PrivateKey;
type EncappedKey = <MlKem768 as bitcoin_hpke::Kem>::EncappedKey;

const INFO: &[u8] = b"bitcoin-hpke interop";
const MSGS: [(&[u8], &[u8]); 3] = [
    (b"first message", b""),
    (b"", b"empty plaintext, nonempty aad"),
    (b"third message", b"aad"),
];
const EXPORT_CTX: &[u8] = b"exporter context";

fn random_bytes<const N: usize>(rng: &mut StdRng) -> [u8; N] {
    let mut buf = [0u8; N];
    rng.fill_bytes(&mut buf);
    buf
}

/// bitcoin-hpke seals, upstream opens. With `psk`, both sides run Psk mode.
fn upstream_opens_what_this_crate_seals(psk: Option<(&[u8], &[u8])>) {
    let mut rng = StdRng::from_entropy();
    let (sk, pk) = MlKem768::gen_keypair(&mut rng);
    let up_sk = UpPrivateKey::from_bytes(&sk.to_bytes()).unwrap();

    let mode_s = match psk {
        Some((psk, psk_id)) => OpModeS::Psk(PskBundle { psk, psk_id }),
        None => OpModeS::Base,
    };
    let (enc, mut sender_ctx) =
        bitcoin_hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, MlKem768, _>(
            &mode_s, &pk, INFO, &mut rng,
        )
        .unwrap();

    let up_mode_r = match psk {
        Some((psk, psk_id)) => hpke::OpModeR::Psk(hpke::PskBundle::new(psk, psk_id).unwrap()),
        None => hpke::OpModeR::Base,
    };
    let up_enc = UpEncappedKey::from_bytes(&enc.to_bytes()).unwrap();
    let mut up_receiver_ctx = hpke::setup_receiver::<UpChaCha20Poly1305, UpHkdfSha256, UpMlKem768>(
        &up_mode_r, &up_sk, &up_enc, INFO,
    )
    .unwrap();

    for (pt, aad) in MSGS {
        let ct = sender_ctx.seal(pt, aad).unwrap();
        assert_eq!(up_receiver_ctx.open(&ct, aad).unwrap(), pt);
    }

    let mut exported = [0u8; 32];
    let mut up_exported = [0u8; 32];
    sender_ctx.export(EXPORT_CTX, &mut exported).unwrap();
    up_receiver_ctx
        .export(EXPORT_CTX, &mut up_exported)
        .unwrap();
    assert_eq!(exported, up_exported);
}

/// Upstream seals, bitcoin-hpke opens. With `psk`, both sides run Psk mode.
fn this_crate_opens_what_upstream_seals(psk: Option<(&[u8], &[u8])>) {
    let mut rng = StdRng::from_entropy();
    let ikm: [u8; 64] = random_bytes(&mut rng);
    let (up_sk, _) = UpMlKem768::derive_keypair(&ikm);
    let sk = PrivateKey::from_bytes(&up_sk.to_bytes()).unwrap();
    // Upstream encapsulates to the public key this crate computes and serializes
    let up_pk = UpPublicKey::from_bytes(&MlKem768::sk_to_pk(&sk).to_bytes()).unwrap();

    let up_mode_s = match psk {
        Some((psk, psk_id)) => hpke::OpModeS::Psk(hpke::PskBundle::new(psk, psk_id).unwrap()),
        None => hpke::OpModeS::Base,
    };
    let (up_enc, mut up_sender_ctx) =
        hpke::setup_sender::<UpChaCha20Poly1305, UpHkdfSha256, UpMlKem768>(
            &up_mode_s, &up_pk, INFO,
        )
        .unwrap();

    let mode_r = match psk {
        Some((psk, psk_id)) => OpModeR::Psk(PskBundle { psk, psk_id }),
        None => OpModeR::Base,
    };
    let enc = EncappedKey::from_bytes(&up_enc.to_bytes()).unwrap();
    let mut receiver_ctx = bitcoin_hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, MlKem768>(
        &mode_r, &sk, &enc, INFO,
    )
    .unwrap();

    for (pt, aad) in MSGS {
        let ct = up_sender_ctx.seal(pt, aad).unwrap();
        assert_eq!(receiver_ctx.open(&ct, aad).unwrap(), pt);
    }

    let mut exported = [0u8; 32];
    let mut up_exported = [0u8; 32];
    receiver_ctx.export(EXPORT_CTX, &mut exported).unwrap();
    up_sender_ctx.export(EXPORT_CTX, &mut up_exported).unwrap();
    assert_eq!(exported, up_exported);
}

fn random_psk() -> ([u8; 32], [u8; 16]) {
    let mut rng = StdRng::from_entropy();
    (random_bytes(&mut rng), random_bytes(&mut rng))
}

#[test]
fn upstream_opens_base_mode() {
    upstream_opens_what_this_crate_seals(None);
}

#[test]
fn upstream_opens_psk_mode() {
    let (psk, psk_id) = random_psk();
    upstream_opens_what_this_crate_seals(Some((&psk, &psk_id)));
}

#[test]
fn this_crate_opens_base_mode() {
    this_crate_opens_what_upstream_seals(None);
}

#[test]
fn this_crate_opens_psk_mode() {
    let (psk, psk_id) = random_psk();
    this_crate_opens_what_upstream_seals(Some((&psk, &psk_id)));
}
