//! Known-answer tests for the post-quantum KEMs, against the draft-ietf-hpke-pq test vectors in
//! `test-vectors-pq-COMMIT_ID.json`. These vectors carry the encapsulation randomness (`ikmE`)
//! instead of an ephemeral keypair, so they get their own format and runner.

use crate::{
    aead::{Aead, AeadCtxR, AeadCtxS, AesGcm128, AesGcm256, ChaCha20Poly1305, ExportOnlyAead},
    kdf::{HkdfSha256, Kdf as KdfTrait},
    kem::{mlkem, Kem as KemTrait, MlKem768},
    op_mode::{OpModeR, OpModeS, PskBundle},
    setup::{derive_enc_ctx, setup_receiver},
    Deserializable, Serializable,
};

extern crate std;
use std::{fs::File, string::String, vec::Vec};

use serde::{de::Error as SError, Deserialize, Deserializer};

const TEST_VECTOR_FILE: &str = "test-vectors-pq-6433c8f.json";

fn bytes_from_hex<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    let hex_str = String::deserialize(deserializer)?;
    hex::decode(hex_str).map_err(|e| SError::custom(format!("{:?}", e)))
}

fn bytes_from_hex_opt<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    bytes_from_hex(deserializer).map(Some)
}

#[derive(Clone, Deserialize, Debug)]
struct PqTestVector {
    mode: u8,
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    #[serde(deserialize_with = "bytes_from_hex")]
    info: Vec<u8>,
    #[serde(rename = "ikmE", deserialize_with = "bytes_from_hex")]
    ikm_eph: Vec<u8>,
    #[serde(rename = "ikmR", deserialize_with = "bytes_from_hex")]
    ikm_recip: Vec<u8>,
    #[serde(rename = "skRm", deserialize_with = "bytes_from_hex")]
    sk_recip: Vec<u8>,
    #[serde(rename = "pkRm", deserialize_with = "bytes_from_hex")]
    pk_recip: Vec<u8>,
    #[serde(default, deserialize_with = "bytes_from_hex_opt")]
    psk: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "bytes_from_hex_opt")]
    psk_id: Option<Vec<u8>>,
    #[serde(rename = "enc", deserialize_with = "bytes_from_hex")]
    encapped_key: Vec<u8>,
    #[serde(deserialize_with = "bytes_from_hex")]
    shared_secret: Vec<u8>,
    encryptions: Vec<EncryptionTestVector>,
    exports: Vec<ExporterTestVector>,
}

#[derive(Clone, Deserialize, Debug)]
struct EncryptionTestVector {
    #[serde(rename = "pt", deserialize_with = "bytes_from_hex")]
    plaintext: Vec<u8>,
    #[serde(deserialize_with = "bytes_from_hex")]
    aad: Vec<u8>,
    #[serde(rename = "ct", deserialize_with = "bytes_from_hex")]
    ciphertext: Vec<u8>,
}

#[derive(Clone, Deserialize, Debug)]
struct ExporterTestVector {
    #[serde(rename = "exporter_context", deserialize_with = "bytes_from_hex")]
    export_ctx: Vec<u8>,
    #[serde(rename = "L")]
    export_len: usize,
    #[serde(rename = "exported_value", deserialize_with = "bytes_from_hex")]
    export_val: Vec<u8>,
}

/// Returns the sender and receiver op modes for the vector's mode ID. Only Base (0) and Psk (1)
/// exist for the post-quantum KEMs.
fn op_modes<'a, Kem: KemTrait>(tv: &'a PqTestVector) -> (OpModeS<'a, Kem>, OpModeR<'a, Kem>) {
    match tv.mode {
        0 => (OpModeS::Base, OpModeR::Base),
        1 => {
            let bundle = PskBundle {
                psk: tv.psk.as_ref().unwrap(),
                psk_id: tv.psk_id.as_ref().unwrap(),
            };
            (OpModeS::Psk(bundle), OpModeR::Psk(bundle))
        }
        m => panic!("mode {} is not defined for a post-quantum KEM", m),
    }
}

fn mlkem768_test_case<A: Aead, Kdf: KdfTrait>(tv: &PqTestVector) {
    type Kem = MlKem768;

    // DeriveKeyPair reproduces the vector's keypair, and the keys round-trip through bytes
    let (sk_recip, pk_recip) = Kem::derive_keypair(&tv.ikm_recip);
    assert_eq!(
        sk_recip.to_bytes().as_slice(),
        tv.sk_recip,
        "skRm doesn't match"
    );
    assert_eq!(
        pk_recip.to_bytes().as_slice(),
        tv.pk_recip,
        "pkRm doesn't match"
    );
    let sk_parsed = <Kem as KemTrait>::PrivateKey::from_bytes(&tv.sk_recip).unwrap();
    let pk_parsed = <Kem as KemTrait>::PublicKey::from_bytes(&tv.pk_recip).unwrap();
    assert!(sk_parsed == sk_recip);
    assert_eq!(pk_parsed, pk_recip);

    // Encap with the vector's randomness reproduces enc and the shared secret
    let m: [u8; 32] = tv
        .ikm_eph
        .as_slice()
        .try_into()
        .expect("ikmE is not 32 bytes");
    let (shared_secret, encapped_key) = mlkem::encap_with_randomness(&pk_recip, &m);
    assert_eq!(
        encapped_key.to_bytes().as_slice(),
        tv.encapped_key,
        "enc doesn't match"
    );
    assert_eq!(
        shared_secret.0.as_slice(),
        tv.shared_secret,
        "shared_secret doesn't match"
    );

    // Decap of the vector's enc gives the same shared secret
    let encapped_key = <Kem as KemTrait>::EncappedKey::from_bytes(&tv.encapped_key).unwrap();
    let decapped = Kem::decap(&sk_parsed, None, &encapped_key).unwrap();
    assert_eq!(
        decapped.0.as_slice(),
        tv.shared_secret,
        "decap doesn't match"
    );

    let (mode_s, mode_r) = op_modes::<Kem>(tv);

    // The sender's context, keyed from the encap above, reproduces every ciphertext
    let mut sender_ctx: AeadCtxS<A, Kdf, Kem> =
        derive_enc_ctx::<A, Kdf, Kem, _>(&mode_s, shared_secret, &tv.info).into();
    // The receiver opens every ciphertext
    let mut receiver_ctx: AeadCtxR<A, Kdf, Kem> =
        setup_receiver::<A, Kdf, Kem>(&mode_r, &sk_parsed, &encapped_key, &tv.info).unwrap();

    for enc in &tv.encryptions {
        let ciphertext = sender_ctx.seal(&enc.plaintext, &enc.aad).unwrap();
        assert_eq!(ciphertext, enc.ciphertext, "ciphertexts don't match");
        let plaintext = receiver_ctx.open(&enc.ciphertext, &enc.aad).unwrap();
        assert_eq!(plaintext, enc.plaintext, "plaintexts don't match");
    }

    for export in &tv.exports {
        let mut exported_s = vec![0u8; export.export_len];
        let mut exported_r = vec![0u8; export.export_len];
        sender_ctx
            .export(&export.export_ctx, &mut exported_s)
            .unwrap();
        receiver_ctx
            .export(&export.export_ctx, &mut exported_r)
            .unwrap();
        assert_eq!(exported_s, export.export_val, "sender export doesn't match");
        assert_eq!(
            exported_r, export.export_val,
            "receiver export doesn't match"
        );
    }
}

/// Runs the vector if this crate implements its ciphersuite and returns whether it ran
fn dispatch(tv: &PqTestVector) -> bool {
    if (tv.kem_id, tv.kdf_id) != (MlKem768::KEM_ID, HkdfSha256::KDF_ID) {
        return false;
    }
    match tv.aead_id {
        AesGcm128::AEAD_ID => mlkem768_test_case::<AesGcm128, HkdfSha256>(tv),
        AesGcm256::AEAD_ID => mlkem768_test_case::<AesGcm256, HkdfSha256>(tv),
        ChaCha20Poly1305::AEAD_ID => mlkem768_test_case::<ChaCha20Poly1305, HkdfSha256>(tv),
        ExportOnlyAead::AEAD_ID => mlkem768_test_case::<ExportOnlyAead, HkdfSha256>(tv),
        _ => return false,
    }
    true
}

#[test]
fn kat_test_pq() {
    let file = File::open(TEST_VECTOR_FILE).unwrap();
    let tvs: Vec<PqTestVector> = serde_json::from_reader(file).unwrap();

    let mut ran = 0;
    for tv in &tvs {
        if dispatch(tv) {
            ran += 1;
        } else {
            // Skipped vectors are for KEMs or KDFs this crate doesn't implement. A supported
            // KEM and KDF with an unknown AEAD means the dispatch above is missing a case.
            assert!(
                (tv.kem_id, tv.kdf_id) != (MlKem768::KEM_ID, HkdfSha256::KDF_ID),
                "ML-KEM-768 vector with unsupported AEAD {:#06x}",
                tv.aead_id
            );
        }
    }
    println!("ran {} of {} vectors", ran, tvs.len());
    assert!(ran > 0, "no ML-KEM-768 vector ran");
}
