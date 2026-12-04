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

// Wycheproof's HPKE ML-KEM-768 suites, from https://github.com/C2SP/wycheproof (testvectors_v1).
// The draft vector above has one ML-KEM-768 entry and no invalid inputs. These add the FIPS 203
// encapsulation-key check, wrong-length keys and ciphertexts, implicit rejection, and the
// ChaCha20Poly1305 suite.
mod wycheproof {
    use super::*;
    use crate::HpkeError;

    type PublicKey = <MlKem768 as KemTrait>::PublicKey;
    type PrivateKey = <MlKem768 as KemTrait>::PrivateKey;
    type EncappedKey = <MlKem768 as KemTrait>::EncappedKey;

    #[derive(Deserialize)]
    struct TestFile {
        #[serde(rename = "numberOfTests")]
        number_of_tests: usize,
        #[serde(rename = "testGroups")]
        test_groups: Vec<TestGroup>,
    }

    #[derive(Deserialize)]
    struct TestGroup {
        #[serde(rename = "kemId")]
        kem_id: u16,
        #[serde(rename = "kdfId")]
        kdf_id: u16,
        #[serde(rename = "aeadId")]
        aead_id: u16,
        tests: Vec<TestCase>,
    }

    #[derive(Deserialize)]
    struct TestCase {
        #[serde(rename = "tcId")]
        tc_id: u32,
        #[serde(rename = "skRm", default, deserialize_with = "bytes_from_hex_opt")]
        sk_recip: Option<Vec<u8>>,
        #[serde(rename = "pkRm", deserialize_with = "bytes_from_hex")]
        pk_recip: Vec<u8>,
        #[serde(rename = "ikmE", default, deserialize_with = "bytes_from_hex_opt")]
        ikm_eph: Option<Vec<u8>>,
        #[serde(deserialize_with = "bytes_from_hex")]
        info: Vec<u8>,
        #[serde(deserialize_with = "bytes_from_hex")]
        aad: Vec<u8>,
        #[serde(deserialize_with = "bytes_from_hex")]
        enc: Vec<u8>,
        #[serde(deserialize_with = "bytes_from_hex")]
        ct: Vec<u8>,
        #[serde(deserialize_with = "bytes_from_hex")]
        pt: Vec<u8>,
        result: String,
        flags: Vec<String>,
    }

    fn load(path: &str) -> TestFile {
        let file: TestFile = serde_json::from_reader(File::open(path).unwrap()).unwrap();
        for g in &file.test_groups {
            assert_eq!((g.kem_id, g.kdf_id), (MlKem768::KEM_ID, HkdfSha256::KDF_ID));
        }
        let n: usize = file.test_groups.iter().map(|g| g.tests.len()).sum();
        assert_eq!(n, file.number_of_tests);
        file
    }

    /// Seals `pt` the way a derandomized SetupBaseS does and checks that it reproduces `enc` and
    /// `ct`
    fn check_seal<A: Aead>(pk: &PublicKey, tc: &TestCase) {
        let m: [u8; 32] = tc.ikm_eph.as_deref().unwrap().try_into().unwrap();
        let (shared_secret, enc) = mlkem::encap_with_randomness(pk, &m);
        assert_eq!(enc.to_bytes().as_slice(), tc.enc, "tcId {}", tc.tc_id);
        let mut ctx: AeadCtxS<A, HkdfSha256, MlKem768> =
            derive_enc_ctx::<A, HkdfSha256, MlKem768, _>(
                &OpModeS::<MlKem768>::Base,
                shared_secret,
                &tc.info,
            )
            .into();
        assert_eq!(
            ctx.seal(&tc.pt, &tc.aad).unwrap(),
            tc.ct,
            "tcId {}",
            tc.tc_id
        );
    }

    // SetupBaseS must reject an encapsulation key of the wrong length or one that fails the
    // FIPS 203 §7.2 modulus check. This crate rejects both when the key is deserialized, so an
    // invalid `PublicKey` can't be constructed.
    fn encap_case<A: Aead>(tc: &TestCase) {
        let res = PublicKey::from_bytes(&tc.pk_recip);
        let is = |flag: &str| tc.flags.iter().any(|f| f == flag);
        match tc.result.as_str() {
            "valid" => check_seal::<A>(&res.unwrap(), tc),
            "invalid" if is("WrongLengthPublicKey") => assert_eq!(
                res.err(),
                Some(HpkeError::IncorrectInputLength(1184, tc.pk_recip.len())),
                "tcId {}",
                tc.tc_id
            ),
            "invalid" if is("ModulusOverflow") => {
                assert_eq!(
                    res.err(),
                    Some(HpkeError::ValidationError),
                    "tcId {}",
                    tc.tc_id
                )
            }
            _ => panic!("tcId {}: unhandled case {:?}", tc.tc_id, tc.flags),
        }
    }

    // SetupBaseR then Open. Valid cases must open to `pt`, invalid ones must fail, and acceptable
    // ones may fail but must give `pt` if they open. ML-KEM decapsulation never fails on a
    // ciphertext of the right length (implicit rejection), so every invalid case other than a
    // wrong-length `enc` fails at Open.
    fn decrypt_case<A: Aead>(tc: &TestCase) {
        let sk = PrivateKey::from_bytes(tc.sk_recip.as_deref().unwrap()).unwrap();
        assert_eq!(
            MlKem768::sk_to_pk(&sk).to_bytes().as_slice(),
            tc.pk_recip,
            "tcId {}",
            tc.tc_id
        );

        let enc = match EncappedKey::from_bytes(&tc.enc) {
            Ok(enc) => enc,
            Err(e) => {
                assert!(
                    tc.flags.iter().any(|f| f == "WrongLengthEnc"),
                    "tcId {}",
                    tc.tc_id
                );
                assert_eq!(e, HpkeError::IncorrectInputLength(1088, tc.enc.len()));
                return;
            }
        };
        let opened = setup_receiver::<A, HkdfSha256, MlKem768>(&OpModeR::Base, &sk, &enc, &tc.info)
            .unwrap()
            .open(&tc.ct, &tc.aad);

        match tc.result.as_str() {
            "valid" => {
                assert_eq!(opened.unwrap(), tc.pt, "tcId {}", tc.tc_id);
                // Cases sealed under the implicit-rejection secret carry no ikmE
                if tc.ikm_eph.is_some() {
                    check_seal::<A>(&PublicKey::from_bytes(&tc.pk_recip).unwrap(), tc);
                }
            }
            "acceptable" => {
                if let Ok(pt) = opened {
                    assert_eq!(pt, tc.pt, "tcId {}", tc.tc_id);
                }
            }
            "invalid" => assert_eq!(
                opened.err(),
                Some(HpkeError::OpenError),
                "tcId {}",
                tc.tc_id
            ),
            other => panic!("tcId {}: unknown result {}", tc.tc_id, other),
        }
    }

    fn run(path: &str, case: fn(u16, &TestCase)) {
        let file = load(path);
        for g in &file.test_groups {
            for tc in &g.tests {
                case(g.aead_id, tc);
            }
        }
    }

    #[test]
    fn hpke_mlkem768_encap() {
        run(
            "test-vectors-wycheproof-hpke-mlkem768-encap.json",
            |aead_id, tc| match aead_id {
                AesGcm128::AEAD_ID => encap_case::<AesGcm128>(tc),
                ChaCha20Poly1305::AEAD_ID => encap_case::<ChaCha20Poly1305>(tc),
                id => panic!("unsupported AEAD {:#06x}", id),
            },
        );
    }

    #[test]
    fn hpke_mlkem768_decrypt() {
        run(
            "test-vectors-wycheproof-hpke-mlkem768-decrypt.json",
            |aead_id, tc| match aead_id {
                AesGcm128::AEAD_ID => decrypt_case::<AesGcm128>(tc),
                ChaCha20Poly1305::AEAD_ID => decrypt_case::<ChaCha20Poly1305>(tc),
                id => panic!("unsupported AEAD {:#06x}", id),
            },
        );
    }
}
