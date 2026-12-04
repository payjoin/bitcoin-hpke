//! The ML-KEM-768 KEM from draft-ietf-hpke-pq
//! (<https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-04> §3).
//!
//! ML-KEM has no authenticated encapsulation, so this KEM supports only the Base and Psk modes.
//! Auth and AuthPsk fail with `HpkeError::EncapError` in `setup_sender` and
//! `HpkeError::DecapError` in `setup_receiver`.

use crate::{
    kem::{Kem as KemTrait, SharedSecret},
    util::{enforce_equal_len, enforce_outbuf_len, kem_suite_id},
    Deserializable, HpkeError, Serializable,
};

use generic_array::typenum::{U32, U64};
use ml_kem::{
    kem::Kem as MlKemParams, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey,
    KeySizeUser, MlKem768 as Params, B32,
};
use rand_core::{CryptoRng, RngCore};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// An ML-KEM-768 decapsulation key, serialized as its 64-byte seed `d || z`
#[doc(hidden)]
#[derive(Clone)]
pub struct PrivateKey(DecapsulationKey<Params>);

// `DecapsulationKey` zeroizes its own memory on drop (ml-kem's `zeroize` feature)
impl ZeroizeOnDrop for PrivateKey {}

impl PrivateKey {
    fn from_seed(seed: &[u8; 64]) -> Self {
        let mut seed_arr = ml_kem::Seed::from(*seed);
        let dk = DecapsulationKey::from_seed(seed_arr);
        seed_arr.as_mut_slice().zeroize();
        PrivateKey(dk)
    }

    fn write_seed(&self, out: &mut [u8]) {
        // Every PrivateKey is constructed by `from_seed`, so the seed is always present
        let mut seed = self
            .0
            .to_seed()
            .expect("ML-KEM private key built without a seed");
        out.copy_from_slice(&seed);
        seed.as_mut_slice().zeroize();
    }
}

impl ConstantTimeEq for PrivateKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        self.write_seed(&mut a);
        other.write_seed(&mut b);
        let eq = a.ct_eq(&b);
        a.zeroize();
        b.zeroize();
        eq
    }
}

impl PartialEq for PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}
impl Eq for PrivateKey {}

impl Serializable for PrivateKey {
    // Nsk = 64
    type OutputSize = U64;

    fn write_exact(&self, buf: &mut [u8]) {
        enforce_outbuf_len::<Self>(buf);
        self.write_seed(buf);
    }
}

impl Deserializable for PrivateKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        enforce_equal_len(Self::size(), encoded.len())?;
        let mut seed = [0u8; 64];
        seed.copy_from_slice(encoded);
        let sk = PrivateKey::from_seed(&seed);
        seed.zeroize();
        Ok(sk)
    }
}

/// An ML-KEM-768 encapsulation key
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey(EncapsulationKey<Params>);

impl Serializable for PublicKey {
    // Npk = 1184
    type OutputSize = <EncapsulationKey<Params> as KeySizeUser>::KeySize;

    fn write_exact(&self, buf: &mut [u8]) {
        enforce_outbuf_len::<Self>(buf);
        buf.copy_from_slice(&ml_kem::KeyExport::to_bytes(&self.0));
    }
}

impl Deserializable for PublicKey {
    /// Fails with `HpkeError::ValidationError` if the key fails the FIPS 203 §7.2 modulus check
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        enforce_equal_len(Self::size(), encoded.len())?;
        let key = ml_kem::Key::<EncapsulationKey<Params>>::try_from(encoded)
            .map_err(|_| HpkeError::IncorrectInputLength(Self::size(), encoded.len()))?;
        EncapsulationKey::new(&key)
            .map(PublicKey)
            .map_err(|_| HpkeError::ValidationError)
    }
}

/// An ML-KEM-768 ciphertext
#[doc(hidden)]
#[derive(Clone)]
pub struct EncappedKey(Ciphertext<Params>);

impl Serializable for EncappedKey {
    // Nenc = 1088
    type OutputSize = <Params as MlKemParams>::CiphertextSize;

    fn write_exact(&self, buf: &mut [u8]) {
        enforce_outbuf_len::<Self>(buf);
        buf.copy_from_slice(&self.0);
    }
}

impl Deserializable for EncappedKey {
    // Any 1088 bytes are accepted. A malformed ciphertext is caught by ML-KEM's implicit
    // rejection at decapsulation time, which yields an unrelated shared secret instead of an error.
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        enforce_equal_len(Self::size(), encoded.len())?;
        Ciphertext::<Params>::try_from(encoded)
            .map(EncappedKey)
            .map_err(|_| HpkeError::IncorrectInputLength(Self::size(), encoded.len()))
    }
}

/// Represents ML-KEM-768 (KEM ID 0x0041) as specified in draft-ietf-hpke-pq.
///
/// Supports the Base and Psk modes only. Using it with Auth or AuthPsk returns an error.
pub struct MlKem768;

// draft-ietf-hpke-pq-04 §3:
//   def DeriveKeyPair(ikm):
//     dk = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 64)
//     (_expanded_dk, ek) = expandDecapsKey(dk)
//     return (dk, ek)
//
// draft-ietf-hpke-hpke-02 §4:
//   def LabeledDerive(ikm, label, context, L):
//     labeled_ikm = concat(ikm, "HPKE-v1", suite_id, lengthPrefixed(label), I2OSP(L, 2), context)
//     return Derive(labeled_ikm, L)
fn derive_seed(ikm: &[u8], out: &mut [u8; 64]) {
    const LABEL: &[u8] = b"DeriveKeyPair";
    let suite_id = kem_suite_id::<MlKem768>();

    let mut h = Shake256::default();
    h.update(ikm);
    h.update(b"HPKE-v1");
    h.update(&suite_id);
    h.update(&(LABEL.len() as u16).to_be_bytes());
    h.update(LABEL);
    h.update(&(out.len() as u16).to_be_bytes());
    // The context is empty
    h.finalize_xof().read(out);
}

/// Encapsulates to `pk_recip` using the 32-byte message `m` of FIPS 203 ML-KEM.Encaps. `m` MUST
/// be uniformly random and never reused.
pub(crate) fn encap_with_randomness(
    pk_recip: &PublicKey,
    m: &[u8; 32],
) -> (SharedSecret<MlKem768>, EncappedKey) {
    let mut m_arr = B32::from(*m);
    let (ct, mut ss) = pk_recip.0.encapsulate_deterministic(&m_arr);
    m_arr.as_mut_slice().zeroize();

    let mut shared_secret = SharedSecret::<MlKem768>::default();
    shared_secret.0.copy_from_slice(&ss);
    ss.as_mut_slice().zeroize();

    (shared_secret, EncappedKey(ct))
}

impl KemTrait for MlKem768 {
    // Nsecret = 32. The HPKE shared secret is the ML-KEM shared secret itself.
    #[doc(hidden)]
    type NSecret = U32;

    type PublicKey = PublicKey;
    type PrivateKey = PrivateKey;
    type EncappedKey = EncappedKey;

    const KEM_ID: u16 = 0x0041;

    /// Deterministically derives a keypair from the given input keying material.
    ///
    /// The keying material SHOULD have at least 256 bits of entropy.
    fn derive_keypair(ikm: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        let mut seed = [0u8; 64];
        derive_seed(ikm, &mut seed);
        let sk = PrivateKey::from_seed(&seed);
        seed.zeroize();
        let pk = Self::sk_to_pk(&sk);
        (sk, pk)
    }

    fn sk_to_pk(sk: &Self::PrivateKey) -> Self::PublicKey {
        PublicKey(sk.0.encapsulation_key().clone())
    }

    /// Returns `Err(HpkeError::EncapError)` if `sender_id_keypair` is given, since ML-KEM has no
    /// authenticated encapsulation.
    #[doc(hidden)]
    fn encap<R: CryptoRng + RngCore>(
        pk_recip: &Self::PublicKey,
        sender_id_keypair: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        csprng: &mut R,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        if sender_id_keypair.is_some() {
            return Err(HpkeError::EncapError);
        }

        let mut m = [0u8; 32];
        csprng.fill_bytes(&mut m);
        let res = encap_with_randomness(pk_recip, &m);
        m.zeroize();

        Ok(res)
    }

    /// Returns `Err(HpkeError::DecapError)` if `pk_sender_id` is given, since ML-KEM has no
    /// authenticated encapsulation. Otherwise this never fails: ML-KEM's implicit rejection
    /// turns an invalid ciphertext into a pseudorandom shared secret, so the error shows up
    /// later as an AEAD open failure without revealing which check failed.
    #[doc(hidden)]
    fn decap(
        sk_recip: &Self::PrivateKey,
        pk_sender_id: Option<&Self::PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        if pk_sender_id.is_some() {
            return Err(HpkeError::DecapError);
        }

        let mut ss = sk_recip.0.decapsulate(&encapped_key.0);
        let mut shared_secret = SharedSecret::<Self>::default();
        shared_secret.0.copy_from_slice(&ss);
        ss.as_mut_slice().zeroize();

        Ok(shared_secret)
    }
}

#[cfg(test)]
mod tests {
    use super::MlKem768;
    use crate::{
        aead::ChaCha20Poly1305,
        kdf::HkdfSha256,
        kem::Kem as KemTrait,
        op_mode::{OpModeR, OpModeS, PskBundle},
        setup::{setup_receiver, setup_sender},
        test_util::gen_rand_buf,
        Deserializable, HpkeError, Serializable,
    };

    use rand::{rngs::StdRng, SeedableRng};

    type Kem = MlKem768;
    type PrivateKey = <Kem as KemTrait>::PrivateKey;

    const INFO: &[u8] = b"ML-KEM-768 test";

    // No published vector has a private key of the wrong length
    #[test]
    fn wrong_length_private_key_is_rejected() {
        let mut csprng = StdRng::from_entropy();
        let (sk, _) = Kem::gen_keypair(&mut csprng);
        assert_eq!(
            PrivateKey::from_bytes(&sk.to_bytes()[1..]).err(),
            Some(HpkeError::IncorrectInputLength(64, 63))
        );
    }

    #[test]
    fn auth_modes_are_errors() {
        let mut csprng = StdRng::from_entropy();
        let (sk_recip, pk_recip) = Kem::gen_keypair(&mut csprng);
        let (sk_sender, pk_sender) = Kem::gen_keypair(&mut csprng);
        let (psk, psk_id) = (gen_rand_buf(), gen_rand_buf());
        let bundle = PskBundle {
            psk: &psk,
            psk_id: &psk_id,
        };

        let sender_modes = [
            OpModeS::<Kem>::Auth((sk_sender.clone(), pk_sender.clone())),
            OpModeS::<Kem>::AuthPsk((sk_sender, pk_sender.clone()), bundle),
        ];
        for mode in sender_modes.iter() {
            let res = setup_sender::<ChaCha20Poly1305, HkdfSha256, Kem, _>(
                mode,
                &pk_recip,
                INFO,
                &mut csprng,
            );
            assert_eq!(res.err(), Some(HpkeError::EncapError));
        }

        let (_, enc) = Kem::encap(&pk_recip, None, &mut csprng).unwrap();
        let receiver_modes = [
            OpModeR::<Kem>::Auth(pk_sender.clone()),
            OpModeR::<Kem>::AuthPsk(pk_sender, bundle),
        ];
        for mode in receiver_modes.iter() {
            let res =
                setup_receiver::<ChaCha20Poly1305, HkdfSha256, Kem>(mode, &sk_recip, &enc, INFO);
            assert_eq!(res.err(), Some(HpkeError::DecapError));
        }
    }
}
