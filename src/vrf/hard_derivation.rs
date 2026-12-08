// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

//! VRF orchestration for MPC hard derivation (Ristretto VRF + DKLS23 k256 root).
//!
//! Round API matches [`crate::vrf::dkg::State`]: `generate_msg0` → `handle_msg0` → `handle_msg1`.

use k256::{AffinePoint, ProjectivePoint, Scalar};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sl_mpc_derive::{
    hard_derive::{
        HardDeriveError as HardDeriveTweakError, HardDeriveOutput,
    },
    HARD_DERIVE_VRF_OUTPUT_BITS,
};
use thiserror::Error;

use crate::{dkg::Keyshare, dsg::get_lagrange_coeff, vrf::dkg::VrfKeyshare};

use super::{
    eval,
    hard_derive_root::{
        apply_hard_derive_dkls, lagrange_coeff_at_party, DklsHardDeriveRoot,
    },
    messages::VrfMsg1,
    types::VrfError,
};

pub use super::messages::VrfMsg0 as HardDeriveMsg0;
pub use sl_mpc_derive::hard_derive::HardDeriveOutput as HardDeriveOutputK256;
pub type HardDeriveMsg1 = VrfMsg1;

/// Inputs: DKLS23 root keyshare + Ristretto VRF DKG keyshare.
#[derive(Clone, Serialize, Deserialize)]
pub struct MpcDeriveInit {
    pub vrf_keyshare: VrfKeyshare,
    pub root_keyshare: Keyshare,
}

#[derive(Error, Debug)]
pub enum HardDeriveError {
    #[error(transparent)]
    Derive(#[from] HardDeriveTweakError),
    #[error(transparent)]
    Vrf(#[from] VrfError),
}

/// Hard-derivation session: MPC VRF eval then local tweak of the DKLS root keyshare.
#[derive(Serialize, Deserialize)]
pub struct State {
    init: MpcDeriveInit,
    vrf: eval::State,
}

impl MpcDeriveInit {
    pub fn with_ristretto_vrf(
        root_keyshare: Keyshare,
        vrf_keyshare: VrfKeyshare,
    ) -> Self {
        Self {
            vrf_keyshare,
            root_keyshare,
        }
    }

    pub fn party_id(&self) -> u8 {
        self.vrf_keyshare.party_id
    }
}

/// Purpose label used by [`State::new_domain_separated`] (same label as
/// `multi_party_schnorr::vrf::HARD_DERIVE_VRF_PURPOSE`).
pub const HARD_DERIVE_VRF_PURPOSE: &[u8] = b"SL-HARD-DERIVE-V1";

impl State {
    /// Hard derivation with the plain VRF output `RO(z)` (backward compatible).
    ///
    /// The VRF output for `path` is then identical to a plain VRF evaluation
    /// ([`eval::State`]) of `path` with the same output length on the same VRF
    /// key. Use one VRF key per purpose, or prefer
    /// [`Self::new_domain_separated`].
    pub fn new<R: RngCore + CryptoRng>(
        init: MpcDeriveInit,
        path: Vec<u8>,
        rng: &mut R,
    ) -> Result<Self, HardDeriveError> {
        let vrf = eval::State::new_with_output_bits(
            &init.vrf_keyshare,
            path,
            HARD_DERIVE_VRF_OUTPUT_BITS,
            rng,
        )?;
        Ok(Self { init, vrf })
    }

    /// Hard derivation whose VRF output is bound to
    /// [`HARD_DERIVE_VRF_PURPOSE`] (AUDIT-207).
    ///
    /// A plain VRF evaluation of the same bytes on the same key can no longer
    /// equal the derivation secret. The derived keys differ from those of
    /// [`Self::new`], and every party in the quorum must use the same
    /// constructor (a mix aborts with a consistency-hash mismatch).
    pub fn new_domain_separated<R: RngCore + CryptoRng>(
        init: MpcDeriveInit,
        path: Vec<u8>,
        rng: &mut R,
    ) -> Result<Self, HardDeriveError> {
        let vrf = eval::State::new_with_output_bits(
            &init.vrf_keyshare,
            path,
            HARD_DERIVE_VRF_OUTPUT_BITS,
            rng,
        )?
        .with_purpose(HARD_DERIVE_VRF_PURPOSE.to_vec())?;
        Ok(Self { init, vrf })
    }

    pub fn party_id(&self) -> u8 {
        self.vrf.party_id()
    }

    /// Round 0 outbound.
    pub fn generate_msg0(
        &mut self,
    ) -> Result<HardDeriveMsg0, HardDeriveError> {
        self.vrf.generate_msg0().map_err(HardDeriveError::Vrf)
    }

    /// Round 0 inbound.
    pub fn handle_msg0<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        peer_msgs: Vec<HardDeriveMsg0>,
        quorum: Option<&[u8]>,
    ) -> Result<HardDeriveMsg1, HardDeriveError> {
        self.vrf
            .handle_msg0(rng, peer_msgs, quorum)
            .map_err(HardDeriveError::Vrf)
    }

    /// Round 1 inbound: finish VRF eval and apply the hard-derive tweak.
    pub fn handle_msg1(
        &self,
        messages: Vec<HardDeriveMsg1>,
    ) -> Result<HardDeriveOutput<ProjectivePoint>, HardDeriveError> {
        let vrf_out = self.vrf.handle_msg1(messages)?;
        let threshold = self.init.vrf_keyshare.threshold;
        let root = DklsHardDeriveRoot::new(self.init.root_keyshare.clone());
        apply_hard_derive_dkls(
            &root,
            &vrf_out.output,
            threshold,
            &vrf_out.pid_list,
        )
        .map_err(HardDeriveError::Derive)
    }
}

/// Build a DKLS [`Keyshare`] from hard-derivation output (same participant set as VRF).
pub fn keyshare_after_hard_derive(
    init: &MpcDeriveInit,
    output: &HardDeriveOutput<ProjectivePoint>,
    participating_party_ids: &[u8],
) -> Keyshare {
    let root = &init.root_keyshare;
    let lagrange_self =
        get_lagrange_coeff(root, participating_party_ids.iter().copied());
    let s_i_new = output.xi_prime * lagrange_self.invert().unwrap();

    let big_s_list: Vec<AffinePoint> = (0..root.total_parties)
        .map(|j| {
            if participating_party_ids.contains(&j) {
                let lambda_j = full_lagrange_at_party(root, j);
                let big_s_j = output.party_public_shares_prime[j as usize]
                    * lambda_j.invert().unwrap();
                AffinePoint::from(big_s_j)
            } else {
                root.big_s_list[j as usize]
            }
        })
        .collect();

    let public_key = AffinePoint::from(output.public_key_prime);
    let root_chain_code = output.chain_code;

    Keyshare {
        total_parties: root.total_parties,
        threshold: root.threshold,
        rank_list: root.rank_list.clone(),
        party_id: root.party_id,
        public_key,
        root_chain_code,
        final_session_id: root.final_session_id,
        seed_ot_receivers: root.seed_ot_receivers.clone(),
        seed_ot_senders: root.seed_ot_senders.clone(),
        sent_seed_list: root.sent_seed_list.clone(),
        rec_seed_list: root.rec_seed_list.clone(),
        s_i: s_i_new,
        big_s_list,
        x_i_list: root.x_i_list.clone(),
    }
}

fn full_lagrange_at_party(root: &Keyshare, party_id: u8) -> Scalar {
    lagrange_coeff_at_party(&root.x_i_list, party_id, 0..root.total_parties)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use derivation_path::DerivationPath;
    use k256::{
        ecdsa::{
            signature::hazmat::PrehashVerifier, Signature, VerifyingKey,
        },
        elliptic_curve::{group::prime::PrimeCurveAffine, PublicKey},
    };

    const TEST_HASH: [u8; 32] = [255u8; 32];

    use super::*;
    use crate::{
        dkg::tests::{check_serde, dkg},
        dsg::{
            combine_signatures, create_partial_signature, derive_with_offset,
            State as SignState,
        },
        vrf::dkg::test_support::{
            init_states as vrf_init_states, vrf_dkg_inner,
        },
    };
    use serde::de::DeserializeOwned;

    fn roundtrip_cbor<T: Serialize + DeserializeOwned>(v: T) -> T {
        let mut w = vec![];
        ciborium::into_writer(&v, &mut w).unwrap();
        ciborium::from_reader(w.as_ref() as &[u8]).unwrap()
    }

    fn init_states(inits: &[MpcDeriveInit], path: Vec<u8>) -> Vec<State> {
        let mut rng = rand::thread_rng();
        inits
            .iter()
            .cloned()
            .map(|init| State::new(init, path.clone(), &mut rng).unwrap())
            .collect()
    }

    fn hard_derive_inner(
        mut parties: Vec<State>,
        threshold: usize,
    ) -> Vec<HardDeriveOutput<ProjectivePoint>> {
        let mut rng = rand::thread_rng();

        let msg0: Vec<HardDeriveMsg0> = parties
            .iter_mut()
            .map(|p| p.generate_msg0().unwrap())
            .collect();

        let msg1: Vec<HardDeriveMsg1> = parties
            .iter_mut()
            .take(threshold)
            .map(|party| {
                let batch: Vec<HardDeriveMsg0> = msg0
                    .iter()
                    .take(threshold)
                    .filter(|msg| msg.from_party != party.party_id())
                    .cloned()
                    .collect();
                party.handle_msg0(&mut rng, batch, None).unwrap()
            })
            .collect();

        parties
            .iter()
            .take(threshold)
            .map(|party| party.handle_msg1(msg1.clone()).unwrap())
            .collect()
    }

    fn mpc_derive_init(n: u8, t: u8) -> Vec<MpcDeriveInit> {
        let vrf_shares = vrf_dkg_inner(vrf_init_states(n, t));
        let root_shares = dkg(n, t);
        vrf_shares
            .into_iter()
            .zip(root_shares)
            .map(|(vrf, root)| MpcDeriveInit::with_ristretto_vrf(root, vrf))
            .collect()
    }

    fn run_hard_derive(
        inits: Vec<MpcDeriveInit>,
        path: &[u8],
        threshold: usize,
    ) -> Vec<HardDeriveOutput<ProjectivePoint>> {
        hard_derive_inner(init_states(&inits, path.to_vec()), threshold)
    }

    fn sign_with_derived(shares: &[Keyshare], path: &str) -> Signature {
        let mut rng = rand::thread_rng();
        let chain_path = DerivationPath::from_str(path).unwrap();
        let mut parties = shares
            .iter()
            .map(|s| {
                SignState::new(&mut rng, s.clone(), &chain_path).unwrap()
            })
            .collect::<Vec<_>>();

        let msg1: Vec<_> =
            parties.iter_mut().map(|p| p.generate_msg1()).collect();
        let msg2 = parties.iter_mut().fold(vec![], |mut acc, party| {
            let batch: Vec<_> = msg1
                .iter()
                .filter(|m| m.from_id != party.keyshare.party_id)
                .cloned()
                .collect();
            acc.extend(party.handle_msg1(&mut rng, batch).unwrap());
            acc
        });
        let msg3 = parties.iter_mut().fold(vec![], |mut acc, party| {
            let batch: Vec<_> = msg2
                .iter()
                .filter(|m| m.to_id == party.keyshare.party_id)
                .cloned()
                .collect();
            acc.extend(party.handle_msg2(&mut rng, batch).unwrap());
            acc
        });
        let pre_signs: Vec<_> = parties
            .iter_mut()
            .map(|party| {
                let batch: Vec<_> = msg3
                    .iter()
                    .filter(|m| m.to_id == party.keyshare.party_id)
                    .cloned()
                    .collect();
                party.handle_msg3(batch).unwrap()
            })
            .collect();

        let hash = TEST_HASH;
        let (partials, msg4): (Vec<_>, Vec<_>) = pre_signs
            .into_iter()
            .map(|pre| create_partial_signature(pre, hash))
            .unzip();

        let partial = partials.into_iter().next().unwrap();
        let batch: Vec<_> = msg4
            .iter()
            .filter(|m| m.from_id != partial.party_id)
            .cloned()
            .collect();
        combine_signatures(partial, batch).unwrap()
    }

    #[test]
    fn dkg_sign_baseline_m_path() {
        let shares = dkg(2, 2);
        let soft_path = DerivationPath::from_str("m/0/1").unwrap();
        let (_, expected_pk) = derive_with_offset(
            &shares[0].public_key.to_curve(),
            &shares[0].root_chain_code,
            &soft_path,
        )
        .unwrap();
        let sig = sign_with_derived(&shares, "m/0/1");
        let vk = VerifyingKey::from(
            PublicKey::from_affine(AffinePoint::from(expected_pk)).unwrap(),
        );
        vk.verify_prehash(&TEST_HASH, &sig).unwrap();
    }

    #[test]
    fn mpc_hard_derive_2_of_2() {
        let inits = mpc_derive_init(2, 2);
        let path = b"m/44'/0'/0'";
        let participating = vec![0u8, 1u8];
        let outputs = run_hard_derive(inits.clone(), path, 2);
        assert_eq!(outputs.len(), 2);
        assert_eq!(outputs[0].public_key_prime, outputs[1].public_key_prime);

        let derived: Vec<_> = inits
            .into_iter()
            .zip(outputs)
            .map(|(init, out)| {
                keyshare_after_hard_derive(&init, &out, &participating)
            })
            .collect();

        let soft_path = DerivationPath::from_str("m/0/1").unwrap();
        let (_, expected_pk) = derive_with_offset(
            &derived[0].public_key.to_curve(),
            &derived[0].root_chain_code,
            &soft_path,
        )
        .unwrap();

        let sig = sign_with_derived(&derived, "m/0/1");
        let vk = VerifyingKey::from(
            PublicKey::from_affine(AffinePoint::from(expected_pk)).unwrap(),
        );
        vk.verify_prehash(&TEST_HASH, &sig).unwrap();
    }

    #[test]
    fn mpc_hard_derive_2_of_3() {
        let inits = mpc_derive_init(3, 2);
        let path = b"m/44'/0'/0'";
        let q_root = inits[0].root_keyshare.public_key.to_curve();
        let participating = vec![0u8, 1u8];

        let outputs = run_hard_derive(inits.clone(), path, 2);
        assert_eq!(outputs.len(), 2);

        let q_prime = outputs[0].public_key_prime;
        for out in &outputs[1..] {
            assert_eq!(out.public_key_prime, q_prime);
            assert_eq!(out.chain_code, outputs[0].chain_code);
            assert_eq!(
                out.party_public_shares_prime,
                outputs[0].party_public_shares_prime
            );
        }
        assert_ne!(q_prime, q_root);

        let mut sum_active = ProjectivePoint::IDENTITY;
        for pid in &participating {
            sum_active += outputs[0].party_public_shares_prime[*pid as usize];
        }
        assert_eq!(sum_active, q_prime);

        let derived: Vec<_> = inits
            .iter()
            .take(2)
            .zip(&outputs)
            .map(|(init, out)| {
                keyshare_after_hard_derive(init, out, &participating)
            })
            .collect();

        for (out, ks) in outputs.iter().zip(&derived) {
            let additive =
                get_lagrange_coeff(ks, participating.iter().copied())
                    * ks.s_i;
            assert_eq!(additive, out.xi_prime);
        }

        let soft_path = DerivationPath::from_str("m/0/1").unwrap();
        let mut expected_soft_pk = None;
        for ks in &derived {
            let (_, soft_pk) = derive_with_offset(
                &ks.public_key.to_curve(),
                &ks.root_chain_code,
                &soft_path,
            )
            .unwrap();
            if let Some(expected) = expected_soft_pk {
                assert_eq!(expected, soft_pk);
            } else {
                expected_soft_pk = Some(soft_pk);
            }
        }

        let sig = sign_with_derived(&derived, "m/0/1");
        let vk = VerifyingKey::from(
            PublicKey::from_affine(AffinePoint::from(
                expected_soft_pk.unwrap(),
            ))
            .unwrap(),
        );
        vk.verify_prehash(&TEST_HASH, &sig).unwrap();
    }

    #[test]
    fn domain_separated_hard_derive_differs_and_is_consistent() {
        let mut rng = rand::thread_rng();
        let inits = mpc_derive_init(3, 2);
        let path = b"m/44'/0'/0'".to_vec();

        let plain = run_hard_derive(inits.clone(), &path, 2);
        let separated: Vec<State> = inits
            .iter()
            .cloned()
            .map(|init| {
                State::new_domain_separated(init, path.clone(), &mut rng)
                    .unwrap()
            })
            .collect();
        let separated = hard_derive_inner(separated, 2);

        assert_eq!(
            separated[0].public_key_prime,
            separated[1].public_key_prime
        );
        assert_eq!(separated[0].chain_code, separated[1].chain_code);
        assert_ne!(separated[0].public_key_prime, plain[0].public_key_prime);
        assert_ne!(separated[0].chain_code, plain[0].chain_code);
    }

    #[test]
    fn mixed_plain_and_domain_separated_quorum_aborts() {
        let mut rng = rand::thread_rng();
        let inits = mpc_derive_init(3, 2);
        let path = b"m/44'/0'/0'".to_vec();

        let mut a =
            State::new(inits[0].clone(), path.clone(), &mut rng).unwrap();
        let mut b =
            State::new_domain_separated(inits[1].clone(), path, &mut rng)
                .unwrap();
        let msg_a = a.generate_msg0().unwrap();
        let msg_b = b.generate_msg0().unwrap();

        assert!(a.handle_msg0(&mut rng, vec![msg_b], None).is_err());
        assert!(b.handle_msg0(&mut rng, vec![msg_a], None).is_err());
    }

    /// Key shares and hard-derivation result recorded with an earlier
    /// `sl-mpc-vrf` / `sl-mpc-derive` release.
    #[derive(Serialize, serde::Deserialize)]
    struct CompatFixture {
        inits: Vec<MpcDeriveInit>,
        path: Vec<u8>,
        public_key_prime: Vec<u8>,
        chain_code: [u8; 32],
    }

    const COMPAT_FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/hard_derive_v0_1.cbor"
    );

    fn point_bytes(p: &ProjectivePoint) -> Vec<u8> {
        use k256::elliptic_curve::sec1::ToEncodedPoint;
        AffinePoint::from(*p)
            .to_encoded_point(true)
            .as_bytes()
            .to_vec()
    }

    /// Writes [`COMPAT_FIXTURE`]. Run only when recording a new fixture:
    /// `cargo test --features vrf -- --ignored record_hard_derive_compat_fixture`
    #[test]
    #[ignore]
    fn record_hard_derive_compat_fixture() {
        let inits = mpc_derive_init(3, 2);
        let path = b"m/44'/0'/0'".to_vec();
        let outputs = run_hard_derive(inits.clone(), &path, 2);
        let fixture = CompatFixture {
            inits,
            path,
            public_key_prime: point_bytes(&outputs[0].public_key_prime),
            chain_code: outputs[0].chain_code,
        };
        let mut bytes = vec![];
        ciborium::into_writer(&fixture, &mut bytes).unwrap();
        std::fs::create_dir_all(
            std::path::Path::new(COMPAT_FIXTURE).parent().unwrap(),
        )
        .unwrap();
        std::fs::write(COMPAT_FIXTURE, bytes).unwrap();
    }

    /// Key shares from the earlier release still load, and hard derivation of
    /// the same path yields the same child public key and chain code.
    #[test]
    fn hard_derive_matches_recorded_fixture() {
        let bytes = std::fs::read(COMPAT_FIXTURE).expect("fixture missing");
        let fixture: CompatFixture =
            ciborium::from_reader(bytes.as_slice()).unwrap();

        let outputs = run_hard_derive(fixture.inits, &fixture.path, 2);
        for out in &outputs {
            assert_eq!(
                point_bytes(&out.public_key_prime),
                fixture.public_key_prime
            );
            assert_eq!(out.chain_code, fixture.chain_code);
        }
    }

    #[test]
    fn hard_derive_state_roundtrip_between_rounds() {
        let mut rng = rand::thread_rng();
        let inits = mpc_derive_init(3, 2);
        check_serde(&inits);

        let mut parties = init_states(&inits, b"m/44'/0'/0'".to_vec());
        check_serde(&parties);

        let msg0: Vec<HardDeriveMsg0> = parties
            .iter_mut()
            .map(|p| p.generate_msg0().unwrap())
            .collect();
        let mut parties: Vec<State> =
            parties.into_iter().map(roundtrip_cbor).collect();

        let msg1: Vec<HardDeriveMsg1> = parties
            .iter_mut()
            .take(2)
            .map(|party| {
                let batch: Vec<HardDeriveMsg0> = msg0
                    .iter()
                    .take(2)
                    .filter(|msg| msg.from_party != party.party_id())
                    .cloned()
                    .collect();
                party.handle_msg0(&mut rng, batch, None).unwrap()
            })
            .collect();
        let parties: Vec<State> =
            parties.into_iter().map(roundtrip_cbor).collect();

        let outputs: Vec<_> = parties
            .iter()
            .take(2)
            .map(|party| party.handle_msg1(msg1.clone()).unwrap())
            .collect();
        assert_eq!(outputs.len(), 2);
        assert_eq!(outputs[0].public_key_prime, outputs[1].public_key_prime);
    }
}
