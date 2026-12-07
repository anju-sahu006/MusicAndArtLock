use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::ai::biohash::{
    cosine_similarity, generate_projection_seed, l2_normalize, project_cancelable_template,
    BIOHASH_DIM,
};
use crate::ai::liveness::{validate_liveness, BehavioralSamplePayload, LivenessError};

pub const HIGH_CONFIDENCE_THRESHOLD: f32 = 0.82;
pub const STEP_UP_THRESHOLD: f32 = 0.68;
pub const ENROLL_CONSISTENCY_THRESHOLD: f32 = 0.72;

#[derive(Debug, Error)]
pub enum VerifierError {
    #[error("Liveness check failed: {0}")]
    Liveness(#[from] LivenessError),
    #[error("At least 3 consistent samples are required for enrollment")]
    InsufficientSamples,
    #[error("Enrollment samples were too inconsistent — please repeat naturally")]
    InconsistentEnrollment,
    #[error("Failed to encrypt or decrypt behavioral template")]
    TemplateCrypto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CalibrationStats {
    pub sample_count: usize,
    pub mean_consistency: f32,
    pub feature_dim: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerificationOutcome {
    Verified,
    StepUpRequired,
    Rejected,
}

pub struct EncryptedTemplateBundle {
    pub modality: String,
    pub encrypted_projection_seed: Vec<u8>,
    pub encrypted_centroid_vec: Vec<u8>,
    pub calibration_stats: Vec<u8>,
}

/// Enrolls 3+ behavioral samples into an encrypted, cancelable BioHash centroid.
/// Raw samples are never persisted.
pub fn build_encrypted_template(
    tek: &Zeroizing<[u8; 32]>,
    samples: &[BehavioralSamplePayload],
) -> Result<(EncryptedTemplateBundle, f32), VerifierError> {
    if samples.len() < 3 {
        return Err(VerifierError::InsufficientSamples);
    }

    let modality = samples[0].modality.clone();
    let expected_dim = samples[0].feature_vector.len();
    for s in samples {
        validate_liveness(s)?;
        if s.modality != modality || s.feature_vector.len() != expected_dim {
            return Err(VerifierError::InconsistentEnrollment);
        }
    }

    let seed = generate_projection_seed();
    let projected: Vec<Vec<f32>> = samples
        .iter()
        .map(|s| project_cancelable_template(&s.feature_vector, &seed))
        .collect();

    // Verify consistency across enrollment repetitions
    let mut pair_sims = Vec::new();
    for i in 0..projected.len() {
        for j in (i + 1)..projected.len() {
            pair_sims.push(cosine_similarity(&projected[i], &projected[j]));
        }
    }
    let mean_consistency = pair_sims.iter().sum::<f32>() / (pair_sims.len().max(1) as f32);
    if mean_consistency < ENROLL_CONSISTENCY_THRESHOLD {
        return Err(VerifierError::InconsistentEnrollment);
    }

    // Compute L2-normalized centroid
    let mut centroid = vec![0.0f32; BIOHASH_DIM];
    for p in &projected {
        for (idx, val) in p.iter().enumerate() {
            centroid[idx] += *val;
        }
    }
    for v in &mut centroid {
        *v /= projected.len() as f32;
    }
    l2_normalize(&mut centroid);

    let centroid_bytes = f32_slice_to_bytes(&centroid);
    let stats = CalibrationStats {
        sample_count: samples.len(),
        mean_consistency,
        feature_dim: expected_dim,
    };
    let stats_bytes = serde_json::to_vec(&stats).map_err(|_| VerifierError::TemplateCrypto)?;

    let enc_seed = encrypt_template_blob(tek, b"DTV1_TPL_SEED", seed.as_ref())?;
    let enc_centroid = encrypt_template_blob(tek, b"DTV1_TPL_CENTROID", &centroid_bytes)?;
    let enc_stats = encrypt_template_blob(tek, b"DTV1_TPL_STATS", &stats_bytes)?;

    Ok((
        EncryptedTemplateBundle {
            modality,
            encrypted_projection_seed: enc_seed,
            encrypted_centroid_vec: enc_centroid,
            calibration_stats: enc_stats,
        },
        mean_consistency,
    ))
}

/// Verifies a live behavioral attempt against an encrypted cancelable template.
pub fn verify_attempt_against_template(
    tek: &Zeroizing<[u8; 32]>,
    sample: &BehavioralSamplePayload,
    encrypted_projection_seed: &[u8],
    encrypted_centroid_vec: &[u8],
) -> Result<(VerificationOutcome, f32), VerifierError> {
    validate_liveness(sample)?;

    let seed_plain = Zeroizing::new(decrypt_template_blob(
        tek,
        b"DTV1_TPL_SEED",
        encrypted_projection_seed,
    )?);
    if seed_plain.len() != 32 {
        return Err(VerifierError::TemplateCrypto);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&seed_plain);

    let centroid_bytes =
        decrypt_template_blob(tek, b"DTV1_TPL_CENTROID", encrypted_centroid_vec)?;
    let centroid = bytes_to_f32_vec(&centroid_bytes).ok_or(VerifierError::TemplateCrypto)?;

    let attempt_proj = project_cancelable_template(&sample.feature_vector, &seed);
    let score = cosine_similarity(&attempt_proj, &centroid);

    let outcome = if score >= HIGH_CONFIDENCE_THRESHOLD {
        VerificationOutcome::Verified
    } else if score >= STEP_UP_THRESHOLD {
        VerificationOutcome::StepUpRequired
    } else {
        VerificationOutcome::Rejected
    };

    Ok((outcome, score))
}

fn encrypt_template_blob(
    tek: &Zeroizing<[u8; 32]>,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, VerifierError> {
    let cipher = XChaCha20Poly1305::new(tek.as_ref().into());
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VerifierError::TemplateCrypto)?;
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decrypt_template_blob(
    tek: &Zeroizing<[u8; 32]>,
    aad: &[u8],
    blob: &[u8],
) -> Result<Vec<u8>, VerifierError> {
    if blob.len() < 24 {
        return Err(VerifierError::TemplateCrypto);
    }
    let (nonce_bytes, ct) = blob.split_at(24);
    let cipher = XChaCha20Poly1305::new(tek.as_ref().into());
    cipher
        .decrypt(
            XNonce::from_slice(nonce_bytes),
            Payload { msg: ct, aad },
        )
        .map_err(|_| VerifierError::TemplateCrypto)
}

fn f32_slice_to_bytes(vals: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * 4);
    for v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

fn bytes_to_f32_vec(bytes: &[u8]) -> Option<Vec<f32>> {
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4);
    for chunk in bytes.chunks_exact(4) {
        out.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    Some(out)
}
