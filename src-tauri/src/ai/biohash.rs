use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const BIOHASH_DIM: usize = 64;

/// Generates a random 32-byte projection seed for cancelable behavioral templates.
/// Rotating this seed revokes old templates without re-encrypting vault files.
pub fn generate_projection_seed() -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(seed.as_mut());
    seed
}

/// Applies a keyed, non-invertible random projection (BioHash-style transform)
/// producing an L2-normalized cancelable feature representation.
/// Behavioral signals never derive encryption keys; this projection protects
/// stored feature vectors against template inversion.
pub fn project_cancelable_template(
    features: &[f32],
    projection_seed: &[u8; 32],
) -> Vec<f32> {
    if features.is_empty() {
        return vec![0.0; BIOHASH_DIM];
    }

    let mut projected = vec![0.0f32; BIOHASH_DIM];
    let hk = Hkdf::<Sha256>::new(Some(projection_seed), b"drawtune-biohash-v1");

    for (out_idx, slot) in projected.iter_mut().enumerate() {
        let mut row_bytes = vec![0u8; features.len() * 2];
        let info = format!("row-{out_idx}");
        let _ = hk.expand(info.as_bytes(), &mut row_bytes);

        let mut acc = 0.0f32;
        for (i, &val) in features.iter().enumerate() {
            let raw = i16::from_le_bytes([row_bytes[i * 2], row_bytes[i * 2 + 1]]) as f32;
            let weight = raw / 32768.0;
            acc += val * weight;
        }
        *slot = acc;
    }

    l2_normalize(&mut projected);
    projected
}

pub fn l2_normalize(vec: &mut [f32]) {
    let norm = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 1e-6 {
        for v in vec.iter_mut() {
            *v /= norm;
        }
    }
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let norm_a = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let norm_b = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm_a <= 1e-6 || norm_b <= 1e-6 {
        return 0.0;
    }
    (dot / (norm_a * norm_b)).clamp(-1.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelable_projection_preserves_similarity_and_revokes_on_seed_change() {
        let seed_a = [11u8; 32];
        let seed_b = [99u8; 32];
        let f1 = vec![0.4, 0.2, -0.3, 0.8, 0.1, -0.5, 0.6, 0.25];
        let f1_noisy = vec![0.42, 0.19, -0.28, 0.79, 0.12, -0.48, 0.59, 0.24];

        let p1 = project_cancelable_template(&f1, &seed_a);
        let p2 = project_cancelable_template(&f1_noisy, &seed_a);
        let p_revoked = project_cancelable_template(&f1, &seed_b);

        assert!(cosine_similarity(&p1, &p2) > 0.95);
        assert!(cosine_similarity(&p1, &p_revoked) < 0.75);
    }
}
