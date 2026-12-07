use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LivenessError {
    #[error("Sample duration too short to be human behavioral input")]
    TooFast,
    #[error("Insufficient behavioral input points")]
    InsufficientPoints,
    #[error("Zero-variance timing detected (possible scripted replay)")]
    RoboticTiming,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BehavioralSamplePayload {
    pub modality: String,
    pub feature_vector: Vec<f32>,
    pub duration_ms: f64,
    pub event_count: usize,
    pub timing_std_ms: f64,
}

/// Validates basic anti-replay and human micro-motor liveness constraints
/// before running template matching.
pub fn validate_liveness(sample: &BehavioralSamplePayload) -> Result<(), LivenessError> {
    if sample.feature_vector.is_empty() || sample.feature_vector.iter().any(|v| !v.is_finite()) {
        return Err(LivenessError::InsufficientPoints);
    }

    match sample.modality.as_str() {
        "DRAW_KINEMATIC" => {
            if sample.event_count < 12 {
                return Err(LivenessError::InsufficientPoints);
            }
            if sample.duration_ms < 250.0 {
                return Err(LivenessError::TooFast);
            }
            if sample.timing_std_ms <= 0.05 {
                return Err(LivenessError::RoboticTiming);
            }
        }
        "RHYTHM_TAP" => {
            if sample.event_count < 4 {
                return Err(LivenessError::InsufficientPoints);
            }
            if sample.duration_ms < 350.0 {
                return Err(LivenessError::TooFast);
            }
            if sample.timing_std_ms <= 0.5 {
                return Err(LivenessError::RoboticTiming);
            }
        }
        "MELODY_PITCH" => {
            if sample.event_count < 3 {
                return Err(LivenessError::InsufficientPoints);
            }
            if sample.duration_ms < 450.0 {
                return Err(LivenessError::TooFast);
            }
        }
        _ => return Err(LivenessError::InsufficientPoints),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_instant_synthetic_drawing() {
        let sample = BehavioralSamplePayload {
            modality: "DRAW_KINEMATIC".into(),
            feature_vector: vec![0.1; 32],
            duration_ms: 40.0,
            event_count: 20,
            timing_std_ms: 2.5,
        };
        assert!(matches!(validate_liveness(&sample), Err(LivenessError::TooFast)));
    }

    #[test]
    fn rejects_zero_variance_robotic_taps() {
        let sample = BehavioralSamplePayload {
            modality: "RHYTHM_TAP".into(),
            feature_vector: vec![0.2; 24],
            duration_ms: 1500.0,
            event_count: 5,
            timing_std_ms: 0.0,
        };
        assert!(matches!(
            validate_liveness(&sample),
            Err(LivenessError::RoboticTiming)
        ));
    }
}
