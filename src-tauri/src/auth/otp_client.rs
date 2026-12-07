use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::env;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpRequestResponse {
    pub accepted: bool,
    pub challenge_token: Option<String>,
    pub cooldown_seconds: Option<u64>,
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpVerifyResponse {
    pub verified: bool,
    pub verification_proof: Option<String>,
    pub message: String,
}

pub fn otp_service_base_url() -> String {
    env::var("DRAWTUNE_OTP_SERVICE_URL").unwrap_or_else(|_| "http://127.0.0.1:8787".to_string())
}

pub fn send_otp_request(email: &str) -> Result<OtpRequestResponse, String> {
    let url = format!("{}/otp/request", otp_service_base_url().trim_end_matches('/'));
    let resp = ureq::post(&url)
        .send_json(serde_json::json!({ "email": email }))
        .map_err(|e| format!("OTP service unreachable: {e}"))?;
    resp.into_json::<OtpRequestResponse>()
        .map_err(|e| format!("Invalid OTP service response: {e}"))
}

pub fn send_otp_verify(
    email: &str,
    otp: &str,
    challenge_token: &str,
) -> Result<OtpVerifyResponse, String> {
    let url = format!("{}/otp/verify", otp_service_base_url().trim_end_matches('/'));
    let resp = ureq::post(&url)
        .send_json(serde_json::json!({
            "email": email,
            "otp": otp,
            "challengeToken": challenge_token
        }))
        .map_err(|e| format!("OTP verification failed: {e}"))?;
    resp.into_json::<OtpVerifyResponse>()
        .map_err(|e| format!("Invalid OTP verify response: {e}"))
}

/// Constant-time HMAC-SHA256 verification helper for signed token segments.
pub fn verify_hmac_hex_signature(secret: &[u8], payload: &[u8], hex_sig: &str) -> bool {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(payload);
    let Ok(sig_bytes) = crate::vault::file_ops::hex_to_bytes(hex_sig) else {
        return false;
    };
    mac.verify_slice(&sig_bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::file_ops::bytes_to_hex;

    #[test]
    fn hmac_signature_verifies_valid_payload_and_rejects_tampering() {
        let secret = b"super-strong-backend-hmac-secret-32b";
        let payload = b"eyJqdGkiOiIxMjMifQ";
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(payload);
        let hex_sig = bytes_to_hex(&mac.finalize().into_bytes());

        assert!(verify_hmac_hex_signature(secret, payload, &hex_sig));
        assert!(!verify_hmac_hex_signature(secret, b"tampered", &hex_sig));
        assert!(!verify_hmac_hex_signature(b"wrong-secret", payload, &hex_sig));
    }
}
