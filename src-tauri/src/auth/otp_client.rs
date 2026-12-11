use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::env;
use std::time::Duration;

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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OtpServiceErrorBody {
    message: Option<String>,
    error: Option<String>,
}

pub fn otp_service_base_url() -> String {
    if let Ok(runtime_url) = env::var("DRAWTUNE_OTP_SERVICE_URL") {
        let trimmed = runtime_url.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(baked_url) = option_env!("DRAWTUNE_OTP_SERVICE_URL") {
        let trimmed = baked_url.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "http://127.0.0.1:8787".to_string()
}

pub fn is_loopback_http_url(base_url: &str) -> bool {
    let lower = base_url.trim().to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("http://[::1]")
}

pub fn build_otp_endpoint_url(base_url: &str, route_path: &str) -> Result<String, String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("https://") || is_loopback_http_url(trimmed)) {
        return Err(
            "Invalid OTP service configuration: remote endpoints must use HTTPS.".to_string(),
        );
    }
    let normalized_route = if route_path.starts_with('/') {
        route_path.to_string()
    } else {
        format!("/{route_path}")
    };
    Ok(format!("{trimmed}{normalized_route}"))
}

pub fn format_otp_transport_error(base_url: &str) -> String {
    if is_loopback_http_url(base_url) {
        format!(
            "Email verification service is unreachable at {base_url}. Start the local OTP microservice (`otp_service`) or configure DRAWTUNE_OTP_SERVICE_URL."
        )
    } else {
        "Unable to reach the email verification service. Check your internet connection and try again."
            .to_string()
    }
}

fn build_http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(10))
        .timeout_write(Duration::from_secs(5))
        .build()
}

pub fn parse_otp_http_error(status: u16, raw_body: &str) -> String {
    let parsed_msg = serde_json::from_str::<OtpServiceErrorBody>(raw_body)
        .ok()
        .and_then(|b| b.message.or(b.error))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    match status {
        400 => parsed_msg.unwrap_or_else(|| "Invalid verification request.".into()),
        401 => parsed_msg
            .unwrap_or_else(|| "Verification code is invalid or has expired.".into()),
        409 => parsed_msg
            .unwrap_or_else(|| "Verification code has already been used or invalidated.".into()),
        429 => parsed_msg
            .unwrap_or_else(|| "Too many verification attempts. Wait before retrying.".into()),
        500 => "Email delivery provider is not configured on the verification server.".into(),
        502 | 503 => "Email verification delivery service is temporarily unavailable.".into(),
        504 => "Email verification delivery timed out. Please try again shortly.".into(),
        _ => "Email verification service returned an unexpected error.".into(),
    }
}

pub fn send_otp_request(email: &str) -> Result<OtpRequestResponse, String> {
    let base_url = otp_service_base_url();
    let url = build_otp_endpoint_url(&base_url, "/otp/request")?;
    let agent = build_http_agent();
    match agent
        .post(&url)
        .send_json(serde_json::json!({ "email": email }))
    {
        Ok(resp) => {
            let parsed = resp
                .into_json::<OtpRequestResponse>()
                .map_err(|_| "Invalid response from email verification service.".to_string())?;
            if !parsed.accepted
                || parsed
                    .challenge_token
                    .as_deref()
                    .is_none_or(|t| t.trim().is_empty())
            {
                return Err(if parsed.message.trim().is_empty() {
                    "Email verification provider did not confirm delivery.".to_string()
                } else {
                    parsed.message
                });
            }
            Ok(parsed)
        }
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            Err(parse_otp_http_error(code, &body))
        }
        Err(ureq::Error::Transport(_)) => Err(format_otp_transport_error(&base_url)),
    }
}

pub fn send_otp_verify(
    email: &str,
    otp: &str,
    challenge_token: &str,
) -> Result<OtpVerifyResponse, String> {
    let base_url = otp_service_base_url();
    let url = build_otp_endpoint_url(&base_url, "/otp/verify")?;
    let agent = build_http_agent();
    match agent.post(&url).send_json(serde_json::json!({
        "email": email,
        "otp": otp,
        "challengeToken": challenge_token
    })) {
        Ok(resp) => {
            let parsed = resp
                .into_json::<OtpVerifyResponse>()
                .map_err(|_| "Invalid verification response from server.".to_string())?;
            if !parsed.verified
                || parsed
                    .verification_proof
                    .as_deref()
                    .is_none_or(|t| t.trim().is_empty())
            {
                return Err(if parsed.message.trim().is_empty() {
                    "Verification code is invalid or has expired.".to_string()
                } else {
                    parsed.message
                });
            }
            Ok(parsed)
        }
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            Err(parse_otp_http_error(code, &body))
        }
        Err(ureq::Error::Transport(_)) => Err(format_otp_transport_error(&base_url)),
    }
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

    #[test]
    fn parses_structured_4xx_otp_errors_clearly() {
        assert_eq!(
            parse_otp_http_error(
                401,
                r#"{"verified":false,"message":"Verification code has expired. Request a new code."}"#
            ),
            "Verification code has expired. Request a new code."
        );
        assert_eq!(
            parse_otp_http_error(
                409,
                r#"{"verified":false,"message":"Verification code has already been used or invalidated."}"#
            ),
            "Verification code has already been used or invalidated."
        );
        assert_eq!(
            parse_otp_http_error(
                429,
                r#"{"accepted":false,"message":"Please wait 45s before requesting another verification code."}"#
            ),
            "Please wait 45s before requesting another verification code."
        );
        assert_eq!(
            parse_otp_http_error(401, "not json"),
            "Verification code is invalid or has expired."
        );
        assert_eq!(
            parse_otp_http_error(500, "{}"),
            "Email delivery provider is not configured on the verification server."
        );
    }

    #[test]
    fn enforces_https_for_remote_otp_service_and_allows_loopback_http() {
        assert_eq!(
            build_otp_endpoint_url("http://127.0.0.1:8787/", "/otp/request").unwrap(),
            "http://127.0.0.1:8787/otp/request"
        );
        assert_eq!(
            build_otp_endpoint_url("https://otp.drawtunelock.example/", "/otp/verify").unwrap(),
            "https://otp.drawtunelock.example/otp/verify"
        );
        assert!(build_otp_endpoint_url("http://otp.example.com", "/otp/request").is_err());
        assert!(format_otp_transport_error("http://127.0.0.1:8787").contains("127.0.0.1:8787"));
        assert!(!format_otp_transport_error("https://otp.example.com").contains("127.0.0.1"));
    }
}
