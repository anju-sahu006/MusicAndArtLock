use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error("OS keystore operation failed: {0}")]
    PlatformError(String),
}

/// Cross-platform hardware security boundary trait:
/// - Windows 10/11: DPAPI-NG / Windows Hello Key Storage Provider
/// - macOS (future): Keychain Services / LocalAuthentication Touch ID
/// - Linux (future): Secret Service (`libsecret`) / TPM2
pub trait OsSecurityProvider: Send + Sync {
    fn platform_name(&self) -> &'static str;
    fn seal_device_secret(&self, label: &str, secret: &[u8]) -> Result<Vec<u8>, KeystoreError>;
    fn unseal_device_secret(
        &self,
        label: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeystoreError>;
}

#[cfg(target_os = "windows")]
pub struct WindowsSecurityProvider;

#[cfg(target_os = "windows")]
impl OsSecurityProvider for WindowsSecurityProvider {
    fn platform_name(&self) -> &'static str {
        "Windows 10/11 (DPAPI / Windows Hello Ready)"
    }

    fn seal_device_secret(&self, _label: &str, secret: &[u8]) -> Result<Vec<u8>, KeystoreError> {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::Security::Cryptography::{
            CryptProtectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN,
        };

        let mut in_blob = CRYPT_INTEGER_BLOB {
            cbData: secret.len() as u32,
            pbData: secret.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        unsafe {
            CryptProtectData(
                &mut in_blob,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
            .map_err(|e| KeystoreError::PlatformError(e.to_string()))?;

            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let result = slice.to_vec();
            let _ = LocalFree(HLOCAL(out_blob.pbData as _));
            Ok(result)
        }
    }

    fn unseal_device_secret(
        &self,
        _label: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN,
        };

        let mut in_blob = CRYPT_INTEGER_BLOB {
            cbData: sealed.len() as u32,
            pbData: sealed.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        unsafe {
            CryptUnprotectData(
                &mut in_blob,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
            .map_err(|e| KeystoreError::PlatformError(e.to_string()))?;

            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let result = Zeroizing::new(slice.to_vec());
            let _ = LocalFree(HLOCAL(out_blob.pbData as _));
            Ok(result)
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub struct PortableFallbackProvider;

#[cfg(not(target_os = "windows"))]
impl OsSecurityProvider for PortableFallbackProvider {
    fn platform_name(&self) -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "macOS Keychain Adapter (Stub)"
        }
        #[cfg(target_os = "linux")]
        {
            "Linux Secret Service Adapter (Stub)"
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            "Portable Security Adapter"
        }
    }

    fn seal_device_secret(&self, _label: &str, secret: &[u8]) -> Result<Vec<u8>, KeystoreError> {
        Ok(secret.to_vec())
    }

    fn unseal_device_secret(
        &self,
        _label: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        Ok(Zeroizing::new(sealed.to_vec()))
    }
}

pub fn default_security_provider() -> Box<dyn OsSecurityProvider> {
    #[cfg(target_os = "windows")]
    {
        Box::new(WindowsSecurityProvider)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Box::new(PortableFallbackProvider)
    }
}
