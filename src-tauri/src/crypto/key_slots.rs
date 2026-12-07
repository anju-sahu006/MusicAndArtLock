use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SlotType {
    MasterPassword,
    HardwareBehavioral,
    BackupPin,
    RecoveryKey,
}

#[derive(Debug, Error)]
pub enum KeySlotError {
    #[error("Failed to seal VMK in key slot")]
    SealFailed,
    #[error("Failed to unwrap VMK (invalid credential or tampered ciphertext)")]
    UnwrapFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedKeySlot {
    pub slot_type: SlotType,
    pub nonce: [u8; 24],
    pub salt: [u8; 16],
    pub ciphertext: Vec<u8>,
}

/// Generates a random 256-bit Vault Master Key (VMK).
pub fn generate_vmk() -> Zeroizing<[u8; 32]> {
    let mut vmk = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(vmk.as_mut());
    vmk
}

/// Wraps the Vault Master Key (VMK) under a slot's 256-bit Key Encryption Key (KEK)
/// using XChaCha20-Poly1305 with slot-type Associated Authenticated Data (AAD).
pub fn wrap_vmk(
    slot_type: SlotType,
    kek: &Zeroizing<[u8; 32]>,
    salt: [u8; 16],
    vmk: &Zeroizing<[u8; 32]>,
) -> Result<SealedKeySlot, KeySlotError> {
    let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let aad = slot_aad(slot_type);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: vmk.as_ref(),
                aad,
            },
        )
        .map_err(|_| KeySlotError::SealFailed)?;

    Ok(SealedKeySlot {
        slot_type,
        nonce: nonce_bytes,
        salt,
        ciphertext,
    })
}

/// Unwraps the Vault Master Key (VMK) from a sealed key slot.
pub fn unwrap_vmk(
    slot: &SealedKeySlot,
    kek: &Zeroizing<[u8; 32]>,
) -> Result<Zeroizing<[u8; 32]>, KeySlotError> {
    let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
    let nonce = XNonce::from_slice(&slot.nonce);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &slot.ciphertext,
                aad: slot_aad(slot.slot_type),
            },
        )
        .map_err(|_| KeySlotError::UnwrapFailed)?;

    if plaintext.len() != 32 {
        return Err(KeySlotError::UnwrapFailed);
    }
    let mut vmk = Zeroizing::new([0u8; 32]);
    vmk.copy_from_slice(&plaintext);
    Ok(vmk)
}

fn slot_aad(slot_type: SlotType) -> &'static [u8] {
    match slot_type {
        SlotType::MasterPassword => b"DTV1_SLOT_MASTER_PASSWORD",
        SlotType::HardwareBehavioral => b"DTV1_SLOT_HARDWARE_BEHAVIORAL",
        SlotType::BackupPin => b"DTV1_SLOT_BACKUP_PIN",
        SlotType::RecoveryKey => b"DTV1_SLOT_RECOVERY_KEY",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kdf::{derive_key_argon2id, derive_key_hkdf, generate_salt};

    #[test]
    fn multi_slot_wrap_and_unwrap_preserves_exact_vmk() {
        let vmk = generate_vmk();

        let pw_salt = generate_salt();
        let pw_kek = derive_key_argon2id(b"StrongVaultPass#2026", &pw_salt).unwrap();
        let pw_slot = wrap_vmk(SlotType::MasterPassword, &pw_kek, pw_salt, &vmk).unwrap();

        let rec_salt = generate_salt();
        let rec_kek = derive_key_hkdf(
            b"A7KP-B8LM-C9NP-D2QR-E3ST-F4UV",
            &rec_salt,
            b"drawtune-slot-recovery-v1",
        )
        .unwrap();
        let rec_slot = wrap_vmk(SlotType::RecoveryKey, &rec_kek, rec_salt, &vmk).unwrap();

        let unwrapped_pw = unwrap_vmk(&pw_slot, &pw_kek).unwrap();
        let unwrapped_rec = unwrap_vmk(&rec_slot, &rec_kek).unwrap();
        assert_eq!(&*vmk, &*unwrapped_pw);
        assert_eq!(&*vmk, &*unwrapped_rec);

        // Wrong KEK must fail cleanly
        let wrong_kek = Zeroizing::new([0xAAu8; 32]);
        assert!(unwrap_vmk(&pw_slot, &wrong_kek).is_err());
    }
}
