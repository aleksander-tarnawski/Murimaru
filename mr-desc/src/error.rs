//! Descriptor errors.

use core::fmt;

use mr_crypto::CryptoError;

/// Errors building, signing, encrypting, decrypting or verifying a descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescError {
    /// Wrong length.
    BadLength,
    /// Unknown format version.
    BadVersion,
    /// Number of introduction points outside 1..=8.
    BadIntroCount,
    /// Repeated introduction point.
    DuplicateIntro,
    /// Invalid validity period (order or maximum length).
    BadValidity,
    /// Non-zero padding in a serialized descriptor.
    BadPadding,
    /// The public key does not match the expected address.
    AddressMismatch,
    /// Invalid onion keys, or not tied to the address.
    BadOnion,
    /// Invalid ML-DSA public key.
    BadKey,
    /// Invalid signature.
    BadSignature,
    /// The ciphertext could not be opened (wrong key, epoch or integrity).
    Decrypt,
    /// The descriptor is not valid in the given epoch.
    NotValidInEpoch,
    /// Signing failed.
    Sign,
    /// Error of the handshake primitives.
    Crypto(CryptoError),
}

impl fmt::Display for DescError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DescError::Crypto(e) => write!(f, "cryptographic error: {}", e),
            other => write!(f, "{:?}", other),
        }
    }
}

impl std::error::Error for DescError {}

impl From<CryptoError> for DescError {
    fn from(e: CryptoError) -> Self {
        DescError::Crypto(e)
    }
}
