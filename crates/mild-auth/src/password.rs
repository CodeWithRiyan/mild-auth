//! Password hashing with Argon2id.
//!
//! New hashes use the [`PasswordParams`] from [`AuthConfig`](crate::AuthConfig). A stored hash
//! records the parameters it was made with, so [`verify`] keeps working after the parameters
//! change; [`needs_rehash`] tells when a hash should be replaced with one using the current ones.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordParams {
    /// Memory in KiB (`m`). At least `8 * parallelism`.
    pub memory_kib: u32,
    /// Number of passes over the memory (`t`). At least 1.
    pub iterations: u32,
    /// Degree of parallelism (`p`). At least 1.
    pub parallelism: u32,
}

impl Default for PasswordParams {
    /// The OWASP recommendation for Argon2id: 19 MiB, 2 iterations, parallelism 1.
    fn default() -> Self {
        Self {
            memory_kib: Params::DEFAULT_M_COST,
            iterations: Params::DEFAULT_T_COST,
            parallelism: Params::DEFAULT_P_COST,
        }
    }
}

/// Why hashing or verifying failed. Never contains the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordError {
    /// The configured [`PasswordParams`] are out of range.
    InvalidParams(String),
    /// The stored hash is not an Argon2 PHC string.
    InvalidHash,
    /// Hashing failed (for example no system randomness for the salt).
    Hashing(String),
}

impl fmt::Display for PasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParams(reason) => write!(f, "invalid Argon2 parameters: {reason}"),
            Self::InvalidHash => f.write_str("stored password hash is not a valid Argon2 hash"),
            Self::Hashing(reason) => write!(f, "password hashing failed: {reason}"),
        }
    }
}

impl std::error::Error for PasswordError {}

fn hasher(params: &PasswordParams) -> Result<Argon2<'static>, PasswordError> {
    let params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        None,
    )
    .map_err(|err| PasswordError::InvalidParams(err.to_string()))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Checks that `params` can be used for hashing.
pub fn validate_params(params: &PasswordParams) -> Result<(), PasswordError> {
    hasher(params).map(|_| ())
}

/// Hashes `password` with Argon2id, `params` and a random salt, as a PHC string
/// (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`).
pub fn hash(password: &str, params: &PasswordParams) -> Result<String, PasswordError> {
    hasher(params)?
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|err| PasswordError::Hashing(err.to_string()))
}

/// Checks `password` against a stored PHC hash, using the parameters recorded in the hash.
///
/// Returns `Ok(false)` for a wrong password and `Err` only when `hash` is malformed.
pub fn verify(password: &str, hash: &str) -> Result<bool, PasswordError> {
    let parsed = PasswordHash::new(hash).map_err(|_| PasswordError::InvalidHash)?;
    match Argon2::default().verify_password(password.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::PasswordInvalid) => Ok(false),
        Err(_) => Err(PasswordError::InvalidHash),
    }
}

/// True when `hash` was not made with Argon2id v19 and exactly `params`.
pub fn needs_rehash(hash: &str, params: &PasswordParams) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return true;
    };
    if parsed.algorithm != argon2::ARGON2ID_IDENT || parsed.version != Some(Version::V0x13.into()) {
        return true;
    }
    match Params::try_from(&parsed) {
        Ok(stored) => {
            stored.m_cost() != params.memory_kib
                || stored.t_cost() != params.iterations
                || stored.p_cost() != params.parallelism
        }
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cheap parameters so the tests stay fast.
    const OLD: PasswordParams = PasswordParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };
    const NEW: PasswordParams = PasswordParams {
        memory_kib: 128,
        iterations: 3,
        parallelism: 2,
    };

    #[test]
    fn hash_then_verify() {
        let hash = hash("correct horse battery staple", &OLD).unwrap();
        assert!(hash.starts_with("$argon2id$v=19$m=64,t=1,p=1$"), "{hash}");
        assert!(verify("correct horse battery staple", &hash).unwrap());
        assert!(!verify("correct horse battery stapl", &hash).unwrap());
    }

    #[test]
    fn salts_are_random() {
        assert_ne!(hash("same", &OLD).unwrap(), hash("same", &OLD).unwrap());
    }

    #[test]
    fn hash_made_with_old_parameters_still_verifies() {
        let old_hash = hash("hunter2hunter2", &OLD).unwrap();
        // The configuration moved on to NEW; the old hash still verifies...
        assert!(verify("hunter2hunter2", &old_hash).unwrap());
        assert!(!verify("wrong password", &old_hash).unwrap());
        // ...and is reported for an upgrade, while a NEW hash is not.
        assert!(needs_rehash(&old_hash, &NEW));
        let new_hash = hash("hunter2hunter2", &NEW).unwrap();
        assert!(new_hash.contains("$m=128,t=3,p=2$"), "{new_hash}");
        assert!(!needs_rehash(&new_hash, &NEW));
        assert!(verify("hunter2hunter2", &new_hash).unwrap());
    }

    #[test]
    fn iterations_and_parallelism_come_from_params() {
        let params = PasswordParams {
            memory_kib: 96,
            iterations: 4,
            parallelism: 3,
        };
        assert!(hash("pw", &params).unwrap().contains("$m=96,t=4,p=3$"));
    }

    #[test]
    fn other_argon2_variants_need_rehash() {
        let argon2i = Argon2::new(
            Algorithm::Argon2i,
            Version::V0x13,
            Params::new(64, 1, 1, None).unwrap(),
        )
        .hash_password(b"pw")
        .unwrap()
        .to_string();
        assert!(verify("pw", &argon2i).unwrap());
        assert!(needs_rehash(&argon2i, &OLD));
    }

    #[test]
    fn invalid_input_is_an_error_not_a_panic() {
        assert_eq!(verify("pw", "not a hash"), Err(PasswordError::InvalidHash));
        assert!(needs_rehash("not a hash", &OLD));
        let bad = PasswordParams {
            memory_kib: 1,
            iterations: 0,
            parallelism: 0,
        };
        assert!(matches!(
            hash("pw", &bad),
            Err(PasswordError::InvalidParams(_))
        ));
        assert!(validate_params(&bad).is_err());
    }
}
