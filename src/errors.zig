/// Mirrors jose's error taxonomy so callers can switch on a specific failure mode.
pub const JWSError = error{
    JWSInvalid,
    JWSSignatureVerificationFailed,
    JWSAlgorithmMismatch,
};

pub const JWEError = error{
    JWEInvalid,
    JWEDecryptionFailed,
    JWEAlgorithmMismatch,
};

pub const JWTError = error{
    JWTInvalid,
    JWTExpired,
    JWTClaimValidationFailed,
    JWTNotYetValid,
};

pub const JWKError = error{
    JWKInvalid,
    JWKUnsupportedAlgorithm,
};

pub const Error = JWSError || JWEError || JWTError || JWKError;
