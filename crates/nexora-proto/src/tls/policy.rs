//! Certificate strength policy layered on AWS-LC path verification.
use std::{
    ffi::{c_int, c_void},
    ptr,
};

use aws_lc_sys as ffi;

const MIN_RSA_BITS: c_int = 2048;

/// Verifies the path, purpose and peer identity, then the strength of every
/// certificate in the resulting chain. A policy rejection is reported through
/// the same verification error that selects AWS-LC's alert, `bad_certificate`.
///
/// # Safety
/// `store` must be the live, uniquely accessed context that AWS-LC passes to a
/// certificate verification callback.
pub(super) unsafe extern "C" fn verify_chain(
    store: *mut ffi::X509_STORE_CTX,
    _: *mut c_void,
) -> c_int {
    // SAFETY: the caller grants exclusive access for the entire verification.
    unsafe {
        match verify_paths(store) {
            Ok(()) => 1,
            Err(error) => {
                ffi::ERR_clear_error();
                ffi::X509_STORE_CTX_set_error(store, error);
                0
            }
        }
    }
}

const MAX_CERTS: usize = 64;
const MAX_DEPTH: usize = 10;
const MAX_QUEUE: usize = 64;
const MAX_PROBES: usize = 64;
const OOM: c_int = ffi::X509_V_ERR_OUT_OF_MEM;
type Verdict = Result<(), c_int>;

fn terminal(error: c_int) -> bool {
    matches!(
        error,
        ffi::X509_V_ERR_HOSTNAME_MISMATCH
            | ffi::X509_V_ERR_IP_ADDRESS_MISMATCH
            | ffi::X509_V_ERR_EMAIL_MISMATCH
            | OOM
            | ffi::X509_V_ERR_EE_KEY_TOO_SMALL
    )
}

/// # Safety
/// The initialized context must be exclusively borrowed and unverified.
unsafe fn verify_paths(outer: *mut ffi::X509_STORE_CTX) -> Verdict {
    // SAFETY: outer retains its parameters, leaf and peer stack throughout.
    unsafe {
        let params = ffi::X509_STORE_CTX_get0_param(outer);
        let leaf = ffi::X509_STORE_CTX_get0_cert(outer);
        if params.is_null() || leaf.is_null() {
            return Err(ffi::X509_V_ERR_INVALID_CALL);
        }
        if ffi::X509_VERIFY_PARAM_set_flags(params, ffi::X509_V_FLAG_TRUSTED_FIRST as _) != 1 {
            return Err(OOM);
        }
        let flags = ffi::X509_VERIFY_PARAM_get_hostflags(params);
        ffi::X509_VERIFY_PARAM_set_hostflags(
            params,
            flags | ffi::X509_CHECK_FLAG_NEVER_CHECK_SUBJECT as u32,
        );
        let depth = ffi::X509_VERIFY_PARAM_get_depth(params);
        if !(0..=MAX_DEPTH as c_int).contains(&depth) {
            ffi::X509_VERIFY_PARAM_set_depth(params, MAX_DEPTH as c_int);
        }

        let peer = ffi::X509_STORE_CTX_get0_untrusted(outer);
        let count = ffi::OPENSSL_sk_num(peer.cast());
        if count > MAX_CERTS {
            return Err(ffi::X509_V_ERR_CERT_CHAIN_TOO_LONG);
        }
        // TLS includes the leaf in the peer stack. With no other certificates
        // there is no issuer choice and the outer context can be used directly.
        if count == 0 || (count == 1 && ffi::OPENSSL_sk_value(peer.cast(), 0) == leaf.cast()) {
            return verify(outer);
        }
        let error = match probe(outer, peer) {
            Ok(()) => return verify(outer),
            Err(error) if terminal(error) => return Err(error),
            Err(error) => error,
        };

        let mut certs = [leaf; MAX_CERTS + 1];
        let mut len = 1;
        for index in 0..count {
            let cert = ffi::OPENSSL_sk_value(peer.cast(), index).cast::<ffi::X509>();
            if !certs[..len]
                .iter()
                .any(|&other| ffi::X509_cmp(cert, other) == 0)
            {
                certs[len] = cert;
                len += 1;
            }
        }
        search(
            len,
            ffi::X509_VERIFY_PARAM_get_depth(params) as usize,
            error,
            |issuer, child| ffi::X509_check_issued(certs[issuer], certs[child]) == ffi::X509_V_OK,
            |path| {
                let candidate = Stack(ffi::OPENSSL_sk_new_null());
                if candidate.0.is_null() {
                    return Err(OOM);
                }
                for &index in path {
                    if ffi::OPENSSL_sk_push(candidate.0, certs[index].cast()) == 0 {
                        return Err(OOM);
                    }
                }
                probe(outer, candidate.0.cast())?;
                // Only the original context can publish the verified chain.
                // It retains references to the certificates, not the input stack.
                ffi::X509_STORE_CTX_set0_untrusted(outer, candidate.0.cast());
                let result = verify(outer);
                ffi::X509_STORE_CTX_set0_untrusted(outer, peer);
                Ok(result)
            },
        )
    }
}

// Prefer errors from complete chains over missing issuers on partial paths.
// Preserve the original diagnostic when candidates have equal specificity.
fn specificity(error: c_int) -> u8 {
    match error {
        ffi::X509_V_ERR_UNSPECIFIED => 0,
        ffi::X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT
        | ffi::X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        | ffi::X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE
        | ffi::X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN => 1,
        ffi::X509_V_ERR_CERT_REJECTED => 3,
        _ => 2,
    }
}

// Index zero is the leaf. The root queue entry accounts for the default probe.
// A successful probe commits to the outer verdict, even if revalidation fails.
fn search(
    count: usize,
    depth: usize,
    mut error: c_int,
    mut issued: impl FnMut(usize, usize) -> bool,
    mut attempt: impl FnMut(&[usize]) -> Result<Verdict, c_int>,
) -> Verdict {
    let mut queue = [([0usize; MAX_DEPTH], 0usize); MAX_QUEUE];
    let mut tail = 1;
    for head in 0..MAX_QUEUE {
        if head == tail {
            break;
        }
        let (mut path, len) = queue[head];
        if len >= depth.min(MAX_DEPTH) {
            continue;
        }
        let child = path[..len].last().copied().unwrap_or(0);
        for issuer in 1..count {
            if tail >= MAX_QUEUE.min(MAX_PROBES) {
                return Err(error);
            }
            if path[..len].contains(&issuer) || !issued(issuer, child) {
                continue;
            }
            path[len] = issuer;
            match attempt(&path[..=len]) {
                Ok(verdict) => return verdict,
                Err(reason) if terminal(reason) => return Err(reason),
                Err(reason) if specificity(reason) > specificity(error) => error = reason,
                Err(_) => {}
            }
            queue[tail] = (path, len + 1);
            tail += 1;
        }
    }
    Err(error)
}

struct Stack(*mut ffi::OPENSSL_STACK);
impl Drop for Stack {
    fn drop(&mut self) {
        // SAFETY: only the stack container is owned. Its entries belong to the peer.
        unsafe { ffi::OPENSSL_sk_free(self.0) }
    }
}

struct Probe(*mut ffi::X509_STORE_CTX);
impl Drop for Probe {
    fn drop(&mut self) {
        // SAFETY: the context owns its parameters and verified chain, including
        // on early returns. Free accepts a null context.
        unsafe { ffi::X509_STORE_CTX_free(self.0) }
    }
}

/// # Safety
/// The outer context and all borrowed candidate certificates must remain live.
unsafe fn probe(outer: *mut ffi::X509_STORE_CTX, stack: *mut ffi::stack_st_X509) -> Verdict {
    // SAFETY: the fresh context borrows outer's inputs until its guard drops.
    unsafe {
        let ctx = Probe(ffi::X509_STORE_CTX_new());
        if ctx.0.is_null()
            || ffi::X509_STORE_CTX_init(
                ctx.0,
                ffi::X509_STORE_CTX_get0_store(outer),
                ffi::X509_STORE_CTX_get0_cert(outer),
                stack,
            ) != 1
        {
            return Err(OOM);
        }
        let source = ffi::X509_STORE_CTX_get0_param(outer);
        // set1 merges flags and preserves an existing check time. Transfer a
        // blank parameter object to the guard before any fallible copying.
        let params = ffi::X509_VERIFY_PARAM_new();
        if params.is_null() {
            return Err(OOM);
        }
        ffi::X509_STORE_CTX_set0_param(ctx.0, params);
        if ffi::X509_VERIFY_PARAM_set1(params, source) != 1 {
            return Err(OOM);
        }
        // AWS-LC copies host flags only alongside a DNS host list, absent for IPs.
        ffi::X509_VERIFY_PARAM_set_hostflags(params, ffi::X509_VERIFY_PARAM_get_hostflags(source));
        verify(ctx.0)
    }
}

/// # Safety
/// The context must be initialized and exclusively available for its first verification.
unsafe fn verify(ctx: *mut ffi::X509_STORE_CTX) -> Verdict {
    // SAFETY: the verified chain is borrowed only while its context is alive.
    unsafe {
        ffi::ERR_clear_error();
        if ffi::X509_verify_cert(ctx) != 1 {
            return Err(match ffi::X509_STORE_CTX_get_error(ctx) {
                ffi::X509_V_OK => ffi::X509_V_ERR_UNSPECIFIED,
                error => error,
            });
        }
        if !chain_is_strong(ffi::X509_STORE_CTX_get0_chain(ctx)) {
            return Err(ffi::X509_V_ERR_CERT_REJECTED);
        }
        Ok(())
    }
}

/// # Safety
/// `chain` must be null or a live stack of live certificates.
unsafe fn chain_is_strong(chain: *const ffi::stack_st_X509) -> bool {
    let chain = chain.cast::<ffi::OPENSSL_STACK>();
    // SAFETY: the stack accessors accept null and every index is below its length.
    unsafe {
        let count = ffi::OPENSSL_sk_num(chain);
        count != 0
            && (0..count).all(|depth| {
                let certificate = ffi::OPENSSL_sk_value(chain, depth).cast::<ffi::X509>();
                // Trust in an issuing anchor comes from configuration, so the
                // digest of its own signature carries no security weight.
                let issuing_anchor = depth != 0 && depth + 1 == count;
                !certificate.is_null()
                    && key_is_strong(certificate)
                    && (issuing_anchor || signature_is_strong(certificate))
                    && (depth != 0 || names_are_whole_label(certificate))
            })
    }
}

/// # Safety
/// `certificate` must be live.
unsafe fn key_is_strong(certificate: *const ffi::X509) -> bool {
    // SAFETY: the certificate retains the borrowed key, checked before use.
    unsafe {
        let key = ffi::X509_get0_pubkey(certificate);
        if key.is_null() {
            return false;
        }
        match ffi::EVP_PKEY_id(key) {
            ffi::EVP_PKEY_RSA | ffi::EVP_PKEY_RSA_PSS => ffi::EVP_PKEY_bits(key) >= MIN_RSA_BITS,
            ffi::EVP_PKEY_DSA => false,
            _ => true,
        }
    }
}

/// # Safety
/// `certificate` must be live.
unsafe fn signature_is_strong(certificate: *const ffi::X509) -> bool {
    // SAFETY: outputs are writable and the algorithm is borrowed from the certificate.
    unsafe {
        let signature = ffi::X509_get_signature_nid(certificate);
        if signature == ffi::NID_rsassaPss {
            let mut algorithm = ptr::null();
            ffi::X509_get0_signature(ptr::null_mut(), &mut algorithm, certificate);
            return pss_digest(algorithm).is_some_and(digest_is_strong);
        }
        let mut digest = ffi::NID_undef;
        ffi::OBJ_find_sigid_algs(signature, &mut digest, ptr::null_mut()) == 1
            && digest_is_strong(digest)
    }
}

/// Reads the message digest that RSASSA-PSS carries in its parameters.
///
/// # Safety
/// `algorithm` must be null or live.
unsafe fn pss_digest(algorithm: *const ffi::X509_ALGOR) -> Option<c_int> {
    if algorithm.is_null() {
        return None;
    }
    let mut kind = 0;
    let mut value = ptr::null();
    // SAFETY: a sequence parameter is an ASN1_STRING borrowed from the algorithm;
    // the decoder reads only its stated length and the result is released once.
    unsafe {
        ffi::X509_ALGOR_get0(ptr::null_mut(), &mut kind, &mut value, algorithm);
        if kind != ffi::V_ASN1_SEQUENCE || value.is_null() {
            return None;
        }
        let encoded = value.cast::<ffi::ASN1_STRING>();
        let mut cursor = ffi::ASN1_STRING_get0_data(encoded);
        let length = ffi::ASN1_STRING_length(encoded);
        let parameters = ffi::d2i_RSA_PSS_PARAMS(ptr::null_mut(), &mut cursor, length.into());
        if parameters.is_null() {
            return None;
        }
        let hash = (*parameters).hashAlgorithm;
        let digest = if hash.is_null() {
            // RFC 4055 section 3.1: an absent hash algorithm means SHA-1.
            ffi::NID_sha1
        } else {
            let mut object = ptr::null();
            ffi::X509_ALGOR_get0(&mut object, ptr::null_mut(), ptr::null_mut(), hash);
            ffi::OBJ_obj2nid(object)
        };
        ffi::RSA_PSS_PARAMS_free(parameters);
        // Unlike a signature scheme, PSS has no valid digest-free form.
        (digest != ffi::NID_undef).then_some(digest)
    }
}

/// Accepts `NID_undef`, reported by schemes such as Ed25519 with no separate digest.
fn digest_is_strong(digest: c_int) -> bool {
    !matches!(
        digest,
        ffi::NID_md4 | ffi::NID_md5 | ffi::NID_md5_sha1 | ffi::NID_sha1
    )
}

/// # Safety
/// `certificate` must be live.
unsafe fn names_are_whole_label(certificate: *const ffi::X509) -> bool {
    const ABSENT: c_int = -1;
    let mut critical = ABSENT;
    // SAFETY: the decoded names are owned here and released once. Each value is
    // borrowed from them, and GEN_DNS values are ASN1_STRINGs of stated length.
    unsafe {
        let names = ffi::X509_get_ext_d2i(
            certificate,
            ffi::NID_subject_alt_name,
            &mut critical,
            ptr::null_mut(),
        )
        .cast::<ffi::GENERAL_NAMES>();
        if names.is_null() {
            return critical == ABSENT;
        }
        let stack = names.cast::<ffi::OPENSSL_STACK>();
        let valid = (0..ffi::OPENSSL_sk_num(stack)).all(|index| {
            let mut kind = 0;
            let value =
                ffi::GENERAL_NAME_get0_value(ffi::OPENSSL_sk_value(stack, index).cast(), &mut kind)
                    .cast::<ffi::ASN1_STRING>();
            if kind != ffi::GEN_DNS {
                return true;
            }
            if value.is_null() {
                return false;
            }
            let data = ffi::ASN1_STRING_get0_data(value);
            let length = ffi::ASN1_STRING_length(value);
            length == 0
                || (!data.is_null()
                    && !has_partial_wildcard(std::slice::from_raw_parts(data, length as usize)))
        });
        ffi::GENERAL_NAMES_free(names);
        valid
    }
}

/// Reports a label that mixes `*` with other octets, such as `f*.example.com`.
fn has_partial_wildcard(name: &[u8]) -> bool {
    name.split(|&byte| byte == b'.')
        .any(|label| label.len() > 1 && label.contains(&b'*'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MISSING: c_int = ffi::X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;

    #[test]
    fn incomplete_paths_preserve_policy_rejection() {
        let result = search(
            3,
            MAX_DEPTH,
            MISSING,
            |_, _| true,
            |path| match path {
                [1] => Err(ffi::X509_V_ERR_CERT_HAS_EXPIRED),
                [2] => Err(ffi::X509_V_ERR_CERT_REJECTED),
                _ => Err(MISSING),
            },
        );
        assert_eq!(result, Err(ffi::X509_V_ERR_CERT_REJECTED));
    }

    #[test]
    fn search_bounds_dense_issuer_graphs() {
        let mut probes = 1;
        let mut depth = 0;
        let result = search(
            MAX_CERTS + 1,
            MAX_DEPTH,
            MISSING,
            |_, _| true,
            |path| {
                probes += 1;
                assert!(path.len() >= depth);
                depth = path.len();
                for (i, issuer) in path.iter().enumerate() {
                    assert!(!path[..i].contains(issuer));
                }
                Err(MISSING)
            },
        );
        assert_eq!(result, Err(MISSING));
        assert_eq!(probes, MAX_PROBES);
    }

    #[test]
    fn search_respects_depth_and_terminal_errors() {
        for limit in [0, 1, MAX_DEPTH, MAX_DEPTH + 1] {
            let mut deepest = 0;
            let result = search(
                MAX_CERTS + 1,
                limit,
                MISSING,
                |issuer, child| issuer == child + 1,
                |path| {
                    deepest = path.len();
                    Err(MISSING)
                },
            );
            assert_eq!(deepest, limit.min(MAX_DEPTH));
            assert_eq!(result, Err(MISSING));
        }
        let mut probes = 0;
        let result = search(
            4,
            MAX_DEPTH,
            MISSING,
            |_, _| true,
            |_| {
                probes += 1;
                Err(ffi::X509_V_ERR_IP_ADDRESS_MISMATCH)
            },
        );
        assert_eq!(result, Err(ffi::X509_V_ERR_IP_ADDRESS_MISMATCH));
        assert_eq!(probes, 1);
    }

    #[test]
    fn wildcards_must_fill_their_label() {
        for name in ["*.example.com", "example.com", "", "*", "xn--a.example.com"] {
            assert!(!has_partial_wildcard(name.as_bytes()), "{name}");
        }
        for name in [
            "f*.example.com",
            "*f.example.com",
            "a*b.example.com",
            "**.example.com",
            "www.f*.example.com",
        ] {
            assert!(has_partial_wildcard(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn only_collision_prone_digests_are_weak() {
        for digest in [ffi::NID_md4, ffi::NID_md5, ffi::NID_md5_sha1, ffi::NID_sha1] {
            assert!(!digest_is_strong(digest));
        }
        for digest in [ffi::NID_undef, ffi::NID_sha256, ffi::NID_sha512] {
            assert!(digest_is_strong(digest));
        }
    }
}
