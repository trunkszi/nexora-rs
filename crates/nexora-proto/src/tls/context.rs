//! Immutable TLS contexts and their retained callback policy.
use std::{
    ffi::{CStr, CString},
    ptr::{self, NonNull},
};

use aws_lc_sys as ffi;

use super::{
    Result,
    certificate::{Bio, Certificate, PrivateKey},
    policy::verify_chain,
};

#[uarch::cold_sink]
pub(super) fn error(reason: &str) -> super::ProtoError {
    let mut text: [std::ffi::c_char; 256] = [0; 256];
    // SAFETY: the error queue is thread-local and text has the supplied capacity.
    let detail = unsafe {
        let code = ffi::ERR_get_error();
        ffi::ERR_error_string_n(code, text.as_mut_ptr(), text.len());
        CStr::from_ptr(text.as_ptr()).to_string_lossy().into_owned()
    };
    super::ProtoError::Tls(format!("{reason}: {detail}"))
}

#[derive(Debug, Clone)]
pub(super) enum Roots {
    Native,
    Der(std::sync::Arc<Vec<Vec<u8>>>),
    Empty,
}

#[derive(Debug)]
struct AlpnPolicy {
    protocols: Vec<Vec<u8>>,
}
impl AlpnPolicy {
    /// Allocates a policy whose address and provenance survive owner moves.
    fn allocate(protocols: Vec<Vec<u8>>) -> NonNull<Self> {
        NonNull::from(Box::leak(Box::new(Self { protocols })))
    }
    /// # Safety
    /// `policy` must come from [`Self::allocate`], be released once and have no
    /// remaining callback registration or borrow.
    unsafe fn release(policy: NonNull<Self>) {
        // SAFETY: the caller transfers the sole remaining use of the allocation.
        drop(unsafe { Box::from_raw(policy.as_ptr()) });
    }
}

#[derive(Debug)]
pub(super) struct Context {
    pub(super) raw: NonNull<ffi::SSL_CTX>,
    /// Raw because AWS-LC retains this address: moving a `Box` would assert
    /// unique access and invalidate the pointer registered with the callback.
    alpn: NonNull<AlpnPolicy>,
}
// SAFETY: contexts are published only after configuration and never mutated again.
// AWS-LC permits SSL_new concurrently on a shared immutable SSL_CTX.
unsafe impl Send for Context {}
// SAFETY: callback policy is immutable; per-session state belongs to its SSL.
unsafe impl Sync for Context {}
impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns the context reference and the policy. Sessions
        // retain this wrapper until after SSL_free, so releasing the context here
        // ends the last callback registration before its policy is freed.
        unsafe {
            ffi::SSL_CTX_free(self.raw.as_ptr());
            AlpnPolicy::release(self.alpn);
        }
    }
}
impl Context {
    pub(super) fn new(alpn: Vec<Vec<u8>>) -> Result<Self> {
        // SAFETY: TLS_method is static; the returned context is exclusively owned here.
        unsafe {
            let raw = NonNull::new(ffi::SSL_CTX_new(ffi::TLS_method()))
                .ok_or_else(|| error("allocate TLS context"))?;
            let context = Self {
                raw,
                alpn: AlpnPolicy::allocate(alpn),
            };
            let p = raw.as_ptr();
            if ffi::SSL_CTX_set_min_proto_version(p, ffi::TLS1_3_VERSION as u16) != 1
                || ffi::SSL_CTX_set_max_proto_version(p, ffi::TLS1_3_VERSION as u16) != 1
            {
                return Err(error("set TLS 1.3 bounds"));
            }
            ffi::SSL_CTX_set_session_cache_mode(p, ffi::SSL_SESS_CACHE_OFF as _);
            ffi::SSL_CTX_set_options(p, ffi::SSL_OP_NO_TICKET as u32);
            if ffi::SSL_CTX_set_num_tickets(p, 0) != 1 {
                return Err(error("disable session tickets"));
            }
            ffi::SSL_CTX_set_mode(
                p,
                (ffi::SSL_MODE_ENABLE_PARTIAL_WRITE | ffi::SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER)
                    as _,
            );
            Ok(context)
        }
    }
    pub(super) fn client(roots: &Roots, insecure: bool) -> Result<Self> {
        let mut context = Self::new(Vec::new())?;
        context.trust(roots)?;
        context.verify(insecure);
        Ok(context)
    }
    pub(super) fn copy_client(source: &Self, insecure: bool) -> Result<Self> {
        let mut context = Self::new(Vec::new())?;
        // SAFETY: the immutable source store stays live and up_ref creates the
        // reference transferred to the new context, preserving its trust snapshot.
        unsafe {
            let store = source.cert_store()?;
            if ffi::X509_STORE_up_ref(store.as_ptr()) != 1 {
                return Err(error("retain client trust store"));
            }
            ffi::SSL_CTX_set_cert_store(context.raw.as_ptr(), store.as_ptr());
        }
        context.verify(insecure);
        Ok(context)
    }
    fn cert_store(&self) -> Result<NonNull<ffi::X509_STORE>> {
        // SAFETY: the context is live and keeps ownership of the returned store.
        NonNull::new(unsafe { ffi::SSL_CTX_get_cert_store(self.raw.as_ptr()) })
            .ok_or_else(|| error("access trust store"))
    }
    /// Reports whether a server must negotiate one of its configured protocols.
    pub(super) fn requires_alpn(&self) -> bool {
        // SAFETY: the owned policy is live and never mutated after allocation.
        !unsafe { self.alpn.as_ref() }.protocols.is_empty()
    }
    fn require_peer(&mut self, mode: i32) {
        // SAFETY: the context is exclusively configured before publication and the
        // verification callback takes no argument.
        unsafe {
            ffi::SSL_CTX_set_verify(self.raw.as_ptr(), mode, None);
            ffi::SSL_CTX_set_cert_verify_callback(
                self.raw.as_ptr(),
                Some(verify_chain),
                ptr::null_mut(),
            );
        }
    }
    fn verify(&mut self, insecure: bool) {
        if !insecure {
            return self.require_peer(ffi::SSL_VERIFY_PEER);
        }
        // SAFETY: the context is exclusively configured before publication.
        unsafe {
            ffi::SSL_CTX_set_custom_verify(
                self.raw.as_ptr(),
                ffi::SSL_VERIFY_PEER,
                Some(accept_certificate),
            );
        }
    }

    pub(super) fn trust(&mut self, roots: &Roots) -> Result<()> {
        // SAFETY: configuration has exclusive access to this context and its store.
        unsafe {
            let p = self.raw.as_ptr();
            let store = self.cert_store()?.as_ptr();
            if ffi::X509_STORE_set_flags(store, ffi::X509_V_FLAG_PARTIAL_CHAIN as _) != 1 {
                return Err(error("set trust anchor policy"));
            }
            match roots {
                Roots::Native => {
                    let mut loaded = ffi::SSL_CTX_set_default_verify_paths(p) == 1;
                    for path in [
                        "/etc/ssl/certs/ca-certificates.crt",
                        "/etc/pki/tls/certs/ca-bundle.crt",
                    ] {
                        if std::path::Path::new(path).is_file() {
                            let path = CString::new(path).map_err(|_| error("invalid CA path"))?;
                            loaded |=
                                ffi::SSL_CTX_load_verify_locations(p, path.as_ptr(), ptr::null())
                                    == 1;
                        }
                    }
                    if !loaded {
                        return Err(error("load host trust roots"));
                    }
                }
                Roots::Der(certificates) => {
                    for der in certificates.iter() {
                        let certificate = Certificate::der(der)?;
                        if ffi::X509_STORE_add_cert(store, certificate.0.as_ptr()) != 1 {
                            return Err(error("add trust anchor"));
                        }
                    }
                }
                Roots::Empty => {}
            }
            ffi::ERR_clear_error();
        }
        Ok(())
    }
    pub(super) fn identity(&mut self, chain: &[Vec<u8>], key: &[u8]) -> Result<()> {
        let (leaf, chain) = chain
            .split_first()
            .ok_or_else(|| error("empty certificate chain"))?;
        let leaf = Certificate::der(leaf)?;
        let key = PrivateKey::der(key)?;
        // SAFETY: leaf and key stay live; successful calls retain references. Extra
        // chain references transfer only after SSL_CTX_add_extra_chain_cert succeeds.
        unsafe {
            let p = self.raw.as_ptr();
            if ffi::SSL_CTX_use_certificate(p, leaf.0.as_ptr()) != 1
                || ffi::SSL_CTX_use_PrivateKey(p, key.0.as_ptr()) != 1
                || ffi::SSL_CTX_check_private_key(p) != 1
            {
                return Err(error("invalid TLS identity"));
            }
            for der in chain {
                let cert = Certificate::der(der)?;
                if ffi::SSL_CTX_add_extra_chain_cert(p, cert.0.as_ptr()) != 1 {
                    return Err(error("add identity chain"));
                }
                std::mem::forget(cert);
            }
        }
        Ok(())
    }
    pub(super) fn server(&mut self, roots: Option<&Roots>) -> Result<()> {
        if let Some(roots) = roots {
            self.trust(roots)?;
            self.require_peer(ffi::SSL_VERIFY_PEER | ffi::SSL_VERIFY_FAIL_IF_NO_PEER_CERT);
        }
        // SAFETY: the policy keeps its address and provenance when this owner moves.
        // Sessions retain the Context Arc until after SSL_free, so it outlives SSL.
        unsafe {
            ffi::SSL_CTX_set_alpn_select_cb(
                self.raw.as_ptr(),
                Some(select_alpn),
                self.alpn.as_ptr().cast(),
            );
        }
        Ok(())
    }
}

unsafe extern "C" fn accept_certificate(_: *mut ffi::SSL, _: *mut u8) -> ffi::ssl_verify_result_t {
    // Only the X.509 verdict is bypassed; AWS-LC still verifies CertificateVerify.
    ffi::ssl_verify_result_t_ssl_verify_ok
}
unsafe extern "C" fn select_alpn(
    _: *mut ffi::SSL,
    out: *mut *const u8,
    out_len: *mut u8,
    input: *const u8,
    input_len: u32,
    argument: *mut std::ffi::c_void,
) -> i32 {
    if argument.is_null() || out.is_null() || out_len.is_null() {
        return ffi::SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    // SAFETY: the pointers are non-null here or checked below. AWS-LC supplies a live
    // offered list and writable outputs, and Context owns the immutable policy for
    // the lifetime of every associated SSL.
    unsafe {
        let preferences = &(*argument.cast::<AlpnPolicy>()).protocols;
        if preferences.is_empty() {
            return ffi::SSL_TLSEXT_ERR_NOACK;
        }
        if input.is_null() || input_len == 0 {
            return ffi::SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        let offered = std::slice::from_raw_parts(input, input_len as usize);
        for preference in preferences {
            let mut offset = 0;
            while let Some(&len) = offered.get(offset) {
                offset += 1;
                let Some(protocol) = offered.get(offset..offset + usize::from(len)) else {
                    return ffi::SSL_TLSEXT_ERR_ALERT_FATAL;
                };
                if protocol == preference {
                    *out = protocol.as_ptr();
                    *out_len = len;
                    return ffi::SSL_TLSEXT_ERR_OK;
                }
                offset += usize::from(len);
            }
        }
        ffi::SSL_TLSEXT_ERR_ALERT_FATAL
    }
}

pub(super) fn pem_roots(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut rest = bytes.trim_ascii();
    let mut roots = Vec::new();
    while !rest.is_empty() {
        let end = b"-----END CERTIFICATE-----";
        if !rest.starts_with(b"-----BEGIN CERTIFICATE-----") {
            return Err(error("malformed PEM bundle"));
        }
        let stop = rest
            .windows(end.len())
            .position(|part| part == end)
            .ok_or_else(|| error("unterminated PEM certificate"))?
            + end.len();
        let bio = Bio::borrowed(&rest[..stop])?;
        // SAFETY: BIO borrows the complete PEM block until parsing finishes.
        let cert = unsafe {
            ffi::PEM_read_bio_X509_AUX(bio.0.as_ptr(), ptr::null_mut(), None, ptr::null_mut())
        };
        let cert = Certificate(NonNull::new(cert).ok_or_else(|| error("invalid PEM certificate"))?);
        roots.push(cert.to_der()?);
        rest = rest[stop..].trim_ascii();
    }
    if roots.is_empty() {
        return Err(error("PEM bundle contains no certificates"));
    }
    Ok(roots)
}

// These cases avoid AWS-LC calls so Miri can check the callback's pointer use.
#[cfg(test)]
mod tests {
    use std::{ffi::c_void, rc::Rc};

    use super::*;

    struct Owner(NonNull<AlpnPolicy>);
    impl Drop for Owner {
        fn drop(&mut self) {
            // SAFETY: the test finishes every callback before dropping the owner.
            unsafe { AlpnPolicy::release(self.0) };
        }
    }
    #[inline(never)]
    fn publish(owner: Owner) -> Rc<Owner> {
        Rc::new(owner)
    }
    fn select(offered: &[u8], argument: *mut c_void) -> (i32, Option<Vec<u8>>) {
        let (mut out, mut len) = (ptr::null(), 0);
        // SAFETY: the offered list and outputs are live, and argument is null or
        // the registered policy.
        unsafe {
            let verdict = select_alpn(
                ptr::null_mut(),
                &mut out,
                &mut len,
                offered.as_ptr(),
                offered.len() as u32,
                argument,
            );
            let chosen = (!out.is_null())
                .then(|| std::slice::from_raw_parts(out, usize::from(len)).to_vec());
            (verdict, chosen)
        }
    }

    #[test]
    fn registered_policy_survives_owner_moves() {
        let owner = Owner(AlpnPolicy::allocate(vec![
            b"h2".to_vec(),
            b"http/1.1".to_vec(),
        ]));
        let argument = owner.0.as_ptr().cast();
        let shared = publish(owner);
        let retained = Rc::clone(&shared);
        drop(shared);
        assert_eq!(
            select(b"\x08http/1.1\x02h2", argument),
            (ffi::SSL_TLSEXT_ERR_OK, Some(b"h2".to_vec()))
        );
        assert_eq!(
            select(b"\x08http/1.1", argument),
            (ffi::SSL_TLSEXT_ERR_OK, Some(b"http/1.1".to_vec()))
        );
        for unmatched in [b"\x02h3".as_slice(), b"\x08h2", b""] {
            assert_eq!(
                select(unmatched, argument),
                (ffi::SSL_TLSEXT_ERR_ALERT_FATAL, None)
            );
        }
        drop(retained);
    }

    #[test]
    fn null_callback_arguments_are_fatal() {
        let owner = Owner(AlpnPolicy::allocate(vec![b"h2".to_vec()]));
        let policy: *mut c_void = owner.0.as_ptr().cast();
        let offered = b"\x02h2";
        let (mut chosen, mut chosen_len) = (ptr::null(), 0);
        let (out, out_len): (*mut *const u8, *mut u8) = (&mut chosen, &mut chosen_len);
        for (out, out_len, input, argument) in [
            (ptr::null_mut(), out_len, offered.as_ptr(), policy),
            (out, ptr::null_mut(), offered.as_ptr(), policy),
            (out, out_len, ptr::null(), policy),
            (out, out_len, offered.as_ptr(), ptr::null_mut()),
        ] {
            // SAFETY: every non-null pointer is live and valid for its use.
            let verdict = unsafe { select_alpn(ptr::null_mut(), out, out_len, input, 3, argument) };
            assert_eq!(verdict, ffi::SSL_TLSEXT_ERR_ALERT_FATAL);
        }
        assert!(chosen.is_null());
    }

    #[test]
    fn empty_policy_declines_without_reading_the_offer() {
        let owner = Owner(AlpnPolicy::allocate(Vec::new()));
        assert_eq!(
            select(b"", owner.0.as_ptr().cast()),
            (ffi::SSL_TLSEXT_ERR_NOACK, None)
        );
    }
}
