//! AWS-LC objects for the checks that the TLS API of the library does not offer.

use std::{
    ffi::{CString, c_long},
    net::IpAddr,
    ptr::{self, NonNull},
};

use aws_lc_sys as ffi;
use base64::{Engine, engine::general_purpose::STANDARD};

use super::{
    library_policy::verify_chain,
    records::{Outcome, failed},
};

/// One owned reference to an AWS-LC object.
pub(super) struct Owned<T> {
    raw: NonNull<T>,
    free: unsafe extern "C" fn(*mut T),
}

impl<T> Owned<T> {
    /// # Safety
    /// `raw` must be null or carry one reference that `free` releases.
    pub(super) unsafe fn new(
        raw: *mut T,
        free: unsafe extern "C" fn(*mut T),
        what: &str,
    ) -> Outcome<Self> {
        match NonNull::new(raw) {
            Some(raw) => Ok(Self { raw, free }),
            None => Err(failed(format!("AWS-LC returned no {what}"))),
        }
    }

    pub(super) fn get(&self) -> *mut T {
        self.raw.as_ptr()
    }
}

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        // SAFETY: new() received the only reference, which ends here.
        unsafe { (self.free)(self.raw.as_ptr()) };
    }
}

pub(super) fn require(status: i32, what: &str) -> Outcome<()> {
    if status == 1 {
        return Ok(());
    }
    Err(failed(format!("AWS-LC refused the {what}")))
}

/// Decodes every PEM block whose label ends with `label`, such as CERTIFICATE or PRIVATE KEY.
pub(super) fn pem_blocks(text: &str, label: &str) -> Outcome<Vec<Vec<u8>>> {
    let mut blocks = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if line.starts_with("-----BEGIN ") {
            body = line.ends_with(&format!("{label}-----")).then(String::new);
        } else if line.starts_with("-----END ") {
            if let Some(body) = body.take() {
                blocks.push(
                    STANDARD
                        .decode(body)
                        .map_err(|error| failed(format!("invalid PEM block: {error}")))?,
                );
            }
        } else if let Some(body) = &mut body {
            body.push_str(line);
        }
    }
    if blocks.is_empty() {
        return Err(failed(format!("the PEM text contains no {label}")));
    }
    Ok(blocks)
}

pub(super) fn certificate(der: &[u8]) -> Outcome<Owned<ffi::X509>> {
    let length = c_long::try_from(der.len()).map_err(|_| failed("the certificate is too large"))?;
    let mut cursor = der.as_ptr();
    // SAFETY: the decoder reads at most length bytes of the live slice and only moves the cursor.
    let parsed = unsafe {
        Owned::new(
            ffi::d2i_X509(ptr::null_mut(), &mut cursor, length),
            ffi::X509_free,
            "certificate",
        )
    }?;
    if cursor != der.as_ptr_range().end {
        return Err(failed("bytes follow the certificate"));
    }
    Ok(parsed)
}

/// A client context with the trust policy and the verifier that the library installs.
pub(super) fn client_context(roots: &[Vec<u8>]) -> Outcome<Owned<ffi::SSL_CTX>> {
    let version = ffi::TLS1_3_VERSION as u16;
    // SAFETY: the context is live and exclusive until this function returns. The store belongs to
    // it and retains its own reference to every anchor.
    unsafe {
        let context = Owned::new(
            ffi::SSL_CTX_new(ffi::TLS_method()),
            ffi::SSL_CTX_free,
            "TLS context",
        )?;
        let raw = context.get();
        require(
            ffi::SSL_CTX_set_min_proto_version(raw, version),
            "lowest version",
        )?;
        require(
            ffi::SSL_CTX_set_max_proto_version(raw, version),
            "highest version",
        )?;
        let store = ffi::SSL_CTX_get_cert_store(raw);
        require(
            ffi::X509_STORE_set_flags(store, ffi::X509_V_FLAG_PARTIAL_CHAIN as _),
            "trust policy",
        )?;
        for root in roots {
            let root = certificate(root)?;
            require(ffi::X509_STORE_add_cert(store, root.get()), "trust anchor")?;
        }
        ffi::SSL_CTX_set_verify(raw, ffi::SSL_VERIFY_PEER, None);
        ffi::SSL_CTX_set_cert_verify_callback(raw, Some(verify_chain), ptr::null_mut());
        Ok(context)
    }
}

/// A server name in the form that the library passes to AWS-LC: without the dot of the root label.
pub(super) struct ServerName {
    pub(super) text: CString,
    pub(super) is_ip: bool,
}

impl ServerName {
    pub(super) fn new(name: &str) -> Outcome<Self> {
        let is_ip = name.parse::<IpAddr>().is_ok();
        let host = name.strip_suffix('.').filter(|_| !is_ip).unwrap_or(name);
        let text = CString::new(host).map_err(|_| failed("the server name contains NUL"))?;
        Ok(Self { text, is_ip })
    }

    /// Makes the name the expected identity of the peer, with the host flags of the library.
    ///
    /// # Safety
    /// `ssl` must be live and not used by anything else.
    pub(super) unsafe fn expect_on(&self, ssl: *mut ffi::SSL) -> Outcome<()> {
        // SAFETY: the session owns its parameters, and AWS-LC copies the name.
        let status = unsafe {
            let parameters = ffi::SSL_get0_param(ssl);
            ffi::X509_VERIFY_PARAM_set_hostflags(
                parameters,
                (ffi::X509_CHECK_FLAG_NEVER_CHECK_SUBJECT
                    | ffi::X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS) as _,
            );
            if self.is_ip {
                ffi::X509_VERIFY_PARAM_set1_ip_asc(parameters, self.text.as_ptr())
            } else {
                ffi::X509_VERIFY_PARAM_set1_host(parameters, self.text.as_ptr(), 0)
            }
        };
        require(status, "expected identity")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_blocks_select_their_label() -> Outcome<()> {
        let text = "-----BEGIN EC PRIVATE KEY-----\nAQI=\n-----END EC PRIVATE \
                    KEY-----\n-----BEGIN CERTIFICATE-----\nAw\nQF\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_blocks(text, "PRIVATE KEY")?, [[1, 2]]);
        assert_eq!(pem_blocks(text, "CERTIFICATE")?, [[3, 4, 5]]);
        assert!(pem_blocks("", "CERTIFICATE").is_err());
        assert!(pem_blocks(&text.replace("Aw", "A"), "CERTIFICATE").is_err());
        Ok(())
    }
}
