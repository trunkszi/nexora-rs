//! Independently issued AWS-LC fixtures for trust, identity and strength checks.
#![allow(dead_code)]
use std::{
    ffi::{CStr, CString},
    ptr::{self, NonNull},
};

use aws_lc_sys as ffi;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use nexora_proto::{ProtoError, Result};

pub struct Identity {
    pub der: Vec<u8>,
    pub key: Vec<u8>,
}
struct X509(NonNull<ffi::X509>);
impl Drop for X509 {
    fn drop(&mut self) {
        // SAFETY: this guard owns the certificate reference.
        unsafe { ffi::X509_free(self.0.as_ptr()) };
    }
}
struct Key(NonNull<ffi::EVP_PKEY>);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: this guard owns the key reference.
        unsafe { ffi::EVP_PKEY_free(self.0.as_ptr()) };
    }
}
fn error() -> ProtoError {
    ProtoError::Tls(String::from("certificate fixture failed"))
}
fn x509(der: &[u8]) -> Result<X509> {
    let mut cursor = der.as_ptr();
    // SAFETY: the complete DER slice is readable and cursor is writable.
    NonNull::new(unsafe { ffi::d2i_X509(ptr::null_mut(), &mut cursor, der.len() as _) })
        .map(X509)
        .ok_or_else(error)
}
fn key(der: &[u8]) -> Result<Key> {
    let mut cursor = der.as_ptr();
    // SAFETY: the complete DER slice is readable and cursor is writable.
    NonNull::new(unsafe { ffi::d2i_AutoPrivateKey(ptr::null_mut(), &mut cursor, der.len() as _) })
        .map(Key)
        .ok_or_else(error)
}
fn extension(cert: &X509, nid: i32, value: &CStr) -> Result<()> {
    // SAFETY: the value is NUL-terminated and X509 is exclusively configured here.
    unsafe {
        let ext = ffi::X509V3_EXT_nconf_nid(ptr::null_mut(), ptr::null_mut(), nid, value.as_ptr());
        if ext.is_null() {
            return Err(error());
        }
        let result = ffi::X509_add_ext(cert.0.as_ptr(), ext, -1);
        ffi::X509_EXTENSION_free(ext);
        if result != 1 {
            return Err(error());
        }
    }
    Ok(())
}
impl Identity {
    pub fn pkcs8_key(&self) -> Result<Vec<u8>> {
        let key = key(&self.key)?;
        // SAFETY: key is live and each allocated PKCS8 reference is released once.
        unsafe {
            let info = ffi::EVP_PKEY2PKCS8(key.0.as_ptr());
            if info.is_null() {
                return Err(error());
            }
            let size = ffi::i2d_PKCS8_PRIV_KEY_INFO(info, ptr::null_mut());
            if size <= 0 {
                ffi::PKCS8_PRIV_KEY_INFO_free(info);
                return Err(error());
            }
            let mut bytes = vec![0; size as usize];
            let count = ffi::i2d_PKCS8_PRIV_KEY_INFO(info, &mut bytes.as_mut_ptr());
            ffi::PKCS8_PRIV_KEY_INFO_free(info);
            if count != size {
                return Err(error());
            }
            Ok(bytes)
        }
    }
    pub fn remove_san(&mut self) -> Result<()> {
        let certificate = x509(&self.der)?;
        let private = key(&self.key)?;
        // SAFETY: the certificate is exclusively owned; its deleted extension is
        // detached before freeing, and the new signature uses the matching key.
        unsafe {
            let p = certificate.0.as_ptr();
            let index = ffi::X509_get_ext_by_NID(p, ffi::NID_subject_alt_name, -1);
            if index < 0 {
                return Err(error());
            }
            ffi::X509_EXTENSION_free(ffi::X509_delete_ext(p, index));
            if ffi::X509_sign(p, private.0.as_ptr(), ffi::EVP_sha256()) <= 0 {
                return Err(error());
            }
            let size = ffi::i2d_X509(p, ptr::null_mut());
            if size <= 0 {
                return Err(error());
            }
            let mut bytes = vec![0; size as usize];
            if ffi::i2d_X509(p, &mut bytes.as_mut_ptr()) != size {
                return Err(error());
            }
            self.der = bytes;
            Ok(())
        }
    }

    pub fn pem(&self) -> String {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(&self.der)
        )
    }
    pub fn issue(host: &str, issuer: Option<&Self>, ca: bool, usage: &CStr) -> Result<Self> {
        Recipe {
            issuer,
            ca,
            usage,
            ..Recipe::leaf(host)
        }
        .issue()
    }
    /// Rewrites the `sha1WithRSAEncryption` identifiers to `md5WithRSAEncryption`.
    /// AWS-LC refuses to create MD5 signatures, so the signature value is stale;
    /// only a directly pinned certificate reaches policy evaluation with it.
    pub fn relabel_sha1_as_md5(&mut self) {
        let sha1 = [
            0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00,
        ];
        for start in 0..self.der.len().saturating_sub(sha1.len()) {
            if self.der[start..].starts_with(&sha1) {
                self.der[start + 8] = 0x04;
            }
        }
    }
}

/// Subject key algorithm of an issued certificate.
#[derive(Clone, Copy)]
pub enum KeyKind {
    P256,
    Rsa(i32),
    Dsa(u32),
}
/// Digest and padding applied by the issuing key.
#[derive(Clone, Copy)]
pub enum Signature {
    Sha256,
    Sha1,
    PssSha1,
}
/// Inputs for one certificate; the subject signs itself without an issuer.
pub struct Recipe<'a> {
    pub host: &'a str,
    pub issuer: Option<&'a Identity>,
    pub ca: bool,
    pub usage: &'a CStr,
    pub san: Option<&'a CStr>,
    pub constraints: Option<&'a CStr>,
    pub reuse_key: Option<&'a Identity>,
    pub key: KeyKind,
    pub signature: Signature,
}
impl<'a> Recipe<'a> {
    pub fn leaf(host: &'a str) -> Self {
        Self {
            host,
            issuer: None,
            ca: false,
            usage: c"serverAuth",
            san: None,
            constraints: None,
            reuse_key: None,
            key: KeyKind::P256,
            signature: Signature::Sha256,
        }
    }
    pub fn authority(host: &'a str) -> Self {
        Self {
            ca: true,
            ..Self::leaf(host)
        }
    }
    pub fn issue(self) -> Result<Identity> {
        let host = CString::new(self.host).map_err(|_| error())?;
        let private = match self.reuse_key {
            Some(identity) => key(&identity.key)?,
            None => generate(self.key)?,
        };
        // SAFETY: every native reference is guarded, all configuration is exclusive,
        // and serialization buffers are sized using the corresponding i2d function.
        unsafe {
            let cert = X509(NonNull::new(ffi::X509_new()).ok_or_else(error)?);
            let p = cert.0.as_ptr();
            if ffi::X509_set_version(p, 2) != 1
                || ffi::ASN1_INTEGER_set(ffi::X509_get_serialNumber(p), 42) != 1
                || ffi::X509_gmtime_adj(ffi::X509_getm_notBefore(p), -60).is_null()
                || ffi::X509_gmtime_adj(ffi::X509_getm_notAfter(p), 86_400).is_null()
                || ffi::X509_set_pubkey(p, private.0.as_ptr()) != 1
            {
                return Err(error());
            }
            let subject = ffi::X509_get_subject_name(p);
            if ffi::X509_NAME_add_entry_by_txt(
                subject,
                c"CN".as_ptr(),
                ffi::MBSTRING_ASC as _,
                host.as_ptr().cast(),
                -1,
                -1,
                0,
            ) != 1
            {
                return Err(error());
            }
            let authority = self.issuer.map(|issuer| x509(&issuer.der)).transpose()?;
            let signing_key = self.issuer.map(|issuer| key(&issuer.key)).transpose()?;
            let name = authority
                .as_ref()
                .map_or(subject, |c| ffi::X509_get_subject_name(c.0.as_ptr()));
            if ffi::X509_set_issuer_name(p, name) != 1 {
                return Err(error());
            }
            extension(
                &cert,
                ffi::NID_basic_constraints,
                if self.ca {
                    c"critical,CA:TRUE"
                } else {
                    c"critical,CA:FALSE"
                },
            )?;
            extension(
                &cert,
                ffi::NID_key_usage,
                if self.ca {
                    c"critical,keyCertSign,cRLSign,digitalSignature"
                } else {
                    c"critical,digitalSignature"
                },
            )?;
            if let Some(constraints) = self.constraints {
                extension(&cert, ffi::NID_name_constraints, constraints)?;
            }
            if !self.ca {
                extension(&cert, ffi::NID_ext_key_usage, self.usage)?;
                let own =
                    CString::new(format!("DNS:{}", host.to_string_lossy())).map_err(|_| error())?;
                extension(
                    &cert,
                    ffi::NID_subject_alt_name,
                    self.san.unwrap_or(own.as_c_str()),
                )?;
            }
            sign(
                &cert,
                signing_key.as_ref().unwrap_or(&private),
                self.signature,
            )?;
            let size = ffi::i2d_X509(p, ptr::null_mut());
            let key_size = ffi::i2d_PrivateKey(private.0.as_ptr(), ptr::null_mut());
            if size <= 0 || key_size <= 0 {
                return Err(error());
            }
            let mut der = vec![0; size as usize];
            let mut key = vec![0; key_size as usize];
            if ffi::i2d_X509(p, &mut der.as_mut_ptr()) != size
                || ffi::i2d_PrivateKey(private.0.as_ptr(), &mut key.as_mut_ptr()) != key_size
            {
                return Err(error());
            }
            Ok(Identity { der, key })
        }
    }
}
fn generate(kind: KeyKind) -> Result<Key> {
    // SAFETY: each algorithm key is released once after EVP_PKEY retains its own
    // reference; every pointer is checked before it is configured.
    unsafe {
        let key = Key(NonNull::new(ffi::EVP_PKEY_new()).ok_or_else(error)?);
        let ready = match kind {
            KeyKind::P256 => {
                let ec = ffi::EC_KEY_new_by_curve_name(ffi::NID_X9_62_prime256v1);
                let ready = !ec.is_null()
                    && ffi::EC_KEY_generate_key(ec) == 1
                    && ffi::EVP_PKEY_set1_EC_KEY(key.0.as_ptr(), ec) == 1;
                ffi::EC_KEY_free(ec);
                ready
            }
            KeyKind::Rsa(bits) => {
                let rsa = ffi::RSA_new();
                let exponent = ffi::BN_new();
                let ready = !rsa.is_null()
                    && !exponent.is_null()
                    && ffi::BN_set_word(exponent, 65_537) == 1
                    && ffi::RSA_generate_key_ex(rsa, bits, exponent, ptr::null_mut()) == 1
                    && ffi::EVP_PKEY_set1_RSA(key.0.as_ptr(), rsa) == 1;
                ffi::BN_free(exponent);
                ffi::RSA_free(rsa);
                ready
            }
            KeyKind::Dsa(bits) => {
                let dsa = ffi::DSA_new();
                let ready = !dsa.is_null()
                    && ffi::DSA_generate_parameters_ex(
                        dsa,
                        bits,
                        ptr::null(),
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    ) == 1
                    && ffi::DSA_generate_key(dsa) == 1
                    && ffi::EVP_PKEY_set1_DSA(key.0.as_ptr(), dsa) == 1;
                ffi::DSA_free(dsa);
                ready
            }
        };
        if ready { Ok(key) } else { Err(error()) }
    }
}
fn sign(cert: &X509, signer: &Key, signature: Signature) -> Result<()> {
    // SAFETY: the certificate and key are live and exclusively used; the signing
    // context is released once, after X509_sign_ctx finishes.
    let size = unsafe {
        let (p, signer) = (cert.0.as_ptr(), signer.0.as_ptr());
        match signature {
            Signature::Sha256 => ffi::X509_sign(p, signer, ffi::EVP_sha256()),
            Signature::Sha1 => ffi::X509_sign(p, signer, ffi::EVP_sha1()),
            Signature::PssSha1 => {
                let context = ffi::EVP_MD_CTX_new();
                let mut options = ptr::null_mut();
                let ready = !context.is_null()
                    && ffi::EVP_DigestSignInit(
                        context,
                        &mut options,
                        ffi::EVP_sha1(),
                        ptr::null_mut(),
                        signer,
                    ) == 1
                    && ffi::EVP_PKEY_CTX_set_rsa_padding(options, ffi::RSA_PKCS1_PSS_PADDING) == 1
                    && ffi::EVP_PKEY_CTX_set_rsa_pss_saltlen(options, -1) == 1;
                let size = if ready {
                    ffi::X509_sign_ctx(p, context)
                } else {
                    0
                };
                ffi::EVP_MD_CTX_free(context);
                size
            }
        }
    };
    if size > 0 { Ok(()) } else { Err(error()) }
}
