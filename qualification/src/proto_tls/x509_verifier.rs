//! Validates certificate chains with the policy that the TLS client of the library installs.
//!
//! Each line of the input is one chain: ID TIME DEPTH NAME LEAF ROOTS INTERMEDIATES. The
//! certificates are PEM text in hexadecimal digits, and "-" stands for an absent value. An absent
//! time means now, and an absent depth means the limit of the library.

use std::{ffi::CStr, ptr};

use aws_lc_sys as ffi;
use nexora_proto::{AlpnProtocol, TlsClientConfig, TlsSession};

use super::{
    aws_lc::{Owned, ServerName, certificate, client_context, pem_blocks, require},
    library_policy::verify_chain,
    records::{Outcome, failed, from_hex, usage},
};

struct Chain<'a> {
    time: Option<i64>,
    depth: Option<i32>,
    name: Option<&'a str>,
    leaf: String,
    roots: String,
    intermediates: Option<String>,
}

fn optional(word: &str) -> Option<&str> {
    (word != "-").then_some(word)
}

fn number<T: std::str::FromStr>(word: &str) -> Outcome<Option<T>> {
    optional(word)
        .map(|word| word.parse().map_err(|_| usage("invalid number")))
        .transpose()
}

fn pem(word: &str) -> Outcome<String> {
    String::from_utf8(from_hex(word)?).map_err(|_| usage("a certificate is not PEM text"))
}

impl<'a> Chain<'a> {
    fn parse(words: &[&'a str]) -> Outcome<Self> {
        let &[time, depth, name, leaf, roots, intermediates] = words else {
            return Err(usage("a chain needs seven words"));
        };
        Ok(Self {
            time: number(time)?,
            depth: number(depth)?,
            name: optional(name),
            leaf: pem(leaf)?,
            roots: pem(roots)?,
            intermediates: optional(intermediates).map(pem).transpose()?,
        })
    }

    /// The certificates in the order of a TLS handshake: the peer sends its own certificate first.
    fn sent_certificates(&self) -> Outcome<Vec<Owned<ffi::X509>>> {
        let mut blocks = pem_blocks(&self.leaf, "CERTIFICATE")?;
        if blocks.len() != 1 {
            return Err(failed("the leaf is not one certificate"));
        }
        if let Some(intermediates) = &self.intermediates {
            blocks.extend(pem_blocks(intermediates, "CERTIFICATE")?);
        }
        blocks.iter().map(|der| certificate(der)).collect()
    }

    /// Returns "ok" or the reason of the rejection. An error means that the check itself failed.
    fn verdict(&self) -> Outcome<String> {
        // The library itself judges the trust anchors and the name.
        let alpn = [AlpnProtocol::Http11];
        let Ok(config) = TlsClientConfig::with_pem_root_certificates(self.roots.as_bytes(), &alpn)
        else {
            return Ok("unusable trust anchor".into());
        };
        if let Some(name) = self.name
            && TlsSession::new_client(&config, name).is_err()
        {
            return Ok("invalid peer name".into());
        }
        let Ok(sent) = self.sent_certificates() else {
            return Ok("unparsable certificate".into());
        };
        let name = self.name.map(ServerName::new).transpose()?;
        let context = client_context(&pem_blocks(&self.roots, "CERTIFICATE")?)?;
        verify(&context, &sent, name.as_ref(), self.time, self.depth)
    }
}

/// Prepares the store context as AWS-LC does for a TLS client, and calls the policy of the library.
fn verify(
    context: &Owned<ffi::SSL_CTX>,
    sent: &[Owned<ffi::X509>],
    name: Option<&ServerName>,
    time: Option<i64>,
    depth: Option<i32>,
) -> Outcome<String> {
    let leaf = sent.first().ok_or_else(|| failed("no certificate"))?;
    // SAFETY: every object is live until the end of this function. The stack only borrows the
    // certificates, and the store context is dropped before everything that it borrows.
    unsafe {
        let ssl = Owned::new(ffi::SSL_new(context.get()), ffi::SSL_free, "TLS session")?;
        ffi::SSL_set_connect_state(ssl.get());
        if let Some(name) = name {
            name.expect_on(ssl.get())?;
        }
        let stack = Owned::new(ffi::OPENSSL_sk_new_null(), ffi::OPENSSL_sk_free, "stack")?;
        for certificate in sent {
            if ffi::OPENSSL_sk_push(stack.get(), certificate.get().cast()) == 0 {
                return Err(failed("AWS-LC could not extend the stack"));
            }
        }
        let store = Owned::new(
            ffi::X509_STORE_CTX_new(),
            ffi::X509_STORE_CTX_free,
            "store context",
        )?;
        let anchors = ffi::SSL_CTX_get_cert_store(context.get());
        require(
            ffi::X509_STORE_CTX_init(store.get(), anchors, leaf.get(), stack.get().cast()),
            "chain",
        )?;
        require(
            ffi::X509_STORE_CTX_set_default(store.get(), c"ssl_server".as_ptr()),
            "purpose",
        )?;
        let parameters = ffi::X509_STORE_CTX_get0_param(store.get());
        require(
            ffi::X509_VERIFY_PARAM_set1(parameters, ffi::SSL_get0_param(ssl.get())),
            "session parameters",
        )?;
        if let Some(depth) = depth {
            ffi::X509_VERIFY_PARAM_set_depth(parameters, depth);
        }
        if let Some(time) = time {
            ffi::X509_VERIFY_PARAM_set_time_posix(parameters, time);
        }
        let accepted = verify_chain(store.get(), ptr::null_mut()) == 1;
        let error = ffi::X509_STORE_CTX_get_error(store.get());
        ffi::ERR_clear_error();
        if accepted != (error == ffi::X509_V_OK) {
            return Err(failed("the verdict contradicts its error code"));
        }
        if accepted {
            return Ok("ok".into());
        }
        let text = ffi::X509_verify_cert_error_string(error.into());
        Ok(CStr::from_ptr(text).to_string_lossy().into_owned())
    }
}

/// Returns the identifier and the verdict of each chain.
pub fn run_chains(input: &str) -> Outcome<Vec<String>> {
    input
        .lines()
        .map(|line| {
            let words: Vec<&str> = line.split(' ').collect();
            let (id, rest) = words
                .split_first()
                .ok_or_else(|| usage("a chain needs an identifier"))?;
            let verdict = Chain::parse(rest)
                .and_then(|chain| chain.verdict())
                .map_err(|error| failed(format!("{id}: {error}")))?;
            Ok(format!("{id} {verdict}"))
        })
        .collect()
}
