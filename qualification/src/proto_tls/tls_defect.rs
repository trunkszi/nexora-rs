//! The TLS clients of the negative controls.
//!
//! The library offers no way to weaken its policy. So these clients configure AWS-LC as the library
//! does, except for one deliberate defect.

use std::{
    fs,
    net::{Ipv4Addr, TcpStream},
    os::fd::AsRawFd,
    process::ExitCode,
};

use aws_lc_sys as ffi;

use super::{
    aws_lc::{Owned, ServerName, client_context, pem_blocks, require},
    loopback::prepare,
    records::{Options, Outcome, failed, usage},
    tls_peer::{Report, TIMEOUT, alpn_option},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Defect {
    SkipHostnameCheck,
    AcceptTls12,
}

fn connect(options: &Options, report: &mut Report) -> Outcome<()> {
    let defect = match options.text("--mutant")? {
        "skip-hostname-check" => Defect::SkipHostnameCheck,
        "accept-tls12" => Defect::AcceptTls12,
        other => return Err(usage(format!("unknown defect {other}"))),
    };
    alpn_option(options)?;
    let protocol = options.text("--alpn")?.as_bytes();
    let mut offer = vec![u8::try_from(protocol.len()).map_err(|_| usage("--alpn is too long"))?];
    offer.extend_from_slice(protocol);
    let name = ServerName::new(options.text("--server-name")?)?;
    let roots = pem_blocks(&fs::read_to_string(options.text("--ca")?)?, "CERTIFICATE")?;
    let context = client_context(&roots)?;
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, options.port()?))?;
    prepare(&stream, TIMEOUT, TIMEOUT)?;
    // SAFETY: the context, the session and the socket stay live and exclusive in this function.
    // AWS-LC copies the offer and the name, and it only borrows the descriptor.
    unsafe {
        if defect == Defect::AcceptTls12 {
            let lowest = ffi::TLS1_2_VERSION as u16;
            require(
                ffi::SSL_CTX_set_min_proto_version(context.get(), lowest),
                "lowest version",
            )?;
        }
        let ssl = Owned::new(ffi::SSL_new(context.get()), ffi::SSL_free, "TLS session")?;
        if ffi::SSL_set_alpn_protos(ssl.get(), offer.as_ptr(), offer.len()) != 0 {
            return Err(failed("AWS-LC refused the ALPN offer"));
        }
        if !name.is_ip {
            require(
                ffi::SSL_set_tlsext_host_name(ssl.get(), name.text.as_ptr()),
                "server name",
            )?;
        }
        if defect != Defect::SkipHostnameCheck {
            name.expect_on(ssl.get())?;
        }
        require(ffi::SSL_set_fd(ssl.get(), stream.as_raw_fd()), "socket")?;
        report.stage = "handshake";
        require(ffi::SSL_connect(ssl.get()), "handshake")?;
        ffi::SSL_shutdown(ssl.get());
    }
    report.stage = "complete";
    Ok(())
}

pub fn run_client(options: &Options) -> Outcome<ExitCode> {
    Report::of(|report| connect(options, report))
}
