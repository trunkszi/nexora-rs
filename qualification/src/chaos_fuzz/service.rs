//! Loopback service and client configurations shared by the live cases.
use std::{
    cell::RefCell,
    net::{Ipv4Addr, SocketAddr},
    rc::Rc,
    time::Duration,
};

use nexora::{
    AlpnProtocol, Bytes, ClientConfig, HttpClient, HttpServer, HttpService, PoolConfig, Proactor,
    Request, RequestContext, Responder, Response, ServerConfig, StatusCode, TlsClientConfig,
    TlsServerConfig, http_service,
};

use super::harness::{Outcome, subsystem, until};

/// Deadline that never expires inside a case, so a lost cancellation stays visible.
pub const NEVER: Duration = Duration::from_secs(3600);
/// Largest request or response body accepted by either side.
pub const BODY_LIMIT: usize = 4 * 1024 * 1024;

/// Echoes bodies and parks requests on demand.
#[derive(Default)]
pub struct Loopback {
    held: Rc<RefCell<Vec<Responder>>>,
    bodies: Rc<RefCell<Vec<Bytes>>>,
}
impl Loopback {
    /// Responders parked by `GET /hold`.
    #[must_use]
    pub fn held(&self) -> Rc<RefCell<Vec<Responder>>> {
        Rc::clone(&self.held)
    }

    /// Bodies received by `POST /store`.
    #[must_use]
    pub fn bodies(&self) -> Rc<RefCell<Vec<Bytes>>> {
        Rc::clone(&self.bodies)
    }
}

#[http_service]
impl Loopback {
    #[post("/echo")]
    fn echo(&mut self, _ctx: &mut RequestContext, request: Request) -> nexora::Result<Response> {
        Ok(Response::text(StatusCode::OK, request.body))
    }

    #[post("/store")]
    fn store(&mut self, _ctx: &mut RequestContext, request: Request) -> nexora::Result<Response> {
        self.bodies.borrow_mut().push(request.body.clone());
        Ok(Response::text(StatusCode::OK, request.body))
    }

    #[get("/large")]
    fn large(&mut self, _ctx: &mut RequestContext, _request: Request) -> nexora::Result<Response> {
        Ok(Response::text(StatusCode::OK, vec![0x5a; 1024 * 1024]))
    }

    #[get("/hold")]
    fn hold(
        &mut self,
        _ctx: &mut RequestContext,
        _request: Request,
        responder: Responder,
    ) -> nexora::Result<()> {
        self.held.borrow_mut().push(responder);
        Ok(())
    }
}

/// Binds the loopback service on an ephemeral port.
///
/// # Errors
/// Returns bind or configuration errors.
pub fn serve(
    ring: &mut Proactor,
    net: u8,
    service: Loopback,
    tls: Option<TlsServerConfig>,
) -> Outcome<HttpServer<Loopback>> {
    let config = ServerConfig {
        net_subsystem: subsystem(net)?,
        max_body_size: BODY_LIMIT,
        tls,
        ..ServerConfig::default()
    };
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    Ok(HttpServer::bind(ring, address, config, service)?)
}

/// Client configuration using subsystems `net` and `net + 1`.
///
/// # Errors
/// Returns an error for a reserved subsystem.
pub fn client_config(net: u8, request_timeout: Duration) -> Outcome<ClientConfig> {
    Ok(ClientConfig {
        net_subsystem: subsystem(net)?,
        dns_subsystem: subsystem(net + 1)?,
        prefer_http2: false,
        connect_timeout: NEVER,
        request_timeout,
        max_body_size: BODY_LIMIT,
        max_request_body_size: BODY_LIMIT,
        dns_servers_csv: Some(String::from("127.0.0.1")),
        pool: PoolConfig {
            max_connections_per_origin: 64,
            idle_timeout: NEVER,
            ..PoolConfig::default()
        },
        ..ClientConfig::default()
    })
}

/// Localhost server identity and the client policy that trusts only it.
///
/// # Errors
/// Returns certificate or context errors.
pub fn identity(alpn: &[AlpnProtocol]) -> Outcome<(TlsServerConfig, TlsClientConfig)> {
    let (server, anchor) = TlsServerConfig::self_signed_for_localhost(alpn)?;
    Ok((
        server,
        TlsClientConfig::with_root_certificates(&[anchor], alpn)?,
    ))
}

/// Closes `client` first, then drains the server and its listener.
///
/// # Errors
/// Returns drive errors. Operations that never retire stay on the ring, where
/// the harness counts them.
pub fn retire<S: HttpService>(
    ring: &mut Proactor,
    client: &mut HttpClient,
    server: &mut HttpServer<S>,
) -> Outcome<()> {
    client.shutdown_with(ring, server)?;
    stop(ring, server)
}

/// Drains a server that no client uses any more.
///
/// # Errors
/// Returns drive errors.
pub fn stop<S: HttpService>(ring: &mut Proactor, server: &mut HttpServer<S>) -> Outcome<()> {
    server.initiate_graceful_shutdown(ring)?;
    until(Duration::from_secs(3), || {
        ring.tick(server)?;
        server.drive(ring)?;
        Ok(server.active_connections() == 0 && ring.is_idle())
    })?;
    Ok(())
}

/// Deterministic incompressible bytes that differ for every seed.
#[must_use]
pub fn pattern(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut bytes = Vec::with_capacity(length + 8);
    while bytes.len() < length {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(length);
    bytes
}
