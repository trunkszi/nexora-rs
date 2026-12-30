use nexora::{ClientConfig, Error, HttpClient, Method, TlsClientConfig};

use super::*;
#[derive(Default)]
struct Redirect {
    target: Rc<RefCell<String>>,
    received: Rc<RefCell<Vec<Request>>>,
}
impl HttpService for Redirect {
    fn call(&mut self, _: &mut RequestContext, req: Request, out: Responder) -> nexora::Result<()> {
        let response = if req.path() == "/target" {
            self.received.borrow_mut().push(req);
            Response::new(StatusCode::OK)
        } else {
            let mut r = Response::new(if req.path() == "/see" {
                StatusCode::SEE_OTHER
            } else {
                StatusCode::FOUND
            });
            r.headers.insert("location", self.target.borrow().as_str());
            r
        };
        out.respond(response)
    }
}
pub fn redirects(inject: bool) -> Check<usize> {
    let mut ring = Proactor::builder().build()?;
    let protocols = [AlpnProtocol::Http11];
    let (tls, cert) = TlsServerConfig::self_signed_for_localhost(&protocols)?;
    let service = Redirect::default();
    let target = service.target.clone();
    let received = service.received.clone();
    let mut server = HttpServer::bind(
        &mut ring,
        "127.0.0.1:0".parse()?,
        ServerConfig {
            tls: Some(tls),
            ..Default::default()
        },
        service,
    )?;
    let port = server.local_addr().port();
    let url = format!("http://127.0.0.1:{port}/target");
    target.replace(url.clone());
    let mut client = HttpClient::new(
        &mut ring,
        ClientConfig {
            tls_config: Some(TlsClientConfig::with_root_certificates(
                &[cert],
                &protocols,
            )?),
            prefer_http2: false,
            dns_servers_csv: Some("127.0.0.1".into()),
            ..Default::default()
        },
    )?;
    client.resolve_host(
        "localhost",
        port,
        vec![std::net::Ipv4Addr::LOCALHOST.into()],
    );
    let mut followed = 0;
    for case in [
        "downgrade",
        "authorization",
        "proxy-authorization",
        "cookie",
        "post",
        "head",
    ] {
        let scheme = if case == "downgrade" { "https" } else { "http" };
        let see = matches!(case, "post" | "head");
        let src = format!(
            "{scheme}://localhost:{port}/{}",
            if see { "see" } else { "redirect" }
        );
        let mut req = if case == "post" {
            Request::post(&src, "payload")?
        } else {
            Request::get(&src)?
        };
        if case == "head" {
            req.method = Method::Head;
        }
        if !see && case != "downgrade" {
            req.headers.insert(case, "private");
        }
        let mut submit = |req| -> Check<nexora::Result<Response>> {
            let result = Rc::new(RefCell::new(None));
            let out = result.clone();
            client.submit(&mut ring, req, move |_, _, r| {
                out.replace(Some(r));
            })?;
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(3) {
                server.drive(&mut ring)?;
                client.drive_with(&mut ring, &mut server)?;
                if let Some(r) = result.take() {
                    return Ok(r);
                }
            }
            Err("redirect deadline".into())
        };
        let result = submit(req)?;
        if case == "downgrade" {
            if !matches!(result, Err(Error::InvalidUri(ref loc)) if loc == &url) {
                return Err(format!("unexpected downgrade: {result:?}").into());
            }
            if inject {
                submit(Request::get(&url)?)??;
            }
            followed += received.take().len();
        } else {
            let response = result?;
            let requests = received.take();
            let [got] = requests.as_slice() else {
                return Err("redirect delivery count".into());
            };
            if response.status != StatusCode::OK
                || got.method
                    != if case == "head" {
                        Method::Head
                    } else {
                        Method::Get
                    }
                || !got.body.is_empty()
                || (!see && got.header(case).is_some())
            {
                return Err(format!("redirect {case} violated policy").into());
            }
        }
    }
    client.shutdown_with(&mut ring, &mut server)?;
    server.initiate_graceful_shutdown(&mut ring)?;
    let start = Instant::now();
    while !ring.is_idle() {
        ring.poll_completions(128, &mut server)?;
        server.drive(&mut ring)?;
        if start.elapsed() > Duration::from_secs(3) {
            return Err("redirect shutdown".into());
        }
    }
    Ok(followed)
}
