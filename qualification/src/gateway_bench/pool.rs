use nexora::{
    ClientConfig, HttpClient, OriginKey, OriginPool, PoolConfig, RequestId, Scheme,
    pool::OriginState,
};

use super::*;
pub fn origins() -> Check<usize> {
    let limits = PoolConfig {
        max_connections_per_origin: 2,
        idle_timeout: Duration::from_secs(1),
        max_lifetime: Duration::from_secs(5),
        ..Default::default()
    };
    let mut pool = OriginPool::new(limits.clone());
    let now = Instant::now();
    for i in 0..33 {
        let key = OriginKey::new(Scheme::Http, format!("pool{i}.test"), 80);
        let ids = [RequestId(9), RequestId(4), RequestId(7)];
        if !ids.iter().all(|id| pool.push_waiter(&key, *id))
            || pool.take_waiters(&key) != ids
            || !pool.add_connection(&key, 1, now)
            || !pool.add_connection(&key, 2, now)
            || pool.add_connection(&key, 3, now)
            || !pool.set_state(&key, OriginState::ReadyHttp2)
            || !pool.set_state(&key, OriginState::ReadyHttp1)
            || pool.state(&key) != Some(OriginState::ReadyHttp1)
        {
            return Err("origin transition".into());
        }
        pool.mark_idle(&key, 1, now);
    }
    let count = pool.origins().count();
    for (age, token) in [(1, 1), (5, 2)] {
        let expired = pool.expired(now + Duration::from_secs(age));
        if expired.len() != count || expired.iter().any(|(_, id)| *id != token) {
            return Err("pool expiration".into());
        }
    }
    scale_out(limits)?;
    Ok(count)
}
fn scale_out(pool: PoolConfig) -> Check {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let url = format!("http://{}/", listener.local_addr()?);
    let mut ring = Proactor::builder().build()?;
    let mut client = HttpClient::new(
        &mut ring,
        ClientConfig {
            pool,
            http2_prior_knowledge: true,
            dns_servers_csv: Some("127.0.0.1".into()),
            ..Default::default()
        },
    )?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let accept = |client: &mut HttpClient, ring: &mut Proactor| -> Check<TcpStream> {
        let mut socket = None;
        let mut bytes = Vec::new();
        while Instant::now() < deadline {
            client.drive(ring)?;
            if socket.is_none()
                && let Ok((s, _)) = listener.accept()
            {
                s.set_nonblocking(true)?;
                socket = Some(s)
            }
            if let Some(s) = socket.as_mut() {
                let mut buf = [0; 4096];
                match s.read(&mut buf) {
                    Ok(n) => bytes.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e.into()),
                }
                if bytes.starts_with(nexora_proto::http2::CLIENT_PREFACE) && bytes.len() > 33 {
                    return socket.ok_or("H2 socket".into());
                }
            }
        }
        Err("H2 scale out deadline".into())
    };
    let done = Rc::new(RefCell::new(None));
    let out = done.clone();
    client.submit(&mut ring, Request::get(&url)?, move |_, _, r| {
        out.replace(Some(r));
    })?;
    let mut first = accept(&mut client, &mut ring)?;
    // SETTINGS_MAX_CONCURRENT_STREAMS=1, then :status 200 on stream one.
    first.write_all(b"\0\0\x06\x04\0\0\0\0\0\0\x03\0\0\0\x01\0\0\x01\x01\x05\0\0\0\x01\x88")?;
    while done.borrow().is_none() && Instant::now() < deadline {
        client.drive(&mut ring)?;
    }
    if done.take().ok_or("warmup")??.status != StatusCode::OK {
        return Err("H2 warmup".into());
    }
    for _ in 0..3 {
        client.submit(&mut ring, Request::get(&url)?, |_, _, _| {})?;
    }
    let _second = accept(&mut client, &mut ring)?;
    for _ in 0..10 {
        client.drive(&mut ring)?;
    }
    if !matches!(listener.accept(),Err(e) if e.kind()==ErrorKind::WouldBlock) {
        return Err("exceeded origin cap".into());
    }
    client.shutdown(&mut ring);
    Ok(())
}
