//! Public lifecycle evidence for cancelled application timers.
use std::{cell::Cell, rc::Rc, time::Duration};

use nexora::{ClientConfig, HttpClient, Proactor, Result};

#[test]
fn cancelled_timer_never_calls_expiry() -> Result<()> {
    let mut ring = Proactor::builder().build()?;
    let mut client = HttpClient::new(
        &mut ring,
        ClientConfig {
            dns_servers_csv: Some("127.0.0.1".into()),
            ..ClientConfig::default()
        },
    )?;
    let fired = Rc::new(Cell::new(false));
    let observed = Rc::clone(&fired);
    client.set_timer(&mut ring, Duration::from_secs(60), move |_, _| {
        observed.set(true)
    })?;
    ring.shutdown_with(&mut client)?;
    assert!(
        !fired.get(),
        "cancelled 60-second timer fired immediately during ring shutdown"
    );
    Ok(())
}

#[test]
fn early_exit_retires_all_operations() -> Result<()> {
    use std::{net::TcpListener, time::Instant};

    use nexora::Request;
    for cancel in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}/", listener.local_addr()?);
        let mut ring = Proactor::builder().build()?;
        let mut client = HttpClient::new(&mut ring, ClientConfig::default())?;
        let id = client.submit(&mut ring, Request::get(&url)?, move |_, _, r| {
            assert_eq!(r.is_err(), cancel)
        })?;
        if cancel {
            assert!(client.cancel(&mut ring, id));
        }
        ring.submit()?;
        if !cancel {
            let (mut socket, _) = listener.accept()?;
            use std::io::{Read, Write};
            socket.set_nonblocking(true)?;
            let mut buf = [0; 1024];
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                client.drive(&mut ring)?;
                if socket.read(&mut buf).is_ok() {
                    break;
                }
                assert!(Instant::now() < deadline);
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")?;
        }

        let deadline = Instant::now() + Duration::from_secs(1);
        while ring.operation_count() != 0 && Instant::now() < deadline {
            client.drive(&mut ring)?;
        }
        assert_eq!(client.active_request_count(), 0);
        assert_eq!(ring.operation_count(), 0);
        client.shutdown(&mut ring);
    }
    Ok(())
}

#[test]
fn rejected_admission_retires_deadline() -> Result<()> {
    let mut ring = Proactor::builder().build()?;
    let mut client = HttpClient::new(
        &mut ring,
        ClientConfig {
            connect_timeout: Duration::MAX,
            ..ClientConfig::default()
        },
    )?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let req = nexora::Request::get(&format!("http://{}/", listener.local_addr()?))?;
    assert!(
        client
            .submit(&mut ring, req, |_, _, _| panic!(
                "rejected request callback"
            ))
            .is_err()
    );
    let until = std::time::Instant::now() + Duration::from_secs(1);
    while ring.operation_count() > 0 && std::time::Instant::now() < until {
        client.drive(&mut ring)?;
    }
    assert_eq!(ring.operation_count(), 0);
    assert_eq!(client.active_request_count(), 0);
    client.shutdown(&mut ring);
    Ok(())
}

#[test]
fn failed_connect_retires_both_deadlines() -> Result<()> {
    let mut ring = Proactor::builder().build()?;
    let mut client = HttpClient::new(&mut ring, ClientConfig::default())?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let req = nexora::Request::get(&format!("http://{}/", listener.local_addr()?))?;
    drop(listener);
    let calls = Rc::new(Cell::new(0));
    let seen = Rc::clone(&calls);
    client.submit(&mut ring, req, move |_, _, r| {
        assert!(matches!(r, Err(nexora::Error::Io(_))));
        seen.set(seen.get() + 1);
    })?;
    let until = std::time::Instant::now() + Duration::from_secs(1);
    while (ring.operation_count() > 0 || ring.pending_cancel_count() > 0)
        && std::time::Instant::now() < until
    {
        client.drive(&mut ring)?;
    }
    assert_eq!(calls.get(), 1);
    assert_eq!(ring.operation_count(), 0);
    assert_eq!(ring.pending_cancel_count(), 0);
    client.shutdown(&mut ring);
    Ok(())
}
