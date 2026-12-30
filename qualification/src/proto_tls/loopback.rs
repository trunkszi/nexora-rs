//! Blocking sockets on the IPv4 loopback address.

use std::{
    io::{ErrorKind, Read},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

use super::records::{Outcome, print_record};

/// Longest wait for a peer to close its side after this side has finished.
const DRAIN: Duration = Duration::from_secs(2);

/// Binds an ephemeral port and announces it as the first record.
pub fn announce() -> Outcome<TcpListener> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    print_record(&listener.local_addr()?.port().to_string())?;
    Ok(listener)
}

pub fn prepare(stream: &TcpStream, read: Duration, write: Duration) -> Outcome<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(read))?;
    stream.set_write_timeout(Some(write))?;
    Ok(())
}

/// Serves every connection on its own thread until the runner ends the process. A connection that
/// fails only ends itself: the peers break connections on purpose.
pub fn serve<H>(handler: H) -> Outcome<()>
where
    H: Fn(TcpStream) -> Outcome<()> + Copy + Send + 'static,
{
    let listener = announce()?;
    loop {
        let (stream, _) = listener.accept()?;
        thread::Builder::new().spawn(move || {
            if let Err(error) = handler(stream) {
                eprintln!("connection: {error}");
            }
        })?;
    }
}

/// Ends the sending direction and waits for the peer to close. Closing a socket with unread input
/// would reset the connection, and the peer could lose the last bytes.
pub fn finish(stream: &mut TcpStream) -> Outcome<()> {
    match stream.shutdown(Shutdown::Write) {
        Err(error) if error.kind() != ErrorKind::NotConnected => return Err(error.into()),
        _ => {}
    }
    let deadline = Instant::now() + DRAIN;
    let mut scratch = [0; 16_384];
    while let Some(left) = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
    {
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut scratch) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            // The peer is gone, or it keeps its side open for too long.
            Err(_) => break,
        }
    }
    Ok(())
}
