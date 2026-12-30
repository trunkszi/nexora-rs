use std::{
    hint::black_box,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::Instant,
};

use nexora::{
    BytesMut, OriginKey, OriginPool, PoolConfig, Scheme, pool::OriginState, socket::SocketPhase,
};
use nexora_proto::{
    WebSocketCodec,
    http1::find_header_end,
    http2::{decode_frame, decode_frame_header},
};

use super::Check;

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nexora_probe_socket_step(phase: SocketPhase) -> u8 {
    phase.superstate() as u8
}
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nexora_probe_pool_select(state: OriginState, h2: bool) -> bool {
    state.can_transition_to(if h2 {
        OriginState::ReadyHttp2
    } else {
        OriginState::ReadyHttp1
    })
}
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nexora_probe_ws_mask(payload: u64, mask: u32) -> u64 {
    let mut data = payload.to_ne_bytes();
    WebSocketCodec::apply_mask(&mut data, mask.to_ne_bytes());
    u64::from_ne_bytes(data)
}
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nexora_probe_h2_frame_header(prefix: u32, flags: u8, id: u32) -> u64 {
    let [l0, l1, l2, kind] = prefix.to_be_bytes();
    let [s0, s1, s2, s3] = id.to_be_bytes();
    let wire = [l0, l1, l2, kind, flags, s0, s1, s2, s3];
    let Some(header) = decode_frame_header(&wire) else {
        return 0;
    };
    (u64::from(header.length) << 40) | (u64::from(header.flags) << 32) | u64::from(header.stream_id)
}

fn work(alloc: &AtomicUsize, inject: bool) -> Check<usize> {
    use std::os::fd::{AsRawFd, IntoRawFd};
    let (stream, _other) = std::os::unix::net::UnixStream::pair()?;
    let mut socket = nexora::IoUringSocket::new(stream.as_raw_fd(), 64, 64)?;
    // Ownership transfers only after the socket was constructed successfully.
    let _fd = stream.into_raw_fd();
    socket.begin_connect()?;
    socket.connect_completed(true)?;
    let mut pool = OriginPool::new(PoolConfig::default());
    let key = OriginKey::new(Scheme::Http, "loop.test", 80);
    let now = Instant::now();
    pool.add_connection(&key, 1, now);
    let mut buf = BytesMut::with_capacity(64);
    let wire = b"\0\0\0\x04\x01\0\0\0\0";
    let headers = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    // SAFETY: marker and control system calls take no arguments.
    unsafe {
        libc::syscall(libc::SYS_getpid);
        libc::syscall(libc::SYS_getppid);
        libc::syscall(libc::SYS_getpid);
    }
    let start = alloc.load(Relaxed);
    if inject {
        drop(black_box(Box::new(17u64)))
    }
    for i in 0..100_000u32 {
        if find_header_end(black_box(headers)) != Some(headers.len() - 4) {
            return Err("header boundary".into());
        }
        socket.begin_op()?;
        black_box(nexora_probe_socket_step(black_box(socket.phase())));
        if socket.complete_op()? || socket.in_flight_ops() != 0 {
            return Err("socket retirement".into());
        }
        black_box(nexora_probe_ws_mask(u64::from(i), black_box(0x12345678)));
        let fields = nexora_probe_h2_frame_header(black_box(0x200), 1, i | 0x8000_0000);
        if fields != (2u64 << 40) | (1u64 << 32) | u64::from(i) {
            return Err("frame header fields".into());
        }
        black_box(nexora_probe_pool_select(
            black_box(OriginState::Connecting),
            i & 1 == 0,
        ));
        pool.mark_busy(&key, 1);
        pool.mark_idle(&key, 1, now);
        if black_box(pool.idle_count(&key)) != 1 {
            return Err("idle count".into());
        }
        buf.extend_from_slice(black_box(wire));
        if decode_frame(&mut buf, 16384)?.is_none() || !buf.is_empty() {
            return Err("frame decode".into());
        }
    }
    let count = alloc.load(Relaxed) - start;
    // SAFETY: end marker takes no arguments.
    unsafe {
        libc::syscall(libc::SYS_getpid);
    }
    Ok(count)
}

pub fn trace(alloc: &AtomicUsize, inject: bool) -> Check {
    // SAFETY: standalone single-threaded driver. The child traces only itself, and
    // the parent reads registers only at syscall stops into a full native struct.
    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if pid == 0 {
            if libc::ptrace(libc::PTRACE_TRACEME, 0, 0usize, 0usize) < 0 {
                libc::_exit(2)
            }
            libc::raise(libc::SIGSTOP);
            match work(alloc, inject) {
                Ok(n) => {
                    println!("100000 {n}");
                    libc::_exit(0)
                }
                Err(e) => {
                    eprintln!("{e}");
                    libc::_exit(3)
                }
            }
        }
        let mut status = 0;
        if libc::waitpid(pid, &mut status, 0) != pid || !libc::WIFSTOPPED(status) {
            return Err("trace startup".into());
        }
        if libc::ptrace(
            libc::PTRACE_SETOPTIONS,
            pid,
            0usize,
            libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_EXITKILL,
        ) < 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        let (mut markers, mut extra, mut control, mut entry) = (0, 0, 0, true);
        loop {
            if libc::ptrace(libc::PTRACE_SYSCALL, pid, 0usize, 0usize) < 0
                || libc::waitpid(pid, &mut status, 0) != pid
            {
                return Err(std::io::Error::last_os_error().into());
            }
            if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
                break;
            }
            if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != libc::SIGTRAP | 128 {
                return Err(format!("trace status {status}").into());
            }
            if entry {
                let mut regs: libc::user_regs_struct = std::mem::zeroed();
                if libc::ptrace(libc::PTRACE_GETREGS, pid, 0usize, &raw mut regs) < 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                match (markers, regs.orig_rax as i64) {
                    (_, libc::SYS_getpid) => markers += 1,
                    (1, libc::SYS_getppid) => control += 1,
                    (1 | 2, _) => extra += 1,
                    _ => {}
                }
            }
            entry = !entry;
        }
        if markers != 3 || control != 1 {
            return Err("invalid syscall trace".into());
        }
        println!("{extra} {control} header_end,h2_frame_header,ws_mask,socket_word,origin_pool");
    }
    Ok(())
}
