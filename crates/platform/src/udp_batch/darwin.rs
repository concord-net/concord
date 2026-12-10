//! Receive only, with `recvmsg_x`, after sing-tun's `goPacketBatchIO.receive`
//! (stack_go_socket_darwin.go at 95b95fdbf4fc).

use std::io;
use std::mem::zeroed;
use std::os::fd::{AsRawFd, RawFd};

use concord_common::RecvBatch;
use concord_common::packet::{RECV_MAX, RECV_SLOT};
use tokio::io::Interest;
use tokio::net::UdpSocket;

use super::source;
use crate::msg_x::{EMPTY_HEADER, MsgHdrX, recvmsg_x};
use crate::utun::getsockopt_int;

pub(super) fn recv_udp_batch(socket: &UdpSocket, batch: &mut RecvBatch) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    socket.try_io(Interest::READABLE, || {
        recv(batch, |headers| recvmsg(fd, headers))
    })
}

pub(super) fn recv_udp_batch_fd(fd: RawFd, batch: &mut RecvBatch) -> io::Result<()> {
    recv(batch, |headers| recvmsg(fd, headers))
}

/// `SO_NREAD` is the next datagram's length; `FIONREAD`, which Linux is asked, counts the
/// whole queue here.
pub(super) fn next_len_fd(fd: RawFd) -> io::Result<usize> {
    let len = getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_NREAD)?;
    Ok(usize::try_from(len).unwrap_or(0))
}

fn recvmsg(fd: RawFd, headers: &mut [MsgHdrX]) -> io::Result<usize> {
    // SAFETY: each header points at a name and an iovec the caller keeps alive across the
    // call, and the iovec at a slot of `RECV_SLOT` writable bytes.
    let received = unsafe {
        recvmsg_x(
            fd,
            headers.as_mut_ptr(),
            headers.len() as libc::c_uint,
            libc::MSG_DONTWAIT,
        )
    };
    match usize::try_from(received) {
        Ok(0) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        Ok(received) => Ok(received),
        Err(_) => Err(io::Error::last_os_error()),
    }
}

/// `call` receives into the headers it is given and returns how many it filled.
fn recv(
    batch: &mut RecvBatch,
    mut call: impl FnMut(&mut [MsgHdrX]) -> io::Result<usize>,
) -> io::Result<()> {
    let slots = batch.prepare();
    let count = (slots.len() / RECV_SLOT).min(RECV_MAX);
    let base = slots.as_mut_ptr();
    // SAFETY: plain data for which all zeroes is valid; every entry used below is filled in
    // first.
    let (mut iovecs, mut names): ([libc::iovec; RECV_MAX], [libc::sockaddr_storage; RECV_MAX]) =
        unsafe { (zeroed(), zeroed()) };
    let mut headers = [EMPTY_HEADER; RECV_MAX];
    for (index, iovec) in iovecs.iter_mut().enumerate().take(count) {
        iovec.iov_base = base.wrapping_add(index * RECV_SLOT).cast();
        iovec.iov_len = RECV_SLOT;
    }
    let iov = iovecs.as_mut_ptr();
    let name_at = names.as_mut_ptr();
    for (index, header) in headers.iter_mut().enumerate().take(count) {
        header.msg_name = name_at.wrapping_add(index).cast();
        header.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        header.msg_iov = iov.wrapping_add(index);
        header.msg_iovlen = 1;
    }
    let received = loop {
        match call(headers.get_mut(..count).unwrap_or_default()) {
            Err(err) if err.raw_os_error() == Some(libc::EINTR) => {}
            received => break received?,
        }
    };
    batch.received(received, |index| {
        let (Some(header), Some(name)) = (headers.get(index), names.get(index)) else {
            return (0, None);
        };
        if header.msg_flags & libc::MSG_TRUNC != 0 {
            tracing::debug!("dropped a UDP datagram larger than a receive slot");
            return (0, None);
        }
        (header.msg_datalen, source(name))
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{SocketAddr, UdpSocket as StdSocket};
    use std::task::{Context, Waker};
    use std::time::{Duration, Instant};

    use socket2::SockRef;
    use tokio::time::timeout;

    use super::*;

    const SO_NUMRCVPKT: libc::c_int = 0x1112;
    const PATIENCE: Duration = Duration::from_secs(5);

    /// A receiver, and a sender allowed datagrams above macOS's default of 9216 bytes.
    #[allow(clippy::disallowed_methods, reason = "a loopback test pair")]
    fn pair(bind: &str) -> (UdpSocket, StdSocket, SocketAddr) {
        let socket = StdSocket::bind(bind).unwrap();
        socket.set_nonblocking(true).unwrap();
        let to = socket.local_addr().unwrap();
        let peer = StdSocket::bind(bind).unwrap();
        SockRef::from(&peer)
            .set_send_buffer_size(2 * RECV_SLOT)
            .unwrap();
        (UdpSocket::from_std(socket).unwrap(), peer, to)
    }

    async fn receive(socket: &UdpSocket, count: usize) -> Vec<(Vec<u8>, SocketAddr)> {
        let mut batch = RecvBatch::default();
        let mut got = Vec::new();
        timeout(PATIENCE, async {
            while got.len() < count {
                socket.readable().await.unwrap();
                match recv_udp_batch(socket, &mut batch) {
                    Ok(()) => got.extend(batch.iter().map(|(p, from)| (p.to_vec(), from))),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) => panic!("{err}"),
                }
            }
        })
        .await
        .expect("every datagram arrives");
        got
    }

    #[tokio::test]
    async fn queued_datagrams_arrive_whole_in_order_with_their_source() {
        for (bind, largest) in [("127.0.0.1:0", 65_507), ("[::1]:0", 65_527)] {
            let (socket, peer, to) = pair(bind);
            let payloads = [vec![1; 10], vec![2; largest], Vec::new(), vec![4; 1500]];
            for payload in &payloads {
                peer.send_to(payload, to).unwrap();
            }
            let from = peer.local_addr().unwrap();

            let got = receive(&socket, payloads.len()).await;

            assert_eq!(got, payloads.map(|payload| (payload, from)));
        }
    }

    #[tokio::test]
    async fn an_emptied_socket_would_block_until_the_next_datagram_arrives() {
        let (socket, peer, to) = pair("127.0.0.1:0");
        peer.send_to(b"one", to).unwrap();
        receive(&socket, 1).await;

        let empty = recv_udp_batch(&socket, &mut RecvBatch::default()).unwrap_err();

        assert_eq!(empty.kind(), io::ErrorKind::WouldBlock);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(socket.poll_recv_ready(&mut cx).is_pending());
        peer.send_to(b"two", to).unwrap();
        assert_eq!(receive(&socket, 1).await[0].0, b"two");
    }

    #[test]
    fn an_interrupted_receive_is_retried_and_a_truncated_datagram_is_skipped() {
        let mut batch = RecvBatch::default();
        let mut calls = 0;
        recv(&mut batch, |headers| {
            calls += 1;
            if calls == 1 {
                return Err(io::Error::from_raw_os_error(libc::EINTR));
            }
            for (index, header) in headers.iter_mut().take(2).enumerate() {
                let sin = header.msg_name.cast::<libc::sockaddr_in>();
                // SAFETY: the name points at a zeroed `sockaddr_storage`, large enough.
                unsafe {
                    (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                    (*sin).sin_port = 53u16.to_be();
                }
                header.msg_datalen = 4;
                if index == 0 {
                    header.msg_flags = libc::MSG_TRUNC;
                }
            }
            Ok(2)
        })
        .unwrap();

        assert_eq!(calls, 2);
        let got: Vec<_> = batch.iter().map(|(p, from)| (p.len(), from)).collect();
        assert_eq!(got, [(4, SocketAddr::from(([0, 0, 0, 0], 53)))]);
    }

    #[tokio::test]
    async fn the_next_length_is_that_of_the_datagram_a_receive_takes_next() {
        let (socket, peer, to) = pair("127.0.0.1:0");
        let fd = socket.as_raw_fd();
        assert_eq!(next_len_fd(fd).unwrap(), 0);
        let lens = [0, 3, 9000, 0, 1];
        for len in lens {
            peer.send_to(&vec![7; len], to).unwrap();
        }
        let deadline = Instant::now() + PATIENCE;
        while getsockopt_int(fd, libc::SOL_SOCKET, SO_NUMRCVPKT).unwrap() < 5 {
            assert!(Instant::now() < deadline, "the datagrams never all queued");
            std::thread::yield_now();
        }

        let mut buf = vec![0; RECV_SLOT];
        for len in lens {
            assert_eq!(next_len_fd(fd).unwrap(), len);
            assert_eq!(socket.recv(&mut buf).await.unwrap(), len);
        }
        assert_eq!(next_len_fd(fd).unwrap(), 0);
    }
}
