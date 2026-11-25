//! Darwin's `sendmsg_x` is the private equivalent of sendmmsg. Resolve it at
//! runtime and preserve a per-datagram sendmsg fallback. The socket stays
//! unconnected: Linux VXLAN uses hashed source ports for incoming datagrams.
use std::{io, net::SocketAddr, os::fd::RawFd};

pub struct Datagram<'a> {
    pub frame: &'a [u8],
    pub destination: SocketAddr,
}

// ABI from Apple's xnu/bsd/sys/socket_private.h. This is NOT Linux mmsghdr.
#[repr(C)]
struct MsgHdrX {
    name: *mut libc::c_void,
    namelen: libc::socklen_t,
    iov: *mut libc::iovec,
    iovlen: libc::c_int,
    control: *mut libc::c_void,
    controllen: libc::socklen_t,
    flags: libc::c_int,
    datalen: libc::size_t,
}
type SendMsgX =
    unsafe extern "C" fn(libc::c_int, *const MsgHdrX, libc::c_uint, libc::c_int) -> libc::ssize_t;

pub struct BatchSender {
    sendmsg_x: Option<SendMsgX>,
}

impl BatchSender {
    #[cfg(test)]
    pub(crate) fn missing_address_for_test() -> Self {
        unsafe extern "C" fn missing(
            _: libc::c_int,
            _: *const MsgHdrX,
            _: libc::c_uint,
            _: libc::c_int,
        ) -> libc::ssize_t {
            unsafe {
                *libc::__error() = libc::EADDRNOTAVAIL;
            }
            -1
        }
        Self {
            sendmsg_x: Some(missing),
        }
    }

    #[cfg(test)]
    pub(crate) fn partial_and_interrupted_for_test() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn partial(
            fd: libc::c_int,
            msgs: *const MsgHdrX,
            _: libc::c_uint,
            flags: libc::c_int,
        ) -> libc::ssize_t {
            if CALLS.fetch_add(1, Ordering::Relaxed) == 0 {
                unsafe {
                    *libc::__error() = libc::EINTR;
                }
                return -1;
            }
            let first = unsafe { &*msgs };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = first.name;
            msg.msg_namelen = first.namelen;
            msg.msg_iov = first.iov;
            msg.msg_iovlen = first.iovlen;
            if unsafe { libc::sendmsg(fd, &msg, flags) } < 0 {
                -1
            } else {
                1
            }
        }
        CALLS.store(0, Ordering::Relaxed);
        Self {
            sendmsg_x: Some(partial),
        }
    }

    pub fn new() -> Self {
        // Safety: dlsym returns this C function's address, or null. libSystem
        // remains loaded for the process lifetime. No private symbol is linked.
        let symbol = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"sendmsg_x".as_ptr()) };
        let sendmsg_x = if symbol.is_null() {
            None
        } else {
            Some(unsafe { std::mem::transmute::<*mut libc::c_void, SendMsgX>(symbol) })
        };
        Self { sendmsg_x }
    }

    pub fn enabled(&self) -> bool {
        self.sendmsg_x.is_some()
    }

    pub fn attempt_len(&self, remaining: usize) -> usize {
        if self.enabled() {
            remaining.min(64)
        } else {
            remaining.min(1)
        }
    }

    /// Returns a datagram COUNT, including partial success. Never retransmits
    /// the already-sent prefix. All FFI pointers live only within this call.
    pub fn send(
        &mut self,
        fd: RawFd,
        header: &[u8],
        packets: &[Datagram<'_>],
    ) -> io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        let count = self.attempt_len(packets.len());
        let packets = &packets[..count];
        if count == 1 {
            return send_one(fd, header, &packets[0]);
        }
        let addresses: Vec<_> = packets.iter().map(|p| address(p.destination)).collect();
        let mut iovecs: Vec<_> = packets.iter().map(|p| iovecs(header, p.frame)).collect();
        let messages: Vec<_> = addresses
            .iter()
            .zip(iovecs.iter_mut())
            .map(|((addr, len), iov)| MsgHdrX {
                name: (addr as *const SockAddrStorage).cast_mut().cast(),
                namelen: *len,
                iov: iov.as_mut_ptr(),
                iovlen: 2,
                control: std::ptr::null_mut(),
                controllen: 0,
                flags: 0,
                datalen: 0,
            })
            .collect();
        // Safety: all arrays are fully allocated before pointer construction,
        // and addresses, iovecs, header and frames outlive the synchronous call.
        let n = unsafe {
            self.sendmsg_x.unwrap()(fd, messages.as_ptr(), count as _, libc::MSG_DONTWAIT)
        };
        if n < 0 {
            let error = io::Error::last_os_error();
            if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::ENOTSUP)) {
                self.sendmsg_x = None;
                tracing::warn!(%error, "sendmsg_x unavailable; falling back to sendmsg");
                // The unsupported syscall sent nothing; retry using fallback.
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            return Err(error);
        }
        if n == 0 || n as usize > count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid sendmsg_x count",
            ));
        }
        Ok(n as usize)
    }
}

fn iovecs(header: &[u8], frame: &[u8]) -> [libc::iovec; 2] {
    [
        libc::iovec {
            iov_base: header.as_ptr().cast_mut().cast(),
            iov_len: header.len(),
        },
        libc::iovec {
            iov_base: frame.as_ptr().cast_mut().cast(),
            iov_len: frame.len(),
        },
    ]
}

fn send_one(fd: RawFd, header: &[u8], packet: &Datagram<'_>) -> io::Result<usize> {
    let (addr, len) = address(packet.destination);
    let mut iov = iovecs(header, packet.frame);
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&raw const addr).cast_mut().cast();
    msg.msg_namelen = len;
    msg.msg_iov = iov.as_mut_ptr();
    msg.msg_iovlen = 2;
    let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize != header.len() + packet.frame.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "short UDP send"));
    }
    Ok(1)
}

union SockAddrStorage {
    v4: libc::sockaddr_in,
    v6: libc::sockaddr_in6,
}

fn address(destination: SocketAddr) -> (SockAddrStorage, libc::socklen_t) {
    match destination {
        SocketAddr::V4(v4) => (
            SockAddrStorage {
                v4: libc::sockaddr_in {
                    sin_len: size_of::<libc::sockaddr_in>() as _,
                    sin_family: libc::AF_INET as _,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(*v4.ip()).to_be(),
                    },
                    sin_zero: [0; 8],
                },
            },
            size_of::<libc::sockaddr_in>() as _,
        ),
        SocketAddr::V6(v6) => (
            SockAddrStorage {
                v6: libc::sockaddr_in6 {
                    sin6_len: size_of::<libc::sockaddr_in6>() as _,
                    sin6_family: libc::AF_INET6 as _,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                },
            },
            size_of::<libc::sockaddr_in6>() as _,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket, os::fd::AsRawFd, time::Duration};

    fn roundtrip(ip: &str, native: bool) {
        let sender = UdpSocket::bind(format!("{ip}:0")).unwrap();
        let a = UdpSocket::bind(format!("{ip}:0")).unwrap();
        let b = UdpSocket::bind(format!("{ip}:0")).unwrap();
        a.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut batch = BatchSender::new();
        if native {
            assert!(batch.enabled(), "sendmsg_x must resolve on this test host");
        } else {
            batch.sendmsg_x = None;
        }
        let frames: Vec<_> = (0..32u8).map(|i| vec![i; 64 + usize::from(i)]).collect();
        let packets: Vec<_> = frames
            .iter()
            .enumerate()
            .map(|(i, frame)| Datagram {
                frame,
                destination: if i % 2 == 0 {
                    a.local_addr().unwrap()
                } else {
                    b.local_addr().unwrap()
                },
            })
            .collect();
        let mut offset = 0;
        let mut calls = 0;
        while offset < packets.len() {
            offset += batch
                .send(sender.as_raw_fd(), b"VXLANHDR", &packets[offset..])
                .unwrap();
            calls += 1;
        }
        if native {
            assert_eq!(calls, 1, "32 datagrams should use one syscall");
        } else {
            assert_eq!(calls, 32);
        }
        let mut buf = [0u8; 256];
        for (i, expected) in frames.iter().enumerate() {
            let receiver = if i % 2 == 0 { &a } else { &b };
            let (n, peer) = receiver.recv_from(&mut buf).unwrap();
            assert_eq!(peer, sender.local_addr().unwrap());
            assert_eq!(&buf[..8], b"VXLANHDR");
            assert_eq!(&buf[8..n], expected);
        }
    }

    #[test]
    fn native_batch_preserves_ipv4_destinations_and_boundaries() {
        roundtrip("127.0.0.1", true);
    }
    #[test]
    fn native_batch_preserves_ipv6_destinations_and_boundaries() {
        roundtrip("[::1]", true);
    }
    #[test]
    fn fallback_preserves_datagrams() {
        roundtrip("127.0.0.1", false);
    }
    #[test]
    fn darwin_abi_layout() {
        assert_eq!(size_of::<MsgHdrX>(), 56);
        assert_eq!(std::mem::offset_of!(MsgHdrX, datalen), 48);
    }

    #[test]
    fn unsupported_native_switches_to_fallback_without_sending() {
        unsafe extern "C" fn unavailable(
            _: libc::c_int,
            _: *const MsgHdrX,
            _: libc::c_uint,
            _: libc::c_int,
        ) -> libc::ssize_t {
            unsafe {
                *libc::__error() = libc::ENOSYS;
            }
            -1
        }
        let mut sender = BatchSender {
            sendmsg_x: Some(unavailable),
        };
        let packet = || Datagram {
            frame: b"frame",
            destination: "127.0.0.1:9999".parse().unwrap(),
        };
        let error = sender
            .send(-1, b"header", &[packet(), packet()])
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(!sender.enabled());
        assert_eq!(sender.attempt_len(32), 1);
    }
}
