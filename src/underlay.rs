//! Interface-scoped UDP transport. No dependency on the software owning the interface.
use std::{
    ffi::CString,
    io,
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    time::Duration,
};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::{io::Interest, net::UdpSocket};

pub struct Received {
    pub len: usize,
    pub peer: SocketAddr,
    pub interface: Option<u32>,
    pub truncated: bool,
}

impl Received {
    pub fn accepted_on(&self, expected: Option<u32>) -> bool {
        !self.truncated && expected.is_none_or(|index| self.interface == Some(index))
    }
}

pub struct Underlay {
    name: Option<String>,
    index: Option<u32>,
    local: IpAddr,
    identity: Option<InterfaceIdentity>,
    events: Option<crate::link_events::LinkEvents>,
}

pub fn interface_index(name: &str) -> io::Result<u32> {
    let name = CString::new(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // Safety: name is a valid NUL-terminated interface name.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "underlay interface {} does not exist",
                name.to_string_lossy()
            ),
        ))
    } else {
        Ok(index)
    }
}

// Darwin can reuse an interface index immediately after detach. Link address,
// MTU and last link-change time catch a replacement even when the name/index match.
#[derive(Debug, PartialEq, Eq)]
struct InterfaceIdentity {
    index: u32,
    address: Vec<u8>,
    mtu: u32,
    last_change: (i32, i32),
}

struct InterfaceList(*mut libc::ifaddrs);
impl InterfaceList {
    fn read() -> io::Result<Self> {
        let mut head = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(head))
    }
}
impl Drop for InterfaceList {
    fn drop(&mut self) {
        unsafe {
            libc::freeifaddrs(self.0);
        }
    }
}

pub(crate) fn interface_is_up(name: &str) -> io::Result<bool> {
    let interfaces = InterfaceList::read()?;
    let mut current = interfaces.0;
    while !current.is_null() {
        // The list owns all entries until this function returns.
        let entry = unsafe { &*current };
        if !entry.ifa_name.is_null()
            && unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_bytes() == name.as_bytes()
        {
            return Ok(entry.ifa_flags & libc::IFF_UP as u32 != 0);
        }
        current = entry.ifa_next;
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "overlay interface disappeared",
    ))
}

fn interface_identity(name: &str) -> io::Result<InterfaceIdentity> {
    let list = InterfaceList::read()?;
    let mut current = list.0;
    while !current.is_null() {
        // All pointers remain owned by the live getifaddrs list.
        let entry = unsafe { &*current };
        let matches =
            unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_bytes() == name.as_bytes();
        if matches
            && !entry.ifa_addr.is_null()
            && i32::from(unsafe { (*entry.ifa_addr).sa_family }) == libc::AF_LINK
        {
            if entry.ifa_flags & libc::IFF_UP as u32 == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    format!("underlay {name} is down"),
                ));
            }
            let link = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_dl>() };
            let offset =
                std::mem::offset_of!(libc::sockaddr_dl, sdl_data) + usize::from(link.sdl_nlen);
            let length = usize::from(link.sdl_alen);
            let address = if offset + length <= usize::from(link.sdl_len) {
                // sockaddr_dl has variable-length trailing storage; do not index
                // libc's fixed sdl_data array when a long interface name is used.
                unsafe {
                    std::slice::from_raw_parts(entry.ifa_addr.cast::<u8>().add(offset), length)
                }
                .to_vec()
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid link address length",
                ));
            };
            let (mtu, last_change) = if entry.ifa_data.is_null() {
                (0, (0, 0))
            } else {
                let data = unsafe { &*entry.ifa_data.cast::<libc::if_data>() };
                (
                    data.ifi_mtu,
                    (data.ifi_lastchange.tv_sec, data.ifi_lastchange.tv_usec),
                )
            };
            return Ok(InterfaceIdentity {
                index: interface_index(name)?,
                address,
                mtu,
                last_change,
            });
        }
        current = entry.ifa_next;
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("underlay interface {name} does not exist"),
    ))
}

impl Underlay {
    pub fn bind(listen: SocketAddr, name: Option<&str>) -> io::Result<(UdpSocket, Self)> {
        // Subscribe before taking a snapshot/binding so a rapid detach/attach
        // cannot disappear between two identical interface snapshots.
        let events = name
            .map(|_| crate::link_events::LinkEvents::new())
            .transpose()?;
        let identity = name.map(interface_identity).transpose()?;
        let index = identity.as_ref().map(|identity| identity.index);
        let socket = Socket::new(
            if listen.is_ipv4() {
                Domain::IPV4
            } else {
                Domain::IPV6
            },
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        if listen.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        // IP_BOUND_IF scopes routing, but does not universally filter ingress.
        // Always request packet info and check the actual receiving interface.
        let (level, option) = if listen.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_PKTINFO)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        };
        let enabled: libc::c_int = 1;
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&raw const enabled).cast(),
                size_of_val(&enabled) as _,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        if let Some(index) = index {
            let (level, option) = if listen.is_ipv4() {
                (libc::IPPROTO_IP, libc::IP_BOUND_IF)
            } else {
                (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
            };
            // Safety: index points to a live u32 with the length required by Darwin.
            let result = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    level,
                    option,
                    (&raw const index).cast(),
                    size_of::<u32>() as _,
                )
            };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        socket.bind(&listen.into())?;
        socket.set_nonblocking(true)?;
        let underlay = Self {
            name: name.map(str::to_owned),
            index,
            local: listen.ip(),
            identity,
            events,
        };
        underlay.check()?;
        tracing::info!(?name, ?index, %listen, "underlay UDP socket ready");
        Ok((UdpSocket::from_std(socket.into())?, underlay))
    }

    fn check(&self) -> io::Result<()> {
        if let Some(name) = &self.name
            && Some(interface_identity(name)?) != self.identity
        {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "underlay interface identity or link state changed; socket must be rebound",
            ));
        }
        if !self.local.is_unspecified() && !has_address(self.name.as_deref(), self.local)? {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "listen address no longer belongs to the selected underlay",
            ));
        }
        Ok(())
    }

    pub async fn monitor(&self) -> io::Result<()> {
        let polling = async {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            loop {
                interval.tick().await;
                self.check()?;
            }
        };
        if let (Some(events), Some(name)) = (&self.events, &self.name) {
            tokio::select! {
                result = polling => result,
                result = events.monitor(name) => result,
            }
        } else {
            polling.await
        }
    }

    pub async fn recv(&self, socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<Received> {
        socket
            .async_io(Interest::READABLE, || {
                recv_packet(socket.as_raw_fd(), buffer)
            })
            .await
    }

    pub fn accepts(&self, packet: &Received) -> bool {
        packet.accepted_on(self.index)
    }
}

fn recv_packet(fd: std::os::fd::RawFd, buffer: &mut [u8]) -> io::Result<Received> {
    // All FFI storage is initialized and remains live throughout recvmsg.
    let mut address = socket2::SockAddrStorage::zeroed();
    let mut control = [0usize; 16]; // aligned storage for IPv4/IPv6 packet info
    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = (&raw mut address).cast();
    message.msg_namelen = address.size_of();
    message.msg_iov = &raw mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control) as _;
    let count = unsafe { libc::recvmsg(fd, &raw mut message, libc::MSG_DONTWAIT) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    // The kernel populated the source sockaddr and bounded ancillary message list.
    let source = unsafe { socket2::SockAddr::new(address, message.msg_namelen) };
    let peer = source
        .as_socket()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid UDP source address"))?;
    let mut interface = None;
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const message) };
    while !cmsg.is_null() {
        let header = unsafe { &*cmsg };
        if header.cmsg_level == libc::IPPROTO_IP
            && header.cmsg_type == libc::IP_PKTINFO
            && header.cmsg_len >= unsafe { libc::CMSG_LEN(size_of::<libc::in_pktinfo>() as _) }
        {
            let info = unsafe {
                std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>())
            };
            interface = Some(info.ipi_ifindex);
        } else if header.cmsg_level == libc::IPPROTO_IPV6
            && header.cmsg_type == libc::IPV6_PKTINFO
            && header.cmsg_len >= unsafe { libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as _) }
        {
            let info = unsafe {
                std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in6_pktinfo>())
            };
            interface = Some(info.ipi6_ifindex);
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(&raw const message, cmsg) };
    }
    Ok(Received {
        len: count as usize,
        peer,
        interface,
        truncated: message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0,
    })
}

pub(crate) fn has_address(name: Option<&str>, expected: IpAddr) -> io::Result<bool> {
    let mut head = std::ptr::null_mut();
    // Safety: getifaddrs initializes the linked list, which is freed after iteration.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut current = head;
    let mut found = false;
    while !current.is_null() {
        // Safety: current and its non-null address belong to the live getifaddrs list.
        let entry = unsafe { &*current };
        let matches_name = name.is_none_or(|name| {
            unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_bytes() == name.as_bytes()
        });
        if matches_name && !entry.ifa_addr.is_null() {
            let family = i32::from(unsafe { (*entry.ifa_addr).sa_family });
            let address = match family {
                libc::AF_INET => {
                    let addr = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
                    Some(IpAddr::V4(std::net::Ipv4Addr::from(
                        addr.sin_addr.s_addr.to_ne_bytes(),
                    )))
                }
                libc::AF_INET6 => {
                    let addr = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in6>() };
                    let mut octets = addr.sin6_addr.s6_addr;
                    // Darwin can embed the scope index in link-local IPv6 addresses.
                    if octets[0] == 0xfe && octets[1] & 0xc0 == 0x80 {
                        octets[2] = 0;
                        octets[3] = 0;
                    }
                    Some(IpAddr::V6(std::net::Ipv6Addr::from(octets)))
                }
                _ => None,
            };
            if address == Some(expected) {
                found = true;
                break;
            }
        }
        current = entry.ifa_next;
    }
    unsafe {
        libc::freeifaddrs(head);
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scoped_ipv4_and_ipv6_udp_roundtrip() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let (socket, underlay) = Underlay::bind(address.parse().unwrap(), Some("lo0")).unwrap();
            underlay.check().unwrap();
            let peer = UdpSocket::bind(address).await.unwrap();
            peer.send_to(b"vxlan", socket.local_addr().unwrap())
                .await
                .unwrap();
            let mut buffer = [0; 16];
            let packet =
                tokio::time::timeout(Duration::from_secs(2), underlay.recv(&socket, &mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buffer[..packet.len], b"vxlan");
            assert_eq!(packet.interface, Some(interface_index("lo0").unwrap()));
            assert!(underlay.accepts(&packet));
            assert!(!packet.accepted_on(Some(u32::MAX)));
            underlay.check().unwrap(); // traffic counters must not alter link identity
        }
    }

    #[tokio::test]
    async fn rejects_missing_interface_and_mismatched_local_address() {
        assert!(Underlay::bind("0.0.0.0:0".parse().unwrap(), Some("no-vxlan-if")).is_err());
        assert!(!has_address(Some("lo0"), "192.0.2.123".parse().unwrap()).unwrap());
        assert!(has_address(Some("lo0"), "127.0.0.1".parse().unwrap()).unwrap());
    }

    #[tokio::test]
    async fn truncated_payload_is_never_accepted_for_decapsulation() {
        let (socket, underlay) =
            Underlay::bind("127.0.0.1:0".parse().unwrap(), Some("lo0")).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.send_to(&[0u8; 64], socket.local_addr().unwrap())
            .await
            .unwrap();
        let mut buffer = [0; 8];
        let packet =
            tokio::time::timeout(Duration::from_secs(2), underlay.recv(&socket, &mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert!(packet.truncated);
        assert!(!underlay.accepts(&packet));
    }
}
