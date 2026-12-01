//! Darwin kernel data-link events distinguish interface detach/attach even when
//! the kernel immediately reuses the same name, index and link address.
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};
use tokio::io::{Interest, unix::AsyncFd};

pub struct LinkEvents(AsyncFd<OwnedFd>);

// SIOCSKEVFILT = _IOW('e', 2, struct kev_request), public Darwin ABI.
const SET_FILTER: libc::c_ulong = 0x800c_6502;

impl LinkEvents {
    pub fn new() -> io::Result<Self> {
        let raw = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_RAW, libc::SYSPROTO_EVENT) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // Safety: raw was just allocated; this is its sole owner.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            || unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        // sys/kern_event.h: kev_request { vendor_code, kev_class, kev_subclass }.
        // KEV_VENDOR_APPLE=1, KEV_NETWORK_CLASS=1, KEV_DL_SUBCLASS=2.
        let filter = [1u32, 1, 2];
        if unsafe { libc::ioctl(raw, SET_FILTER, &raw const filter) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(AsyncFd::with_interest(fd, Interest::READABLE)?))
    }

    pub async fn monitor(&self, interface: &str) -> io::Result<()> {
        let mut buffer = [0; 4096];
        loop {
            let mut guard = self.0.readable().await?;
            let result = guard.try_io(|fd| {
                let count = unsafe {
                    libc::recv(
                        fd.as_raw_fd(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if count < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(count as usize)
                }
            });
            if let Ok(result) = result {
                let count = result?;
                if count == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "kernel link event stream closed",
                    ));
                }
                if lifecycle_event(&buffer[..count], interface) {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        format!(
                            "underlay {interface} attached or detached; rebuilding UDP transport"
                        ),
                    ));
                }
            }
        }
    }
}

fn lifecycle_event(message: &[u8], interface: &str) -> bool {
    // kern_event_msg has six u32 header words. net_event_data adds if_family,
    // if_unit and if_name[IFNAMSIZ]. Parse bytes rather than assuming alignment.
    let minimum = 24 + 8 + libc::IFNAMSIZ;
    if message.len() < minimum {
        return false;
    }
    let word = |offset| {
        u32::from_ne_bytes(
            message[offset..offset + 4]
                .try_into()
                .expect("bounded header word"),
        )
    };
    if word(0) as usize > message.len()
        || (word(0) as usize) < minimum
        || word(4) != 1
        || word(8) != 1
        || word(12) != 2
        || !matches!(word(20), 9..=11)
    {
        return false;
    }
    // KEV_DL_IF_ATTACHED=9, KEV_DL_IF_DETACHING=10, KEV_DL_IF_DETACHED=11.
    let bytes = &message[32..minimum];
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    let Ok(name) = std::str::from_utf8(&bytes[..end]) else {
        return false;
    };
    name == interface || format!("{name}{}", word(28)) == interface
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_selected_interface_lifecycle_events_invalidate_the_transport() {
        let mut event = vec![0; 24 + 8 + libc::IFNAMSIZ];
        let length = event.len() as u32;
        for (offset, value) in [(0, length), (4, 1), (8, 1), (12, 2), (20, 11), (28, 630)] {
            event[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
        }
        event[32..36].copy_from_slice(b"feth");
        assert!(lifecycle_event(&event, "feth630"));
        assert!(!lifecycle_event(&event, "feth631"));
        event[20..24].copy_from_slice(&1u32.to_ne_bytes());
        assert!(!lifecycle_event(&event, "feth630"));
        assert!(!lifecycle_event(&event[..10], "feth630"));
    }
}
