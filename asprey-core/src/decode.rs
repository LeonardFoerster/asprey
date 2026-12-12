//! Turn a fixed-size kernel event into strings. Connect addresses are the
//! raw `sockaddr` bytes the probe copied, not a formatted string.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr;

use asprey_common::Event;

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

pub fn event_from_bytes(bytes: &[u8]) -> Option<Event> {
    if bytes.len() < size_of::<Event>() {
        return None;
    }
    let mut event = Event::new();
    // Safety: `Event` is repr(C) with no padding, and `bytes` is at least
    // `size_of::<Event>()`. The copy does not interpret the bytes.
    unsafe {
        ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            ptr::from_mut(&mut event).cast::<u8>(),
            size_of::<Event>(),
        );
    }
    Some(event)
}

pub fn bytes_to_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

pub fn format_sockaddr(bytes: &[u8]) -> String {
    if bytes.len() < 2 {
        return String::new();
    }
    let family = u16::from_le_bytes([bytes[0], bytes[1]]);
    match family {
        AF_INET if bytes.len() >= 8 => {
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            format!("{ip}:{port}")
        }
        AF_INET6 if bytes.len() >= 24 => {
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&bytes[8..24]);
            format!("[{}]:{port}", Ipv6Addr::from(addr))
        }
        AF_UNIX => {
            let path = bytes_to_string(&bytes[2..]);
            format!("unix:{path}")
        }
        other => format!("af{other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asprey_common::KIND_CONNECT;

    #[test]
    fn event_bytes_roundtrip() {
        let mut event = Event::new();
        event.pid = 42;
        event.kind = asprey_common::KIND_OPEN;
        event.target[..4].copy_from_slice(b"/tmp");
        let mut bytes = [0u8; 256];
        unsafe {
            ptr::copy_nonoverlapping(
                ptr::from_ref(&event).cast::<u8>(),
                bytes.as_mut_ptr(),
                size_of::<Event>(),
            );
        }
        let back = event_from_bytes(&bytes).unwrap();
        assert_eq!(back.pid, 42);
        assert_eq!(bytes_to_string(&back.target), "/tmp");
        assert!(event_from_bytes(&[0, 1, 2]).is_none());
    }

    #[test]
    fn formats_ipv4_ipv6_and_unix() {
        let mut inet = [0u8; 16];
        inet[0] = 2;
        inet[2] = 0x01;
        inet[3] = 0xbb;
        inet[4] = 1;
        inet[5] = 2;
        inet[6] = 3;
        inet[7] = 4;
        assert_eq!(format_sockaddr(&inet), "1.2.3.4:443");

        let mut inet6 = [0u8; 28];
        inet6[0] = 10;
        inet6[2] = 0x00;
        inet6[3] = 80;
        inet6[8] = 0x20;
        inet6[9] = 0x01;
        inet6[23] = 1;
        assert_eq!(format_sockaddr(&inet6), "[2001::1]:80");

        let mut unix = [0u8; 32];
        unix[0] = 1;
        unix[2..11].copy_from_slice(b"/tmp/sock");
        assert_eq!(format_sockaddr(&unix), "unix:/tmp/sock");

        let mut event = Event::new();
        event.kind = KIND_CONNECT;
        event.target[..16].copy_from_slice(&inet);
        assert_eq!(format_sockaddr(&event.target), "1.2.3.4:443");
    }
}
