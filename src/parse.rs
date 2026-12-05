//! Fast paths for parsing IP addresses and networks. Anything they do not accept goes through Python's
//! `ipaddress` instead, which decides what is valid.
use std::net::Ipv6Addr;

use crate::addr::Addr;

/// A network as its first and last address
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parsed {
    V4(u32, u32),
    V6(u128, u128),
}

/// Dotted quad parser. Rejects leading zeros and anything that is not exactly four octets, like `ipaddress`.
/// Anything else, like a prefix length or an IPv6 address, stops it at the first unexpected byte, so it
/// doubles as a single pass fast path for plain IPv4 addresses.
pub fn parse_v4(s: &[u8]) -> Option<u32> {
    let (mut ip, mut octet, mut digits, mut dots) = (0u32, 0u32, 0u32, 0u32);
    for &b in s {
        match b {
            b'0'..=b'9' => {
                if digits == 1 && octet == 0 {
                    return None;
                }
                octet = octet * 10 + u32::from(b - b'0');
                if octet > 255 {
                    return None;
                }
                digits += 1;
            }
            b'.' if digits > 0 && dots < 3 => {
                ip = ip << 8 | octet;
                (octet, digits, dots) = (0, 0, dots + 1);
            }
            _ => return None,
        }
    }
    (dots == 3 && digits > 0).then_some(ip << 8 | octet)
}

/// Parses plain addresses and networks with a numeric prefix length. Returns None for anything else,
/// including invalid input, so the caller can hand it to ipaddress, which decides what is valid and raises
/// its own `ValueError`. This keeps accepted input and error messages identical to `ipaddress`.
pub fn parse_fast(s: &str) -> Option<Parsed> {
    let (address, prefix) = match s.split_once('/') {
        Some((address, prefix)) => {
            if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (address, Some(prefix.parse::<u32>().ok()?))
        }
        None => (s, None),
    };
    if address.contains(':') {
        let prefix = prefix.unwrap_or(128);
        if prefix > 128 {
            return None;
        }
        let (first, last) = u128::from(address.parse::<Ipv6Addr>().ok()?).network(prefix);
        Some(Parsed::V6(first, last))
    } else {
        let prefix = prefix.unwrap_or(32);
        if prefix > 32 {
            return None;
        }
        let (first, last) = parse_v4(address.as_bytes())?.network(prefix);
        Some(Parsed::V4(first, last))
    }
}

/// Fast path for an (ip, cidr) pair with a plain address and a prefix length in range. Returns None for
/// anything else, which the caller parses as the "ip/cidr" string instead, so results do not change.
pub fn parse_pair_fast(ip: &str, cidr: i64) -> Option<Parsed> {
    if ip.contains('/') {
        return None;
    }
    let prefix = u32::try_from(cidr).ok()?;
    match parse_fast(ip)? {
        Parsed::V4(address, _) if prefix <= 32 => {
            let (first, last) = address.network(prefix);
            Some(Parsed::V4(first, last))
        }
        Parsed::V6(address, _) if prefix <= 128 => {
            let (first, last) = address.network(prefix);
            Some(Parsed::V6(first, last))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair_fast_path() {
        assert_eq!(parse_pair_fast("1.2.3.4", 24), Some(Parsed::V4(0x01020300, 0x010203ff)));
        assert_eq!(parse_pair_fast("::1", 128), Some(Parsed::V6(1, 1)));
        for (ip, cidr) in [("1.2.3.4", 33), ("1.2.3.4", -1), ("1.2.3.0/24", 24), ("nope", 8), ("::1", 129)] {
            assert_eq!(parse_pair_fast(ip, cidr), None, "{ip}/{cidr}");
        }
    }

    #[test]
    fn parsing() {
        assert_eq!(parse_fast("1.2.3.4"), Some(Parsed::V4(0x01020304, 0x01020304)));
        assert_eq!(parse_fast("1.2.3.4/24"), Some(Parsed::V4(0x01020300, 0x010203ff)));
        for bad in ["01.2.3.4", "1.2.3", "1.2.3.4/33", "1.2.3.4/", "1.2.3.4/+1", "1.2.3.4/255.0.0.0", " 1.2.3.4"] {
            assert_eq!(parse_fast(bad), None, "{bad}");
        }
    }
}
