//! Integer address math shared by IPv4 (u32) and IPv6 (u128), plus parsing and formatting.
use std::fmt::Write;
use std::net::Ipv6Addr;

pub trait Addr: Copy + Ord + Send + Sync + 'static {
    const BITS: u32;

    fn checked_inc(self) -> Option<Self>;
    fn dec(self) -> Self;
    /// First and last address of the network with the given prefix length, host bits dropped
    fn network(self, prefix: u32) -> (Self, Self);
    /// Host bits of the biggest network starting at `first` which is aligned on its size and ends at or
    /// before `last`. Same rule as ipaddress.summarize_address_range.
    fn block_host_bits(first: Self, last: Self) -> u32;
    /// Last address of the network of 2^host_bits addresses starting at `first`
    fn block_last(first: Self, host_bits: u32) -> Self;
    /// Appends the address formatted like Python's str(ipaddress.ip_address(...))
    fn write(self, buf: &mut String);
}

macro_rules! impl_addr_math {
    ($t:ty) => {
        const BITS: u32 = <$t>::BITS;

        #[inline]
        fn checked_inc(self) -> Option<Self> {
            self.checked_add(1)
        }

        #[inline]
        fn dec(self) -> Self {
            self - 1
        }

        #[inline]
        fn network(self, prefix: u32) -> (Self, Self) {
            let host_mask = <$t>::MAX.checked_shr(prefix).unwrap_or(0);
            (self & !host_mask, self | host_mask)
        }

        #[inline]
        fn block_host_bits(first: Self, last: Self) -> u32 {
            let alignment = if first == 0 { <$t>::BITS } else { first.trailing_zeros() };
            let span = last - first;
            let fits = if span == <$t>::MAX {
                <$t>::BITS
            } else {
                <$t>::BITS - 1 - (span + 1).leading_zeros()
            };
            alignment.min(fits)
        }

        #[inline]
        fn block_last(first: Self, host_bits: u32) -> Self {
            first | <$t>::MAX.checked_shr(<$t>::BITS - host_bits).unwrap_or(0)
        }
    };
}

impl Addr for u32 {
    impl_addr_math!(u32);

    #[inline]
    fn write(self, buf: &mut String) {
        push_decimal(buf, self >> 24);
        buf.push('.');
        push_decimal(buf, self >> 16 & 255);
        buf.push('.');
        push_decimal(buf, self >> 8 & 255);
        buf.push('.');
        push_decimal(buf, self & 255);
    }
}

impl Addr for u128 {
    impl_addr_math!(u128);

    #[inline]
    fn write(self, buf: &mut String) {
        // Rust compresses the longest run of zero groups and prints IPv4-mapped addresses as
        // ::ffff:a.b.c.d, which matches Python 3.13 and newer. The test suite checks this against ipaddress.
        write!(buf, "{}", Ipv6Addr::from(self)).expect("writing to a String cannot fail");
    }
}

/// Appends a number up to 999
#[inline]
pub fn push_decimal(buf: &mut String, n: u32) {
    if n >= 100 {
        buf.push(char::from(b'0' + (n / 100) as u8));
    }
    if n >= 10 {
        buf.push(char::from(b'0' + (n / 10 % 10) as u8));
    }
    buf.push(char::from(b'0' + (n % 10) as u8));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parsed {
    V4(u32, u32),
    V6(u128, u128),
}

/// Dotted quad parser. Rejects leading zeros and anything that is not exactly four octets, like ipaddress.
fn parse_v4(s: &[u8]) -> Option<u32> {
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
/// its own ValueError. This keeps accepted input and error messages identical to ipaddress.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_edges() {
        assert_eq!(0x01020304u32.network(24), (0x01020300, 0x010203ff));
        assert_eq!(0x01020304u32.network(32), (0x01020304, 0x01020304));
        assert_eq!(0x01020304u32.network(0), (0, u32::MAX));
        assert_eq!(5u128.network(0), (0, u128::MAX));
    }

    #[test]
    fn blocks() {
        assert_eq!(u32::block_host_bits(0, u32::MAX), 32);
        assert_eq!(u32::block_last(0, 32), u32::MAX);
        assert_eq!(u32::block_host_bits(1, 8), 0);
        assert_eq!(u32::block_host_bits(4, 8), 2);
        assert_eq!(u128::block_host_bits(0, u128::MAX), 128);
        assert_eq!(u128::block_last(16, 0), 16);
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
