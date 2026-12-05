//! Integer address math shared by IPv4 (u32) and IPv6 (u128), plus parsing and formatting.
use std::io::Write;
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
    fn write(self, out: &mut Vec<u8>);
    /// Which of the 2^BUCKET_BITS equal slices of the address space this address falls in
    fn bucket(self) -> usize;
    /// First address of a bucket
    fn bucket_start(bucket: usize) -> Self;
    /// Sorts ranges by their first address
    fn sort_ranges(ranges: &mut Vec<(Self, Self)>);
}

/// The address space is split in 2^BUCKET_BITS slices to narrow down binary searches
pub const BUCKET_BITS: u32 = 12;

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
            let alignment = if first == 0 {
                <$t>::BITS
            } else {
                first.trailing_zeros()
            };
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

        #[inline]
        fn bucket(self) -> usize {
            (self >> (<$t>::BITS - BUCKET_BITS)) as usize
        }

        #[inline]
        fn bucket_start(bucket: usize) -> Self {
            (bucket as $t) << (<$t>::BITS - BUCKET_BITS)
        }
    };
}

/// Decimal digits of every number up to 255 followed by a dot, and how many digits there are
const DECIMALS: [([u8; 4], u8); 256] = {
    let mut table = [([0u8; 4], 0u8); 256];
    let mut n = 0;
    while n < 256 {
        let (hundreds, tens, ones) = (
            b'0' + (n / 100) as u8,
            b'0' + (n / 10 % 10) as u8,
            b'0' + (n % 10) as u8,
        );
        table[n] = if n >= 100 {
            ([hundreds, tens, ones, b'.'], 3)
        } else if n >= 10 {
            ([tens, ones, b'.', 0], 2)
        } else {
            ([ones, b'.', 0, 0], 1)
        };
        n += 1;
    }
    table
};

impl Addr for u32 {
    impl_addr_math!(u32);

    #[inline]
    fn write(self, out: &mut Vec<u8>) {
        let mut buf = [0u8; 16];
        let mut len = 0;
        for shift in [24, 16, 8, 0] {
            let (digits, count) = DECIMALS[(self >> shift & 255) as usize];
            buf[len..len + 4].copy_from_slice(&digits);
            len += count as usize + 1;
        }
        out.extend_from_slice(&buf[..len - 1]);
    }

    fn sort_ranges(ranges: &mut Vec<(Self, Self)>) {
        let mut keys: Vec<u64> = ranges
            .iter()
            .map(|&(first, last)| u64::from(first) << 32 | u64::from(last))
            .collect();
        radix_sort(&mut keys, 32, 64);
        ranges.clear();
        ranges.extend(keys.into_iter().map(|key| ((key >> 32) as u32, key as u32)));
    }
}

impl Addr for u128 {
    impl_addr_math!(u128);

    #[inline]
    fn write(self, out: &mut Vec<u8>) {
        write!(out, "{}", Ipv6Addr::from(self)).expect("writing to a Vec cannot fail");
    }

    fn sort_ranges(ranges: &mut Vec<(Self, Self)>) {
        ranges.sort_unstable();
    }
}

/// Sorts integers by bits `low..high`, a byte per pass, with every pass's histogram counted in a single read.
/// Stable, so keys equal in those bits keep their order.
pub fn radix_sort(keys: &mut Vec<u64>, low: u32, high: u32) {
    let shifts: Vec<u32> = (low..high).step_by(8).collect();
    let mut counts = vec![[0u32; 256]; shifts.len()];
    for &key in keys.iter() {
        for (&shift, counts) in shifts.iter().zip(counts.iter_mut()) {
            counts[(key >> shift & 255) as usize] += 1;
        }
    }
    let mut scratch = vec![0u64; keys.len()];
    for (&shift, counts) in shifts.iter().zip(counts.iter_mut()) {
        // A pass where every key has the same byte would not move anything
        if counts.iter().any(|&count| count as usize == keys.len()) {
            continue;
        }
        let mut offset = 0;
        for count in counts.iter_mut() {
            (*count, offset) = (offset, offset + *count);
        }
        for &key in keys.iter() {
            let byte = (key >> shift & 255) as usize;
            scratch[counts[byte] as usize] = key;
            counts[byte] += 1;
        }
        std::mem::swap(keys, &mut scratch);
    }
}

/// Appends a number up to 255
#[inline]
pub fn push_decimal(out: &mut Vec<u8>, n: u32) {
    let (digits, count) = &DECIMALS[n as usize];
    out.extend_from_slice(&digits[..*count as usize]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parsed {
    V4(u32, u32),
    V6(u128, u128),
}

/// Dotted quad parser. Rejects leading zeros and anything that is not exactly four octets, like ipaddress.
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
    fn writes_like_std() {
        for address in [
            0u32, 1, 0x0a000001, 0x7f000001, 0xc0a80164, 0xffffffff, 0x01020304, 0x640a6409,
        ] {
            let mut out = Vec::new();
            address.write(&mut out);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                std::net::Ipv4Addr::from(address).to_string()
            );
        }
    }

    #[test]
    fn radix_sort_sorts_by_the_given_bits() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut keys: Vec<u64> = (0..10_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            })
            .collect();
        let mut expected = keys.clone();
        expected.sort_by_key(|key| key >> 32);
        radix_sort(&mut keys, 32, 64);
        assert_eq!(keys, expected);
    }

    #[test]
    fn pair_fast_path() {
        assert_eq!(
            parse_pair_fast("1.2.3.4", 24),
            Some(Parsed::V4(0x01020300, 0x010203ff))
        );
        assert_eq!(parse_pair_fast("::1", 128), Some(Parsed::V6(1, 1)));
        for (ip, cidr) in [
            ("1.2.3.4", 33),
            ("1.2.3.4", -1),
            ("1.2.3.0/24", 24),
            ("nope", 8),
            ("::1", 129),
        ] {
            assert_eq!(parse_pair_fast(ip, cidr), None, "{ip}/{cidr}");
        }
    }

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
        assert_eq!(
            parse_fast("1.2.3.4"),
            Some(Parsed::V4(0x01020304, 0x01020304))
        );
        assert_eq!(
            parse_fast("1.2.3.4/24"),
            Some(Parsed::V4(0x01020300, 0x010203ff))
        );
        for bad in [
            "01.2.3.4",
            "1.2.3",
            "1.2.3.4/33",
            "1.2.3.4/",
            "1.2.3.4/+1",
            "1.2.3.4/255.0.0.0",
            " 1.2.3.4",
        ] {
            assert_eq!(parse_fast(bad), None, "{bad}");
        }
    }
}
