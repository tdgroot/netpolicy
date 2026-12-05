//! Integer address math shared by IPv4 (u32) and IPv6 (u128), plus parsing and formatting.
use std::fmt::Write;
use std::net::Ipv6Addr;

/// The address space is split in 2^BUCKET_BITS slices to narrow down binary searches
pub const BUCKET_BITS: u32 = 12;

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
    /// Which of the 2^BUCKET_BITS equal slices of the address space this address falls in
    fn bucket(self) -> usize;
    /// First address of a bucket
    fn bucket_start(bucket: usize) -> Self;
    /// Sorts networks by first address, then by size, and drops duplicates
    fn sort_networks(networks: &mut Vec<(Self, u8)>);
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

    fn sort_networks(networks: &mut Vec<(Self, u8)>) {
        // Packed into one integer, so a radix sort can do the work instead of comparisons
        let mut keys: Vec<u64> = networks
            .iter()
            .map(|&(first, host_bits)| u64::from(first) << 6 | u64::from(host_bits))
            .collect();
        radix_sort(&mut keys, 38);
        keys.dedup();
        networks.clear();
        networks.extend(
            keys.into_iter()
                .map(|key| ((key >> 6) as u32, (key & 63) as u8)),
        );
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

    fn sort_networks(networks: &mut Vec<(Self, u8)>) {
        networks.sort_unstable();
        networks.dedup();
    }
}

/// Sorts integers whose value fits in the lowest `bits` bits, a byte per pass, with every pass's
/// histogram counted in a single read
pub fn radix_sort(keys: &mut Vec<u64>, bits: u32) {
    let passes = bits.div_ceil(8) as usize;
    let mut counts = vec![[0u32; 256]; passes];
    for &key in keys.iter() {
        for (pass, counts) in counts.iter_mut().enumerate() {
            counts[(key >> (pass * 8) & 255) as usize] += 1;
        }
    }
    let mut scratch = vec![0u64; keys.len()];
    for (pass, counts) in counts.iter_mut().enumerate() {
        // A pass where every key has the same byte would not move anything
        if counts.iter().any(|&count| count as usize == keys.len()) {
            continue;
        }
        let mut offset = 0;
        for count in counts.iter_mut() {
            (*count, offset) = (offset, offset + *count);
        }
        for &key in keys.iter() {
            let byte = (key >> (pass * 8) & 255) as usize;
            scratch[counts[byte] as usize] = key;
            counts[byte] += 1;
        }
        std::mem::swap(keys, &mut scratch);
    }
}

/// IPv4 networks in the order of their string form, which is the order the policy is rendered in.
///
/// Python sorts the rendered networks as strings. For IPv4 that order follows from the octets alone: the
/// dot after an octet and the slash or end after the last one sort below every digit, so comparing two
/// networks as strings is the same as comparing their octets one by one by the string order of each
/// octet's decimal form, then the prefix length the same way, with "no prefix length" first. Each of those
/// fits in a few bits, so a network packs into one integer key that sorts in string order.
pub mod v4 {
    use std::sync::LazyLock;

    pub const KEY_BITS: u32 = 38;

    pub struct Tables {
        /// Position of each octet's decimal form among all of them in string order, and back
        rank: [u8; 256],
        unrank: [u8; 256],
        /// The same for the "/prefix" suffix, where prefix length 32 has no suffix and comes first
        prefix_rank: [u8; 33],
        prefix_unrank: [u8; 33],
        /// Decimal digits of every octet followed by a dot, and the number of digits
        digits: [([u8; 4], u8); 256],
    }

    static TABLES: LazyLock<Tables> = LazyLock::new(|| {
        let mut tables = Tables {
            rank: [0; 256],
            unrank: [0; 256],
            prefix_rank: [0; 33],
            prefix_unrank: [0; 33],
            digits: [([0; 4], 0); 256],
        };
        let mut octets: Vec<u8> = (0..=255).collect();
        octets.sort_by_key(|octet| octet.to_string());
        for (rank, &octet) in octets.iter().enumerate() {
            tables.rank[octet as usize] = rank as u8;
            tables.unrank[rank] = octet;
        }
        let mut prefixes: Vec<u8> = (0..=32).collect();
        prefixes.sort_by_key(|&prefix| {
            if prefix == 32 {
                String::new()
            } else {
                format!("/{prefix}")
            }
        });
        for (rank, &prefix) in prefixes.iter().enumerate() {
            tables.prefix_rank[prefix as usize] = rank as u8;
            tables.prefix_unrank[rank] = prefix;
        }
        for (octet, entry) in tables.digits.iter_mut().enumerate() {
            let text = format!("{octet}.");
            entry.0[..text.len()].copy_from_slice(text.as_bytes());
            entry.1 = text.len() as u8 - 1;
        }
        tables
    });

    pub fn tables() -> &'static Tables {
        &TABLES
    }

    impl Tables {
        /// Key of the network starting at `first` with `host_bits` host bits, see the module docs
        #[inline]
        pub fn key(&self, first: u32, host_bits: u8) -> u64 {
            let rank = |shift: u32| u64::from(self.rank[(first >> shift & 255) as usize]);
            let prefix = u64::from(self.prefix_rank[32 - host_bits as usize]);
            rank(24) << 30 | rank(16) << 22 | rank(8) << 14 | rank(0) << 6 | prefix
        }

        /// Rank of a key's first octet
        #[inline]
        pub fn first_octet_rank(key: u64) -> u64 {
            key >> 30
        }

        /// How many first octets sort below `text` when followed by their dot. An IPv6 network's string
        /// and an IPv4 one always differ within the IPv4 network's first octet and dot, since the IPv6 one
        /// has a colon or a hex letter there and the IPv4 one a dot, so this tells which IPv4 networks an
        /// IPv6 one sorts after.
        pub fn first_octets_below(&self, text: &[u8]) -> u64 {
            let (mut low, mut high) = (0usize, 256usize);
            while low < high {
                let middle = (low + high) / 2;
                let (digits, count) = &self.digits[self.unrank[middle] as usize];
                if &digits[..*count as usize + 1] < text {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            low as u64
        }

        /// Appends the network a key was made from, like Python's str() of it
        #[inline]
        pub fn write_key(&self, out: &mut Vec<u8>, key: u64) {
            // Built on the stack with fixed size copies, then appended in one go
            let mut buf = [0u8; 24];
            let mut len = 0;
            for shift in [30, 22, 14, 6] {
                let (digits, count) =
                    self.digits[self.unrank[(key >> shift & 255) as usize] as usize];
                buf[len..len + 4].copy_from_slice(&digits);
                len += count as usize + 1;
            }
            len -= 1;
            let prefix = self.prefix_unrank[(key & 63) as usize];
            if prefix != 32 {
                let (digits, count) = self.digits[prefix as usize];
                buf[len] = b'/';
                buf[len + 1..len + 5].copy_from_slice(&digits);
                len += count as usize + 1;
            }
            out.extend_from_slice(&buf[..len]);
        }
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
    fn v4_keys_sort_like_strings() {
        let mut networks: Vec<(u32, u8)> = Vec::new();
        for octet in [
            0u32, 1, 2, 9, 10, 19, 20, 25, 99, 100, 101, 199, 200, 249, 250, 255,
        ] {
            for host_bits in [0u8, 1, 8, 9, 22, 23, 24, 31, 32] {
                let first = (octet << 24 | octet << 16 | 1 << 8 | octet)
                    .network(32 - u32::from(host_bits))
                    .0;
                networks.push((first, host_bits));
            }
        }
        let tables = v4::tables();
        let text = |&(first, host_bits): &(u32, u8)| {
            let mut out = Vec::new();
            tables.write_key(&mut out, tables.key(first, host_bits));
            String::from_utf8(out).unwrap()
        };
        let mut by_key = networks.clone();
        by_key.sort_by_key(|&(first, host_bits)| tables.key(first, host_bits));
        let mut by_text = networks.clone();
        by_text.sort_by_key(text);
        assert_eq!(by_key, by_text);
        let mut expected = String::new();
        0x0a00_0000u32.write(&mut expected);
        expected.push_str("/8");
        assert_eq!(text(&(0x0a00_0000, 24)), expected);
        assert_eq!(text(&(0x01020304, 0)), "1.2.3.4");
    }

    #[test]
    fn radix_sort_sorts() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut keys: Vec<u64> = (0..10_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state & ((1 << 38) - 1)
            })
            .collect();
        let mut expected = keys.clone();
        expected.sort_unstable();
        radix_sort(&mut keys, 38);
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
