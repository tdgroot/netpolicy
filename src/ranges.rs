//! Range set operations on inclusive (first, last) integer ranges of one IP version, and rendering.
use crate::addr::{Addr, BUCKET_BITS, push_decimal, radix_sort, v4};

/// Sorted, non-overlapping ranges where touching ranges are joined. Starts and ends live in separate
/// vectors so the ends can be binary searched.
pub struct Merged<A: Addr> {
    starts: Vec<A>,
    ends: Vec<A>,
    /// For every bucket of the address space, the index of the first range that ends in or after it.
    /// Narrows every lookup down to the few ranges near one bucket.
    buckets: Vec<u32>,
}

impl<A: Addr> Merged<A> {
    pub fn new(ranges: &[(A, A)]) -> Self {
        let mut sorted = ranges.to_vec();
        sorted.sort_unstable();
        Self::from_sorted(sorted)
    }

    /// Merges ranges which are already sorted by their first address
    pub fn from_sorted(ranges: impl IntoIterator<Item = (A, A)>) -> Self {
        let (mut starts, mut ends) = (Vec::new(), Vec::<A>::new());
        for (first, last) in ranges {
            if let Some(end) = ends.last_mut() {
                // An end at the top of the address space touches everything after it
                if end.checked_inc().is_none_or(|next| first <= next) {
                    if last > *end {
                        *end = last;
                    }
                    continue;
                }
            }
            starts.push(first);
            ends.push(last);
        }
        let mut buckets = Vec::with_capacity(1 << BUCKET_BITS);
        let mut index = 0;
        for bucket in 0..1 << BUCKET_BITS {
            let bucket_start = A::bucket_start(bucket);
            while index < ends.len() && ends[index] < bucket_start {
                index += 1;
            }
            buckets.push(index as u32);
        }
        Merged { starts, ends, buckets }
    }

    pub fn iter(&self) -> impl Iterator<Item = (A, A)> + '_ {
        self.starts.iter().copied().zip(self.ends.iter().copied())
    }

    /// Index of the first range that ends at or after `address`, or the number of ranges if none does
    #[inline]
    fn first_ending_from(&self, address: A) -> usize {
        let bucket = address.bucket();
        let low = self.buckets[bucket] as usize;
        // The first range ending in or after the next bucket ends after `address` too, so the answer is
        // at most that one
        let count = self.ends.len();
        let high = self.buckets.get(bucket + 1).map_or(count, |&next| (next as usize + 1).min(count));
        low + self.ends[low..high].partition_point(|&end| end < address)
    }

    #[inline]
    pub fn overlaps(&self, first: A, last: A) -> bool {
        let index = self.first_ending_from(first);
        index < self.starts.len() && self.starts[index] <= last
    }

    /// Index range of the merged ranges overlapping first..=last
    #[inline]
    fn overlapping(&self, first: A, last: A) -> Option<std::ops::RangeInclusive<usize>> {
        let lowest = self.first_ending_from(first);
        if lowest == self.starts.len() || self.starts[lowest] > last {
            return None;
        }
        let mut highest = lowest;
        while highest + 1 < self.starts.len() && self.starts[highest + 1] <= last {
            highest += 1;
        }
        Some(lowest..=highest)
    }

    /// Carves these ranges out of every given range separately, so a blocked range covered partly keeps
    /// the rest of its addresses and one covered fully disappears. Given ranges are not merged with each
    /// other, which keeps the output identical to the Python implementation.
    pub fn carve_out_of(&self, ranges: &[(A, A)]) -> Vec<(A, A)> {
        let mut remaining = Vec::with_capacity(ranges.len());
        for &(first, last) in ranges {
            let Some(overlapping) = self.overlapping(first, last) else {
                remaining.push((first, last));
                continue;
            };
            let mut cursor = first;
            let mut reaches_end = false;
            for i in overlapping {
                if self.starts[i] > cursor {
                    remaining.push((cursor, self.starts[i].dec()));
                }
                match self.ends[i].checked_inc() {
                    Some(next) => cursor = cursor.max(next),
                    None => {
                        // Excluded up to the top of the address space, nothing after it remains
                        reaches_end = true;
                        break;
                    }
                }
            }
            if !reaches_end && cursor <= last {
                remaining.push((cursor, last));
            }
        }
        remaining
    }
}

/// Splits ranges into the smallest set of networks covering them, as (first address, host bits).
/// Same networks as ipaddress.summarize_address_range.
pub fn summarize<A: Addr>(ranges: &[(A, A)], networks: &mut Vec<(A, u8)>) {
    for &(mut first, last) in ranges {
        loop {
            let host_bits = A::block_host_bits(first, last);
            networks.push((first, host_bits as u8));
            let block_last = A::block_last(first, host_bits);
            match block_last.checked_inc() {
                Some(next) if block_last < last => first = next,
                _ => break,
            }
        }
    }
}

#[inline]
fn network_last<A: Addr>((first, host_bits): (A, u8)) -> A {
    A::block_last(first, u32::from(host_bits))
}

/// Appends a network like Python's str() of it: a plain IP for a single address, CIDR notation otherwise
fn write_network<A: Addr>(buf: &mut String, (first, host_bits): (A, u8)) {
    first.write(buf);
    if host_bits != 0 {
        buf.push('/');
        push_decimal(buf, A::BITS - u32::from(host_bits));
    }
}

pub fn network_string<A: Addr>(network: (A, u8)) -> String {
    let mut text = String::with_capacity(43);
    write_network(&mut text, network);
    text
}

/// The networks of a policy for one IP version, with what is needed to answer which of them an allowlist
/// touches
pub struct Networks<A: Addr> {
    /// Unique networks as (first address, host bits), sorted by first address, then by size
    sorted: Vec<(A, u8)>,
    /// Every host bit count above zero that occurs
    host_bits: Vec<u8>,
    /// Union of all networks, for a quick check whether an allowlist touches any of them
    coverage: Merged<A>,
}

impl<A: Addr> Networks<A> {
    pub fn new(mut networks: Vec<(A, u8)>) -> Self {
        A::sort_networks(&mut networks);
        let mut seen = [false; 129];
        for &(_, host_bits) in &networks {
            seen[host_bits as usize] = true;
        }
        let host_bits = (1..=128).filter(|&bits| seen[bits as usize]).collect();
        let coverage = Merged::from_sorted(networks.iter().map(|&network| (network.0, network_last(network))));
        Networks { sorted: networks, host_bits, coverage }
    }

    pub fn sorted(&self) -> &[(A, u8)] {
        &self.sorted
    }

    pub fn overlaps_any(&self, ranges: &[(A, A)]) -> bool {
        ranges.iter().any(|&(first, last)| self.coverage.overlaps(first, last))
    }

    /// The networks overlapping any of the given ranges. Networks are aligned blocks, so one overlapping
    /// first..=last either starts inside it, or starts before it and contains `first`. There is only one
    /// candidate of the latter per network size: `first` with its host bits cleared.
    pub fn overlapping(&self, ranges: &Merged<A>) -> Vec<(A, u8)> {
        let mut found = Vec::new();
        for (first, last) in ranges.iter() {
            if !self.coverage.overlaps(first, last) {
                continue;
            }
            let low = self.sorted.partition_point(|&(start, _)| start < first);
            let high = self.sorted.partition_point(|&(start, _)| start <= last);
            found.extend_from_slice(&self.sorted[low..high]);
            for &host_bits in &self.host_bits {
                let candidate = (first.network(A::BITS - u32::from(host_bits)).0, host_bits);
                if candidate.0 < first && self.sorted.binary_search(&candidate).is_ok() {
                    found.push(candidate);
                }
            }
        }
        found.sort_unstable();
        found.dedup();
        found
    }
}

/// The comma-separated networks of a policy, with the offset where each one starts
pub struct Rendered {
    pub text: String,
    pub offsets: Vec<u32>,
}

#[derive(Default)]
struct Writer {
    bytes: Vec<u8>,
    offsets: Vec<u32>,
}

impl Writer {
    #[inline]
    fn begin(&mut self) {
        if !self.bytes.is_empty() {
            self.bytes.push(b',');
        }
        self.offsets.push(self.bytes.len() as u32);
    }

    fn push(&mut self, network: &[u8]) {
        self.begin();
        self.bytes.extend_from_slice(network);
    }
}

/// Renders unique networks sorted as strings and comma-separated, like ",".join(sorted(networks)) in
/// Python. IPv4 networks are sorted by their integer key and the few IPv6 networks as strings, then each
/// IPv6 network is placed by the first octet of the IPv4 networks around it.
pub fn render(ipv4: &[(u32, u8)], ipv6: &[(u128, u8)]) -> Rendered {
    let tables = v4::tables();
    let mut keys: Vec<u64> = ipv4.iter().map(|&(first, host_bits)| tables.key(first, host_bits)).collect();
    radix_sort(&mut keys, v4::KEY_BITS);
    let mut ipv6_text: Vec<String> = ipv6.iter().map(|&network| network_string(network)).collect();
    ipv6_text.sort_unstable();
    let ipv6_positions: Vec<usize> = ipv6_text
        .iter()
        .map(|text| {
            let below = tables.first_octets_below(text.as_bytes());
            keys.partition_point(|&key| v4::Tables::first_octet_rank(key) < below)
        })
        .collect();

    let count = keys.len() + ipv6_text.len();
    let mut writer = Writer { bytes: Vec::with_capacity(count * 15), offsets: Vec::with_capacity(count) };
    let mut ipv6 = ipv6_text.iter().zip(ipv6_positions).peekable();
    for (index, key) in keys.into_iter().enumerate() {
        while let Some((text, _)) = ipv6.next_if(|&(_, position)| position == index) {
            writer.push(text.as_bytes());
        }
        writer.begin();
        tables.write_key(&mut writer.bytes, key);
    }
    for (text, _) in ipv6 {
        writer.push(text.as_bytes());
    }
    Rendered {
        text: String::from_utf8(writer.bytes).expect("rendered networks are ASCII"),
        offsets: writer.offsets,
    }
}

/// Returns `text`, as rendered with `offsets`, with the `removed` networks taken out and the `added` ones
/// inserted where they sort. Added networks that are already in `text` and not removed are not repeated.
pub fn splice(text: &str, offsets: &[u32], removed: &[String], mut added: Vec<String>) -> String {
    let count = offsets.len();
    let end = |index: usize| offsets.get(index + 1).map_or(text.len(), |&next| next as usize - 1);
    let entry = |index: usize| &text[offsets[index] as usize..end(index)];
    let find = |network: &str| {
        let (mut low, mut high) = (0, count);
        while low < high {
            let middle = (low + high) / 2;
            match entry(middle).cmp(network) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Ok(middle),
            }
        }
        Err(low)
    };

    let mut removals: Vec<usize> = removed
        .iter()
        .map(|network| find(network).expect("a removed network is part of the rendered policy"))
        .collect();
    removals.sort_unstable();
    removals.dedup();
    added.sort_unstable();
    added.dedup();
    let mut insertions = Vec::with_capacity(added.len());
    for network in &added {
        match find(network) {
            Ok(index) if removals.binary_search(&index).is_err() => {}
            Ok(index) | Err(index) => insertions.push((index, network.as_str())),
        }
    }

    let mut out = String::with_capacity(text.len() + added.iter().map(|network| network.len() + 1).sum::<usize>());
    let mut emit = |piece: &str| {
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(piece);
    };
    let (mut cursor, mut removal, mut insertion) = (0, 0, 0);
    loop {
        let next_removal = removals.get(removal).copied().unwrap_or(count);
        let next_insertion = insertions.get(insertion).map_or(count, |&(index, _)| index);
        let stop = next_removal.min(next_insertion);
        if stop > cursor {
            // Copy the untouched networks in between in one go, commas included
            emit(&text[offsets[cursor] as usize..end(stop - 1)]);
            cursor = stop;
        }
        while insertion < insertions.len() && insertions[insertion].0 == cursor {
            emit(insertions[insertion].1);
            insertion += 1;
        }
        if removal < removals.len() && removals[removal] == cursor {
            removal += 1;
            cursor += 1;
            continue;
        }
        if cursor == count {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format(ranges: &[(u32, u32)]) -> String {
        let mut networks = Vec::new();
        summarize(ranges, &mut networks);
        let networks = Networks::new(networks);
        render(networks.sorted(), &[]).text
    }

    #[test]
    fn carve_and_format() {
        // blocked 9.9.9.0/24, allowed 9.9.9.5
        let blocked = [(0x09090900u32, 0x090909ff)];
        let allowed = Merged::new(&[(0x09090905u32, 0x09090905)]);
        let remaining = allowed.carve_out_of(&blocked);
        assert_eq!(
            format(&remaining),
            "9.9.9.0/30,9.9.9.128/25,9.9.9.16/28,9.9.9.32/27,9.9.9.4,9.9.9.6/31,9.9.9.64/26,9.9.9.8/29"
        );
    }

    #[test]
    fn address_space_edges() {
        assert_eq!(format(&[(0, u32::MAX)]), "0.0.0.0/0");
        let allowed = Merged::new(&[(u32::MAX - 1, u32::MAX)]);
        assert_eq!(format(&allowed.carve_out_of(&[(u32::MAX - 3, u32::MAX)])), "255.255.255.252/31");
        let everything = Merged::new(&[(0u32, u32::MAX)]);
        assert!(everything.carve_out_of(&[(5, 10)]).is_empty());
    }

    #[test]
    fn overlapping_networks_include_enclosing_ones() {
        let networks = Networks::new(vec![(0x0a000000u32, 24), (0x0a000005, 0), (0x0b000000, 0)]);
        let allowed = Merged::new(&[(0x0a000005u32, 0x0a000006)]);
        assert_eq!(networks.overlapping(&allowed), vec![(0x0a000000, 24), (0x0a000005, 0)]);
        assert!(networks.overlapping(&Merged::new(&[(0x0c000000u32, 0x0c0000ff)])).is_empty());
    }

    #[test]
    fn splice_replaces_and_inserts() {
        let rendered = render(&[(0x01020304, 0), (0x05060708, 0), (0x09090900, 8)], &[]);
        assert_eq!(rendered.text, "1.2.3.4,5.6.7.8,9.9.9.0/24");
        let spliced = splice(
            &rendered.text,
            &rendered.offsets,
            &["9.9.9.0/24".into()],
            vec!["9.9.9.128/25".into(), "1.2.3.4".into(), "0.0.0.1".into()],
        );
        assert_eq!(spliced, "0.0.0.1,1.2.3.4,5.6.7.8,9.9.9.128/25");
        assert_eq!(splice("", &[], &[], vec!["1.1.1.1".into()]), "1.1.1.1");
        assert_eq!(splice(&rendered.text, &rendered.offsets, &["1.2.3.4".into()], vec![]), "5.6.7.8,9.9.9.0/24");
    }
}
