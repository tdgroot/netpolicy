//! Range set operations on inclusive (first, last) integer ranges of one IP version, and rendering.
use crate::addr::{Addr, BUCKET_BITS, push_decimal};

/// Sorted, non-overlapping ranges where touching ranges are joined. Starts and ends live in separate
/// vectors so the ends can be binary searched.
pub struct RangeSet<A: Addr> {
    starts: Vec<A>,
    ends: Vec<A>,
    /// For every bucket of the address space, the index of the first range that ends in or after it.
    /// Narrows every lookup down to the few ranges near one bucket.
    buckets: Vec<u32>,
}

impl<A: Addr> RangeSet<A> {
    pub fn new(mut ranges: Vec<(A, A)>) -> Self {
        A::sort_ranges(&mut ranges);
        Self::from_sorted(ranges)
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
            buckets.push(u32::try_from(index).expect("fewer than 2^32 ranges"));
        }
        RangeSet { starts, ends, buckets }
    }

    pub fn len(&self) -> usize {
        self.starts.len()
    }

    pub fn get(&self, index: usize) -> (A, A) {
        (self.starts[index], self.ends[index])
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
    fn overlaps(&self, first: A, last: A) -> bool {
        let index = self.first_ending_from(first);
        index < self.starts.len() && self.starts[index] <= last
    }

    pub fn overlaps_any(&self, ranges: &[(A, A)]) -> bool {
        ranges.iter().any(|&(first, last)| self.overlaps(first, last))
    }

    /// Index range of the ranges overlapping `first..=last`
    #[inline]
    pub fn overlapping(&self, first: A, last: A) -> Option<std::ops::RangeInclusive<usize>> {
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

    /// Carves these ranges out of each given range, so a range covered partly keeps the rest of its
    /// addresses and one covered fully disappears. Sorted, non-overlapping input gives sorted,
    /// non-overlapping output.
    pub fn carve_out_of(&self, ranges: impl IntoIterator<Item = (A, A)>) -> Vec<(A, A)> {
        let ranges = ranges.into_iter();
        let mut remaining = Vec::with_capacity(ranges.size_hint().0);
        for (first, last) in ranges {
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
                let Some(next) = self.ends[i].checked_inc() else {
                    // Excluded up to the top of the address space, nothing after it remains
                    reaches_end = true;
                    break;
                };
                cursor = cursor.max(next);
            }
            if !reaches_end && cursor <= last {
                remaining.push((cursor, last));
            }
        }
        remaining
    }

    /// These ranges without the addresses in `excluded`
    pub fn without(&self, excluded: &RangeSet<A>) -> RangeSet<A> {
        // Carving only removes addresses, so what remains stays sorted and nothing touches
        RangeSet::from_sorted(excluded.carve_out_of(self.iter()))
    }
}

/// Appends the smallest set of networks covering `first..=last`, comma-separated, like
/// `ipaddress.summarize_address_range`. A network holding one address is written as a plain IP.
pub fn write_range<A: Addr>(out: &mut Vec<u8>, (mut first, last): (A, A)) {
    loop {
        let host_bits = A::block_host_bits(first, last);
        first.write_to(out);
        if host_bits != 0 {
            out.push(b'/');
            push_decimal(out, u8::try_from(A::BITS - host_bits).expect("prefix lengths are at most 128"));
        }
        let block_last = A::block_last(first, host_bits);
        match block_last.checked_inc() {
            Some(next) if block_last < last => {
                first = next;
                out.push(b',');
            }
            _ => break,
        }
    }
}

/// The comma-separated networks of a policy, with the offset where the networks of each range start
pub struct Rendered {
    pub text: Vec<u8>,
    pub offsets: Vec<u32>,
}

fn render_into<A: Addr>(ranges: &RangeSet<A>, rendered: &mut Rendered) {
    for range in ranges.iter() {
        if !rendered.text.is_empty() {
            rendered.text.push(b',');
        }
        rendered.offsets.push(u32::try_from(rendered.text.len()).expect("rendered policy under 4 GiB"));
        write_range(&mut rendered.text, range);
    }
}

/// Renders the networks covering the ranges in numeric order, IPv4 before IPv6
pub fn render(ipv4: &RangeSet<u32>, ipv6: &RangeSet<u128>) -> Rendered {
    let count = ipv4.len() + ipv6.len();
    let mut rendered = Rendered { text: Vec::with_capacity(count * 16), offsets: Vec::with_capacity(count) };
    render_into(ipv4, &mut rendered);
    render_into(ipv6, &mut rendered);
    rendered
}

/// The pieces of `text`, as rendered with `offsets`, with the networks of some ranges replaced. Each
/// replacement is a range index, in increasing order, with the networks to put in its place, possibly none.
/// Joining the pieces with commas gives the new text.
pub fn splice<'a>(text: &'a [u8], offsets: &[u32], replacements: &'a [(usize, Vec<u8>)]) -> Vec<&'a [u8]> {
    let end = |index: usize| offsets.get(index + 1).map_or(text.len(), |&next| next as usize - 1);
    let mut pieces = Vec::with_capacity(2 * replacements.len() + 1);
    let mut next = 0;
    for (index, networks) in replacements {
        if *index > next {
            // The untouched ranges in between, commas included
            pieces.push(&text[offsets[next] as usize..end(index - 1)]);
        }
        if !networks.is_empty() {
            pieces.push(networks.as_slice());
        }
        next = index + 1;
    }
    if next < offsets.len() {
        pieces.push(&text[offsets[next] as usize..]);
    }
    pieces
}

/// Length of the pieces joined with commas
pub fn joined_len(pieces: &[&[u8]]) -> usize {
    pieces.iter().map(|piece| piece.len()).sum::<usize>() + pieces.len().saturating_sub(1)
}

/// Writes the pieces into `buffer`, separated by commas. `buffer` must be `joined_len(pieces)` long.
pub fn join_into(pieces: &[&[u8]], buffer: &mut [u8]) {
    let mut at = 0;
    for (index, piece) in pieces.iter().enumerate() {
        if index > 0 {
            buffer[at] = b',';
            at += 1;
        }
        buffer[at..at + piece.len()].copy_from_slice(piece);
        at += piece.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format(ranges: Vec<(u32, u32)>) -> String {
        String::from_utf8(render(&RangeSet::new(ranges), &RangeSet::new(Vec::new())).text).unwrap()
    }

    #[test]
    fn carve_and_format() {
        // blocked 9.9.9.0/24, allowed 9.9.9.5
        let blocked = RangeSet::new(vec![(0x09090900u32, 0x090909ff)]);
        let allowed = RangeSet::new(vec![(0x09090905u32, 0x09090905)]);
        assert_eq!(
            format(blocked.without(&allowed).iter().collect()),
            "9.9.9.0/30,9.9.9.4,9.9.9.6/31,9.9.9.8/29,9.9.9.16/28,9.9.9.32/27,9.9.9.64/26,9.9.9.128/25"
        );
    }

    #[test]
    fn merges_nested_and_touching_ranges() {
        // 1.2.2.0/24, 1.2.3.0/24 and 1.2.3.4 inside it make 1.2.2.0/23
        let ranges = vec![(0x01020304, 0x01020304), (0x01020300, 0x010203ff), (0x01020200, 0x010202ff)];
        assert_eq!(format(ranges), "1.2.2.0/23");
    }

    #[test]
    fn address_space_edges() {
        assert_eq!(format(vec![(0, u32::MAX)]), "0.0.0.0/0");
        let allowed = RangeSet::new(vec![(u32::MAX - 1, u32::MAX)]);
        let blocked = RangeSet::new(vec![(u32::MAX - 3, u32::MAX)]);
        assert_eq!(format(blocked.without(&allowed).iter().collect()), "255.255.255.252/31");
        let everything = RangeSet::new(vec![(0u32, u32::MAX)]);
        assert!(everything.carve_out_of([(5, 10)]).is_empty());
    }

    #[test]
    fn splice_replaces_ranges() {
        let ranges = vec![(0x01020304, 0x01020304), (0x05060708, 0x05060709), (0x09090900, 0x090909ff)];
        let ranges = RangeSet::new(ranges);
        let rendered = render(&ranges, &RangeSet::new(Vec::new()));
        assert_eq!(rendered.text, b"1.2.3.4,5.6.7.8/31,9.9.9.0/24");
        let join = |replacements: &[(usize, Vec<u8>)]| {
            let pieces = splice(&rendered.text, &rendered.offsets, replacements);
            let mut buffer = vec![0; joined_len(&pieces)];
            join_into(&pieces, &mut buffer);
            buffer
        };
        assert_eq!(join(&[(1, b"5.6.7.9".to_vec())]), b"1.2.3.4,5.6.7.9,9.9.9.0/24");
        assert_eq!(join(&[(0, Vec::new()), (2, b"9.9.9.128/25".to_vec())]), b"5.6.7.8/31,9.9.9.128/25");
        assert_eq!(join(&[(0, Vec::new()), (1, Vec::new()), (2, Vec::new())]), b"");
        assert_eq!(join(&[]), rendered.text);
    }
}
