//! Range set operations on inclusive (first, last) integer ranges of one IP version.
use crate::addr::{Addr, push_decimal};

/// Sorted, non-overlapping ranges where touching ranges are joined. Starts and ends live in separate
/// vectors so the starts can be binary searched.
#[derive(Default)]
pub struct Merged<A: Addr> {
    starts: Vec<A>,
    ends: Vec<A>,
}

impl<A: Addr> Merged<A> {
    pub fn new(ranges: &[(A, A)]) -> Self {
        let mut sorted = ranges.to_vec();
        sorted.sort_unstable();
        let mut merged: Merged<A> = Merged { starts: Vec::new(), ends: Vec::new() };
        for (first, last) in sorted {
            if let Some(end) = merged.ends.last_mut() {
                // An end at the top of the address space touches everything after it
                if end.checked_inc().is_none_or(|next| first <= next) {
                    if last > *end {
                        *end = last;
                    }
                    continue;
                }
            }
            merged.starts.push(first);
            merged.ends.push(last);
        }
        merged
    }

    /// Index range of the merged ranges overlapping first..=last
    #[inline]
    fn overlapping(&self, first: A, last: A) -> Option<std::ops::RangeInclusive<usize>> {
        let after = self.starts.partition_point(|&start| start <= last);
        if after == 0 || self.ends[after - 1] < first {
            return None;
        }
        let mut lowest = after - 1;
        while lowest > 0 && self.ends[lowest - 1] >= first {
            lowest -= 1;
        }
        Some(lowest..=after - 1)
    }

    pub fn overlaps_any(&self, ranges: &[(A, A)]) -> bool {
        ranges.iter().any(|&(first, last)| self.overlapping(first, last).is_some())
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

/// Writes the smallest set of networks covering each range into `buf`, recording where each one starts
/// and ends. A network holding one address is written as a plain IP, others in CIDR notation.
pub fn format_into<A: Addr>(ranges: &[(A, A)], buf: &mut String, spans: &mut Vec<(usize, usize)>) {
    for &(mut first, last) in ranges {
        loop {
            let host_bits = A::block_host_bits(first, last);
            let start = buf.len();
            first.write(buf);
            if host_bits != 0 {
                buf.push('/');
                push_decimal(buf, A::BITS - host_bits);
            }
            spans.push((start, buf.len()));
            let block_last = A::block_last(first, host_bits);
            match block_last.checked_inc() {
                Some(next) if block_last < last => first = next,
                _ => break,
            }
        }
    }
}

/// Sorts and dedupes the recorded networks as strings and joins them with commas, like
/// ",".join(sorted(set_of_networks)) in Python
pub fn join_sorted(buf: &str, spans: &[(usize, usize)]) -> String {
    let mut networks: Vec<&str> = spans.iter().map(|&(start, end)| &buf[start..end]).collect();
    networks.sort_unstable();
    networks.dedup();
    networks.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format(ranges: &[(u32, u32)]) -> String {
        let (mut buf, mut spans) = (String::new(), Vec::new());
        format_into(ranges, &mut buf, &mut spans);
        join_sorted(&buf, &spans)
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
}
