//! Compiles deny and allow rules into an effective network policy.
//!
//! Build the policy once, then render it with additional allowed networks removed. Parsing follows
//! `ipaddress.ip_network(ip, strict=False)` semantics.
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedStr;
use pyo3::types::{PyBytes, PyDict, PyList, PyString, PyTuple};

mod addr;
mod ranges;

use addr::{Parsed, parse_fast, parse_pair_fast, parse_v4};
use ranges::{Merged, render, splice, write_range};

/// Ranges of both IP versions
#[derive(Default)]
struct Ranges {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl Ranges {
    fn push(&mut self, parsed: Parsed) {
        match parsed {
            Parsed::V4(first, last) => self.v4.push((first, last)),
            Parsed::V6(first, last) => self.v6.push((first, last)),
        }
    }

}

/// Unusual input like netmask notation or scope IDs, and invalid input, goes through ipaddress itself, so
/// what is accepted and the ValueError raised are exactly the same as ipaddress.ip_network(ip, strict=False)
fn parse_with_ipaddress(py: Python<'_>, ip: &str) -> PyResult<Parsed> {
    let kwargs = PyDict::new(py);
    kwargs.set_item("strict", false)?;
    let network = py.import("ipaddress")?.getattr("ip_network")?.call((ip,), Some(&kwargs))?;
    let version: u8 = network.getattr("version")?.extract()?;
    let first: u128 = network.getattr("network_address")?.call_method0("__int__")?.extract()?;
    let last: u128 = network.getattr("broadcast_address")?.call_method0("__int__")?.extract()?;
    Ok(match version {
        4 => Parsed::V4(first as u32, last as u32),
        _ => Parsed::V6(first, last),
    })
}

fn parse(py: Python<'_>, ip: &str) -> PyResult<Parsed> {
    match parse_fast(ip) {
        Some(parsed) => Ok(parsed),
        None => parse_with_ipaddress(py, ip),
    }
}

fn parse_pair(py: Python<'_>, ip: &str, cidr: i64) -> PyResult<Parsed> {
    match parse_pair_fast(ip, cidr) {
        Some(parsed) => Ok(parsed),
        None => parse(py, &format!("{ip}/{cidr}")),
    }
}

fn parse_network_item(py: Python<'_>, item: &Bound<'_, PyAny>) -> PyResult<Parsed> {
    if let Ok(network) = item.extract::<PyBackedStr>() {
        return parse(py, &network);
    }
    if let Ok((ip, cidr)) = item.extract::<(PyBackedStr, i64)>() {
        return parse_pair(py, &ip, cidr);
    }
    Err(PyTypeError::new_err(format!(
        "expected an IP/network string or an (ip, cidr) pair, got {item:?}"
    )))
}

/// Invalid entries that were skipped, each as an (entry, ValueError message) tuple
type Skipped<'py> = Vec<Bound<'py, PyTuple>>;

/// Adds a parsed network to `into`. When `skipped` is given, a ValueError is recorded there together with
/// the entry instead of being raised. Other errors, like the TypeError for an entry of the wrong type, are
/// always raised.
fn collect<'py>(
    py: Python<'py>,
    parsed: PyResult<Parsed>,
    entry: impl FnOnce() -> Bound<'py, PyAny>,
    into: &mut Ranges,
    skipped: Option<&mut Skipped<'py>>,
) -> PyResult<()> {
    match (parsed, skipped) {
        (Ok(parsed), _) => into.push(parsed),
        (Err(err), Some(skipped)) if err.is_instance_of::<PyValueError>(py) => {
            let message = err.value(py).str()?.into_any();
            skipped.push(PyTuple::new(py, [entry(), message])?);
        }
        (Err(err), _) => return Err(err),
    }
    Ok(())
}

/// Parses comma-separated networks. When `skipped` is given, invalid networks are recorded there instead of
/// raising, each as the network itself.
fn parse_joined<'py>(
    py: Python<'py>,
    joined: &str,
    into: &mut Ranges,
    mut skipped: Option<&mut Skipped<'py>>,
) -> PyResult<()> {
    // The shortest entry is "1.2.3.4," at 8 bytes, so this never needs to grow for IPv4
    into.v4.reserve(joined.len() / 8 + 1);
    let mut start = 0;
    for end in memchr::memchr_iter(b',', joined.as_bytes()).chain([joined.len()]) {
        let network = &joined[start..end];
        start = end + 1;
        if network.is_empty() {
            continue;
        }
        if let Some(address) = parse_v4(network.as_bytes()) {
            into.v4.push((address, address));
            continue;
        }
        let entry = || PyString::new(py, network).into_any();
        collect(py, parse(py, network), entry, into, skipped.as_deref_mut())?;
    }
    Ok(())
}

/// Parses a network, an (ip, cidr) pair, or an iterable of those into ranges. Any string may contain
/// comma-separated networks. When `skipped` is given, invalid networks are recorded there instead of raising.
fn parse_networks<'py>(
    py: Python<'py>,
    networks: &Bound<'py, PyAny>,
    into: &mut Ranges,
    mut skipped: Option<&mut Skipped<'py>>,
) -> PyResult<()> {
    if let Ok(joined) = networks.extract::<PyBackedStr>() {
        return parse_joined(py, &joined, into, skipped);
    }
    if let Ok((ip, cidr)) = networks.extract::<(PyBackedStr, i64)>() {
        return collect(py, parse_pair(py, &ip, cidr), || networks.clone(), into, skipped);
    }
    if let Ok(list) = networks.cast::<PyList>() {
        into.v4.reserve(list.len());
    }
    let mut parse_item = |network: Bound<'py, PyAny>| {
        if let Some(text) = network.cast::<PyString>().ok().and_then(|text| text.to_str().ok()) {
            // Plain IPv4 strings are by far the most common entry, so they skip the general extraction
            if let Some(address) = parse_v4(text.as_bytes()) {
                into.v4.push((address, address));
                return Ok(());
            }
            if memchr::memchr(b',', text.as_bytes()).is_some() {
                return parse_joined(py, text, into, skipped.as_deref_mut());
            }
        }
        collect(py, parse_network_item(py, &network), move || network, into, skipped.as_deref_mut())
    };
    if let Ok(list) = networks.cast::<PyList>() {
        for network in list.iter() {
            parse_item(network)?;
        }
        return Ok(());
    }
    for network in networks.try_iter()? {
        parse_item(network?)?;
    }
    Ok(())
}

/// The ranges of `policy` the allowed ranges touch, each as its index plus `base` and the networks covering
/// what is left of it, in increasing order of index
fn carve_touched<A: addr::Addr>(policy: &Merged<A>, allowed: Vec<(A, A)>, base: usize) -> Vec<(usize, Vec<u8>)> {
    if allowed.is_empty() {
        return Vec::new();
    }
    let allowed = Merged::new(allowed);
    let mut touched: Vec<usize> =
        allowed.iter().filter_map(|(first, last)| policy.overlapping(first, last)).flatten().collect();
    touched.sort_unstable();
    touched.dedup();
    touched
        .into_iter()
        .map(|index| {
            let mut networks = Vec::new();
            for piece in allowed.carve_out_of([policy.get(index)]) {
                if !networks.is_empty() {
                    networks.push(b',');
                }
                write_range(&mut networks, piece);
            }
            (base + index, networks)
        })
        .collect()
}

/// The effective set of denied networks after applying allow rules, as the smallest set of networks covering
/// them, in numeric order with IPv4 before IPv6.
///
/// Build it once and reuse it for as long as its input does not change. render_excluding() returns the
/// comma-separated block list with additional allowed networks removed.
///
/// Args:
///     deny: IPs, networks, or (ip, cidr) pairs to deny. A single string or pair is also accepted.
///         Any string may contain comma-separated networks, so a feed and rules fit in one list.
///     allow: IPs, networks, or (ip, cidr) pairs to never deny. Same shapes as deny.
///     skip_invalid_deny: Skip deny entries ipaddress rejects instead of raising, and list them in skipped.
///         Meant for external feeds, where one bad entry should not break the whole policy. Invalid allow
///         entries always raise, since skipping one would block addresses that are meant to be allowed.
///
/// Raises:
///     ValueError: For any IP or network ipaddress.ip_network(ip, strict=False) does not accept, unless it
///         is a deny entry and skip_invalid_deny is set
///     TypeError: For an entry that is neither a string nor an (ip, cidr) pair
#[pyclass(frozen, module = "netpolicy")]
struct Policy {
    /// The denied addresses without the allowed ones, as sorted ranges that do not touch
    v4: Merged<u32>,
    v6: Merged<u128>,
    formatted: Py<PyBytes>,
    /// Where the networks of each range start in `formatted`, IPv4 ranges first
    offsets: Vec<u32>,
    skipped: Py<PyTuple>,
}

#[pymethods]
impl Policy {
    #[new]
    #[pyo3(signature = (deny=None, allow=None, *, skip_invalid_deny=false))]
    fn new<'py>(
        py: Python<'py>,
        deny: Option<&Bound<'py, PyAny>>,
        allow: Option<&Bound<'py, PyAny>>,
        skip_invalid_deny: bool,
    ) -> PyResult<Self> {
        let mut denied = Ranges::default();
        let mut skipped: Skipped<'py> = Vec::new();
        if let Some(deny) = deny {
            parse_networks(py, deny, &mut denied, skip_invalid_deny.then_some(&mut skipped))?;
        }
        let mut allowed = Ranges::default();
        if let Some(allow) = allow {
            parse_networks(py, allow, &mut allowed, None)?;
        }

        let (v4, v6, rendered) = py.detach(move || {
            let v4 = Merged::new(denied.v4).without(&Merged::new(allowed.v4));
            let v6 = Merged::new(denied.v6).without(&Merged::new(allowed.v6));
            let rendered = render(&v4, &v6);
            (v4, v6, rendered)
        });
        Ok(Policy {
            v4,
            v6,
            formatted: PyBytes::new(py, &rendered.text).unbind(),
            offsets: rendered.offsets,
            skipped: PyTuple::new(py, skipped)?.unbind(),
        })
    }

    /// Returns the policy as a comma-separated block list in ASCII bytes, with the given allowed IPs and networks
    /// removed. Allowed networks that do not overlap the policy leave the result unchanged.
    #[pyo3(signature = (allowlist=None))]
    fn render_excluding(
        &self,
        py: Python<'_>,
        allowlist: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyBytes>> {
        let mut allowed = Ranges::default();
        if let Some(allowlist) = allowlist {
            parse_networks(py, allowlist, &mut allowed, None)?;
        }
        if !self.v4.overlaps_any(&allowed.v4) && !self.v6.overlaps_any(&allowed.v6) {
            return Ok(self.formatted.clone_ref(py));
        }
        // Only the ranges the allowed ranges touch change, and what is left of a range stays in its place in
        // the numeric order, so the rendered policy is patched instead of rendered again
        let mut replacements = carve_touched(&self.v4, allowed.v4, 0);
        replacements.extend(carve_touched(&self.v6, allowed.v6, self.v4.len()));
        let pieces = splice(self.formatted.bind(py).as_bytes(), &self.offsets, &replacements);
        let length = pieces.iter().map(|piece| piece.len()).sum::<usize>() + pieces.len().saturating_sub(1);
        // Joined straight into the new bytes object, so the result is copied once
        let formatted = PyBytes::new_with(py, length, |buffer| {
            let mut at = 0;
            for (index, piece) in pieces.iter().enumerate() {
                if index > 0 {
                    buffer[at] = b',';
                    at += 1;
                }
                buffer[at..at + piece.len()].copy_from_slice(piece);
                at += piece.len();
            }
            Ok(())
        })?;
        Ok(formatted.unbind())
    }

    /// The number of stored ranges, before they are summarized into networks.
    #[getter]
    fn range_count(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Deny entries skipped by skip_invalid_deny, each as an (entry, ValueError message) tuple, in input
    /// order. A comma-separated string contributes the invalid network itself, any other entry is kept as given.
    #[getter]
    fn skipped(&self, py: Python<'_>) -> Py<PyTuple> {
        self.skipped.clone_ref(py)
    }

    fn __repr__(&self) -> String {
        format!("<Policy with {} ranges>", self.range_count())
    }
}

#[pymodule]
fn netpolicy(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Policy>()?;
    Ok(())
}
