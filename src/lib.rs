//! Compiles deny and allow rules into an effective network policy.
//!
//! Build the policy once, then render it with additional allowed networks removed. Parsing follows
//! `ipaddress.ip_network(ip, strict=False)` semantics.
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedStr;
use pyo3::types::{PyDict, PyList, PyString, PyTuple};

mod addr;
mod ranges;

use addr::{Parsed, parse_fast, parse_pair_fast, parse_v4};
use ranges::{Merged, Networks, network_string, render, splice, summarize};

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

/// Parses a network, an (ip, cidr) pair, or an iterable of those into ranges. A bare string may contain
/// comma-separated networks. When `skipped` is given, invalid networks are recorded there instead of raising.
fn parse_networks<'py>(
    py: Python<'py>,
    networks: &Bound<'py, PyAny>,
    into: &mut Ranges,
    mut skipped: Option<&mut Skipped<'py>>,
) -> PyResult<()> {
    if let Ok(joined) = networks.extract::<PyBackedStr>() {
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
        return Ok(());
    }
    if let Ok((ip, cidr)) = networks.extract::<(PyBackedStr, i64)>() {
        return collect(py, parse_pair(py, &ip, cidr), || networks.clone(), into, skipped);
    }
    if let Ok(list) = networks.cast::<PyList>() {
        into.v4.reserve(list.len());
    }
    let mut parse_item = |network: Bound<'py, PyAny>| {
        // Plain IPv4 strings are by far the most common entry, so they skip the general extraction
        if let Some(address) = network
            .cast::<PyString>()
            .ok()
            .and_then(|text| text.to_str().ok())
            .and_then(|text| parse_v4(text.as_bytes()))
        {
            into.v4.push((address, address));
            return Ok(());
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

/// The networks covering what remains of the denied ranges after carving out the allowed ones
fn networks_of<A: addr::Addr>(remaining: &[(A, A)]) -> Networks<A> {
    let mut networks = Vec::with_capacity(remaining.len());
    summarize(remaining, &mut networks);
    Networks::new(networks)
}

/// Carves the allowed ranges out of the given networks: the networks the allowed ranges touch, and the
/// networks covering what is left of them
fn carve_networks<A: addr::Addr>(networks: &Networks<A>, allowed: &[(A, A)]) -> (Vec<String>, Vec<String>) {
    if allowed.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let allowed = Merged::new(allowed);
    let touched = networks.overlapping(&allowed);
    let ranges: Vec<(A, A)> =
        touched.iter().map(|&(first, host_bits)| (first, A::block_last(first, u32::from(host_bits)))).collect();
    let mut pieces = Vec::new();
    summarize(&allowed.carve_out_of(&ranges), &mut pieces);
    (
        touched.into_iter().map(network_string).collect(),
        pieces.into_iter().map(network_string).collect(),
    )
}

/// The effective set of denied networks after applying allow rules.
///
/// Build it once and reuse it for as long as its input does not change. render_excluding() returns the
/// comma-separated block list with additional allowed networks removed.
///
/// Args:
///     deny: IPs, networks, or (ip, cidr) pairs to deny. A single string or pair is also accepted.
///         A bare string may contain comma-separated networks.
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
    v4: Networks<u32>,
    v6: Networks<u128>,
    formatted: Py<PyString>,
    /// Where each network starts in `formatted`
    offsets: Vec<u32>,
    range_count: usize,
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

        let (v4, v6, rendered, range_count) = py.detach(move || {
            let remaining_v4 = Merged::new(&allowed.v4).carve_out_of(&denied.v4);
            drop(denied.v4);
            let remaining_v6 = Merged::new(&allowed.v6).carve_out_of(&denied.v6);
            let range_count = remaining_v4.len() + remaining_v6.len();
            let (v4, v6) = (networks_of(&remaining_v4), networks_of(&remaining_v6));
            let rendered = render(v4.sorted(), v6.sorted());
            (v4, v6, rendered, range_count)
        });
        Ok(Policy {
            v4,
            v6,
            formatted: PyString::new(py, &rendered.text).unbind(),
            offsets: rendered.offsets,
            range_count,
            skipped: PyTuple::new(py, skipped)?.unbind(),
        })
    }

    /// Returns the policy as a comma-separated block list with the given allowed IPs and networks removed.
    /// Allowed networks that do not overlap the policy leave the result unchanged.
    #[pyo3(signature = (allowlist=None))]
    fn render_excluding(
        &self,
        py: Python<'_>,
        allowlist: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyString>> {
        let mut allowed = Ranges::default();
        if let Some(allowlist) = allowlist {
            parse_networks(py, allowlist, &mut allowed, None)?;
        }
        if !self.v4.overlaps_any(&allowed.v4) && !self.v6.overlaps_any(&allowed.v6) {
            return Ok(self.formatted.clone_ref(py));
        }
        // Only the networks the allowed ranges touch change, so the rendered policy is patched instead of
        // rendered again. Carving the allowed ranges out of those networks gives the same networks as carving
        // all allowed ranges at once, because summarizing a range gives its biggest aligned blocks, and cutting
        // a range never merges blocks.
        let (mut removed, mut added) = carve_networks(&self.v4, &allowed.v4);
        let (removed_v6, added_v6) = carve_networks(&self.v6, &allowed.v6);
        removed.extend(removed_v6);
        added.extend(added_v6);
        let formatted = splice(self.formatted.bind(py).to_str()?, &self.offsets, &removed, added);
        Ok(PyString::new(py, &formatted).unbind())
    }

    /// The number of stored ranges, before they are summarized into networks.
    #[getter]
    fn range_count(&self) -> usize {
        self.range_count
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
