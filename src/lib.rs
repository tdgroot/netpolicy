//! Compiles deny and allow rules into an effective network policy.
//!
//! Build the policy once, then render it with additional allowed networks removed. Parsing follows
//! `ipaddress.ip_network(ip, strict=False)` semantics.
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedStr;
use pyo3::types::{PyDict, PyString, PyTuple};

mod addr;
mod ranges;

use addr::{Parsed, parse_fast};
use ranges::{Merged, format_into, join_sorted};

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

    fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// The networks covering these ranges, sorted as strings and comma-separated
    fn format(&self) -> String {
        let mut buf = String::with_capacity(self.len() * 16);
        let mut spans = Vec::with_capacity(self.len());
        format_into(&self.v4, &mut buf, &mut spans);
        format_into(&self.v6, &mut buf, &mut spans);
        join_sorted(&buf, &spans)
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
    parse(py, &format!("{ip}/{cidr}"))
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
        for network in joined.split(',').filter(|network| !network.is_empty()) {
            let entry = || PyString::new(py, network).into_any();
            collect(py, parse(py, network), entry, into, skipped.as_deref_mut())?;
        }
        return Ok(());
    }
    if let Ok((ip, cidr)) = networks.extract::<(PyBackedStr, i64)>() {
        return collect(py, parse_pair(py, &ip, cidr), || networks.clone(), into, skipped);
    }
    for network in networks.try_iter()? {
        let network = network?;
        collect(py, parse_network_item(py, &network), move || network, into, skipped.as_deref_mut())?;
    }
    Ok(())
}

/// The remaining ranges of one IP version, plus their merged coverage for quick overlap checks
struct Family<A: addr::Addr> {
    ranges: Vec<(A, A)>,
    coverage: Merged<A>,
}

impl<A: addr::Addr> Family<A> {
    fn new(ranges: Vec<(A, A)>) -> Self {
        let coverage = Merged::new(&ranges);
        Family { ranges, coverage }
    }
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
    v4: Family<u32>,
    v6: Family<u128>,
    formatted: Py<PyString>,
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

        let (v4, v6, formatted) = py.detach(move || {
            let remaining = Ranges {
                v4: Merged::new(&allowed.v4).carve_out_of(&denied.v4),
                v6: Merged::new(&allowed.v6).carve_out_of(&denied.v6),
            };
            let formatted = remaining.format();
            (Family::new(remaining.v4), Family::new(remaining.v6), formatted)
        });
        Ok(Policy {
            v4,
            v6,
            formatted: PyString::new(py, &formatted).unbind(),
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
        if !self.v4.coverage.overlaps_any(&allowed.v4) && !self.v6.coverage.overlaps_any(&allowed.v6) {
            return Ok(self.formatted.clone_ref(py));
        }
        // Carving the allowed ranges out of the already carved policy ranges gives the same networks as
        // carving all allowed ranges at once, because remaining ranges stay contiguous until a range cuts them
        let formatted = py.detach(|| {
            Ranges {
                v4: Merged::new(&allowed.v4).carve_out_of(&self.v4.ranges),
                v6: Merged::new(&allowed.v6).carve_out_of(&self.v6.ranges),
            }
            .format()
        });
        Ok(PyString::new(py, &formatted).unbind())
    }

    /// The number of stored ranges, before they are summarized into networks.
    #[getter]
    fn range_count(&self) -> usize {
        self.v4.ranges.len() + self.v6.ranges.len()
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
