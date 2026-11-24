use pyo3::exceptions::{PyOverflowError, PyValueError};
use pyo3::prelude::*;

fn extract<'a, 'py, T>(obj: &'a Bound<'py, PyAny>, name: &str) -> PyResult<T>
where
    T: FromPyObject<'a, 'py, Error = PyErr>,
{
    obj.extract().map_err(|error: PyErr| {
        if error.is_instance_of::<PyOverflowError>(obj.py()) {
            PyValueError::new_err(format!("{name}: {}", error.value(obj.py())))
        } else {
            error
        }
    })
}

macro_rules! named_extractors {
    ($($name:ident),+ $(,)?) => {$(
        pub(crate) fn $name<'a, 'py, T>(obj: &'a Bound<'py, PyAny>) -> PyResult<T>
        where
            T: FromPyObject<'a, 'py, Error = PyErr>,
        {
            extract(obj, stringify!($name))
        }
    )+};
}

named_extractors!(
    bits,
    cost,
    counter,
    counter_bits,
    digest_size,
    digits,
    domain_separation,
    identifier,
    length,
    log_n,
    max_signers,
    memory_cost,
    min_signers,
    n,
    number,
    offset,
    p,
    parallelism,
    period,
    r,
    rounds,
    serial,
    shares,
    skew,
    space_cost,
    start,
    stream,
    threshold,
    time,
    time_cost,
    timestamp,
    valid_after,
    valid_before,
    version,
    window,
);
