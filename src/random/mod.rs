use pyo3::prelude::*;
use pyo3::types::PyModule;

mod chacha20;
mod getrandom;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let random = PyModule::new(module.py(), "random")?;
    random.add_function(wrap_pyfunction!(getrandom::bytes, &random)?)?;
    random.add_class::<chacha20::ChaCha>()?;
    random.add_class::<chacha20::ChaChaRng>()?;
    module.add_submodule(&random)
}
