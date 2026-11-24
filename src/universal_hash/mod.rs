use pyo3::prelude::*;
use pyo3::types::PyModule;

mod ghash;
mod poly1305;
mod polyval;
mod template;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let universal_hash = PyModule::new(module.py(), "universal_hash")?;
    universal_hash.add_class::<ghash::GHashFamily>()?;
    universal_hash.add_class::<poly1305::Poly1305Family>()?;
    universal_hash.add_class::<polyval::PolyvalFamily>()?;
    module.add_submodule(&universal_hash)
}
