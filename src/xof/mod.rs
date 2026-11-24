use pyo3::prelude::*;
use pyo3::types::PyModule;

mod ascon_xof128;
mod bash_prg_hash;
mod cshake;
mod k12;
mod shake;
mod template;
mod tuple_hash;
mod turboshake;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let xof = PyModule::new(module.py(), "xof")?;
    xof.add_class::<ascon_xof128::AsconCxof>()?;
    xof.add_class::<ascon_xof128::AsconXof>()?;
    xof.add_class::<bash_prg_hash::BashPrg>()?;
    xof.add_class::<cshake::Cshake>()?;
    xof.add_class::<k12::K12>()?;
    xof.add_class::<shake::Shake>()?;
    xof.add_class::<tuple_hash::TupleHashFunction>()?;
    xof.add_class::<turboshake::Turboshake>()?;
    xof.add_class::<template::Hasher>()?;
    xof.add_class::<template::Reader>()?;
    module.add_submodule(&xof)
}
