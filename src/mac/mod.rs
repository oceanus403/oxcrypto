use pyo3::prelude::*;
use pyo3::types::PyModule;

mod belt_mac;
mod cbc_mac;
mod cmac;
mod hmac;
mod pmac;
mod retail_mac;
pub(crate) mod template;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let mac = PyModule::new(module.py(), "mac")?;
    mac.add_class::<template::MacState>()?;
    mac.add_class::<belt_mac::BeltMac>()?;
    mac.add_class::<cbc_mac::CbcMac>()?;
    mac.add_class::<cmac::Cmac>()?;
    mac.add_class::<hmac::HmacFamily>()?;
    mac.add_class::<pmac::Pmac>()?;
    mac.add_class::<retail_mac::RetailMac>()?;
    module.add_submodule(&mac)
}
