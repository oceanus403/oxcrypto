mod convert;
mod openssh;
mod sshsig;

use pyo3::prelude::*;

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let ssh = PyModule::new(module.py(), "ssh")?;
    ssh.add_class::<openssh::Variant>()?;
    ssh.add_class::<openssh::AuthorizedKey>()?;
    ssh.add_class::<openssh::KnownHost>()?;
    ssh.add_class::<openssh::Certificate>()?;
    ssh.add_class::<sshsig::Variant>()?;
    module.add_submodule(&ssh)
}
