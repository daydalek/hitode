//! Path deletion of authorized ordinary save and configuration data.
//! Resolution stays within the scoped prefix and never follows links;
//! distribution files, directories and other suffixes are not deleted here.
use super::{
    Nt, file_information,
    resource_write::save_data_name,
    scoped_paths::{self, Scope},
};
use adv_cpu::amd64::GuestAddressSpace;
use adv_nt::status;

const ACCESS_DENIED: u32 = 0xc000_0022;

pub(super) fn delete(nt: &Nt, memory: &GuestAddressSpace, attributes: u64) -> u32 {
    let result = (|| {
        let (path, root) = file_information::attributes_target(memory, attributes)?;
        let removable = if root == 0 {
            scoped_paths::removable(&nt.prefix, &nt.dist_windows, &path)?
        } else {
            let file = nt.files.get(&root).ok_or(status::INVALID_HANDLE)?;
            let scope = *nt.file_scopes.get(&root).ok_or(status::INVALID_HANDLE)?;
            let parent = nt.file_information.get(&root).and_then(|info| info.name());
            scoped_paths::removable_relative(file, scope, &path, parent)?
        };
        if removable.scope != Scope::Prefix {
            return Err(ACCESS_DENIED);
        }
        let Some(name) = removable.name.as_deref() else {
            return Err(status::NOT_IMPLEMENTED);
        };
        if !save_data_name(name) {
            return Err(status::NOT_IMPLEMENTED);
        }
        removable.unlink()?;
        Ok(())
    })();
    result.map_or_else(|status| status, |()| status::SUCCESS)
}
