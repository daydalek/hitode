//! TLS, FLS, critical section, event, mutex, semaphore, and wait thunks for Win64 kernel32.

use super::*;

impl Kernel32Host {
    pub(super) fn tls_alloc(&mut self, memory: &mut GuestAddressSpace) -> io::Result<u64> {
        for (i, slot) in self.tls_slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(0);
                return Ok(i as u64);
            }
        }
        write_u32(memory, self.teb_base + 0x68, ERROR_NO_MORE_ITEMS)?;
        Ok(u64::from(u32::MAX))
    }

    pub(super) fn tls_get(
        &mut self,
        memory: &mut GuestAddressSpace,
        index: u32,
    ) -> io::Result<u64> {
        if let Some(Some(val)) = self.tls_slots.get(index as usize) {
            write_u32(memory, self.teb_base + 0x68, 0)?;
            Ok(*val)
        } else {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            Ok(0)
        }
    }

    pub(super) fn tls_set(
        &mut self,
        memory: &mut GuestAddressSpace,
        index: u32,
        value: u64,
    ) -> io::Result<u64> {
        if let Some(slot @ Some(_)) = self.tls_slots.get_mut(index as usize) {
            *slot = Some(value);
            Ok(1)
        } else {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            Ok(0)
        }
    }

    pub(super) fn tls_free(
        &mut self,
        memory: &mut GuestAddressSpace,
        index: u32,
    ) -> io::Result<u64> {
        if let Some(slot @ Some(_)) = self.tls_slots.get_mut(index as usize) {
            *slot = None;
            Ok(1)
        } else {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            Ok(0)
        }
    }

    pub(super) fn fls_alloc(
        &mut self,
        memory: &mut GuestAddressSpace,
        callback: u64,
    ) -> io::Result<u64> {
        for (i, slot) in self.fls_slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(FlsSlot { value: 0, callback });
                return Ok(i as u64);
            }
        }
        self.set_last_error(memory, ERROR_NO_MORE_ITEMS)?;
        Ok(u64::from(u32::MAX))
    }

    pub(super) fn fls_get(
        &mut self,
        memory: &mut GuestAddressSpace,
        index: u32,
    ) -> io::Result<u64> {
        if let Some(Some(slot)) = self.fls_slots.get(index as usize) {
            self.set_last_error(memory, 0)?;
            Ok(slot.value)
        } else {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            Ok(0)
        }
    }

    pub(super) fn fls_set(
        &mut self,
        memory: &mut GuestAddressSpace,
        index: u32,
        value: u64,
    ) -> io::Result<u64> {
        if let Some(Some(slot)) = self.fls_slots.get_mut(index as usize) {
            slot.value = value;
            Ok(1)
        } else {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            Ok(0)
        }
    }

    pub(super) fn fls_free(
        &mut self,
        memory: &mut GuestAddressSpace,
        index: u32,
    ) -> io::Result<Option<(u64, u64)>> {
        if let Some(slot) = self.fls_slots.get_mut(index as usize)
            && let Some(taken) = slot.take()
        {
            return Ok(Some((taken.callback, taken.value)));
        }
        self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
        Ok(None)
    }

    pub(super) fn init_critical_section(
        &self,
        memory: &mut GuestAddressSpace,
        cs_ptr: u64,
        spin_count: u32,
    ) -> io::Result<u64> {
        if cs_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let mut cs = [0u8; 40];
        cs[0x08..0x0c].copy_from_slice(&(-1i32).to_le_bytes());
        cs[0x20..0x28].copy_from_slice(&u64::from(spin_count & 0x00ff_ffff).to_le_bytes());
        memory.write(cs_ptr, &cs).map_err(runtime_error)?;
        Ok(1)
    }

    pub(super) fn enter_critical_section(
        &self,
        memory: &mut GuestAddressSpace,
        cs_ptr: u64,
    ) -> io::Result<u64> {
        if cs_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let lock_count = (read_u32(memory, cs_ptr + 0x08)? as i32).wrapping_add(1);
        let rec_count = (read_u32(memory, cs_ptr + 0x0c)? as i32).wrapping_add(1);
        write_u32(memory, cs_ptr + 0x08, lock_count as u32)?;
        write_u32(memory, cs_ptr + 0x0c, rec_count as u32)?;
        write_u64(memory, cs_ptr + 0x10, 1)?;
        Ok(1)
    }

    pub(super) fn leave_critical_section(
        &self,
        memory: &mut GuestAddressSpace,
        cs_ptr: u64,
    ) -> io::Result<()> {
        if cs_ptr == 0 {
            return Ok(());
        }
        let lock_count = (read_u32(memory, cs_ptr + 0x08)? as i32).wrapping_sub(1);
        let rec_count = (read_u32(memory, cs_ptr + 0x0c)? as i32)
            .saturating_sub(1)
            .max(0);
        write_u32(memory, cs_ptr + 0x08, lock_count as u32)?;
        write_u32(memory, cs_ptr + 0x0c, rec_count as u32)?;
        if rec_count == 0 {
            write_u64(memory, cs_ptr + 0x10, 0)?;
        }
        Ok(())
    }

    pub(super) fn delete_critical_section(
        &self,
        memory: &mut GuestAddressSpace,
        cs_ptr: u64,
    ) -> io::Result<()> {
        if cs_ptr != 0 {
            memory.write(cs_ptr, &[0u8; 40]).map_err(runtime_error)?;
        }
        Ok(())
    }

    pub(super) fn create_event(
        &mut self,
        memory: &mut GuestAddressSpace,
        manual_reset: bool,
        initial_state: bool,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        let name = if name_ptr != 0 {
            let raw = if wide {
                read_utf16_z(memory, name_ptr, 256)?
            } else {
                read_ascii_z(memory, name_ptr, 256)?
            };
            if raw.is_empty() { None } else { Some(raw) }
        } else {
            None
        };
        if let Some(ref target) = name
            && let Some((&existing, _)) = self.events.iter().find(|(_, ev)| {
                ev.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(target))
            })
        {
            self.set_last_error(memory, ERROR_ALREADY_EXISTS)?;
            return Ok(existing);
        }
        let handle = self.next_event_handle;
        self.next_event_handle = self.next_event_handle.wrapping_add(4);
        self.events.insert(
            handle,
            EventState {
                manual_reset,
                signaled: initial_state,
                name,
            },
        );
        self.set_last_error(memory, 0)?;
        Ok(handle)
    }

    pub(super) fn set_event(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        signaled: bool,
    ) -> io::Result<u64> {
        let Some(ev) = self.events.get_mut(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        ev.signaled = signaled;
        Ok(1)
    }

    pub(super) fn is_waitable_handle(&self, handle: u64) -> bool {
        self.events.contains_key(&handle)
            || self.mutexes.contains_key(&handle)
            || self.semaphores.contains_key(&handle)
            || self.files.contains_key(&handle)
            || matches!(handle, HANDLE_STDIN | HANDLE_STDOUT | HANDLE_STDERR)
    }

    pub(super) fn is_handle_signaled(&self, handle: u64) -> bool {
        if let Some(ev) = self.events.get(&handle) {
            return ev.signaled;
        }
        if self.mutexes.contains_key(&handle) {
            return true;
        }
        if let Some(sem) = self.semaphores.get(&handle) {
            return sem.count > 0;
        }
        self.files.contains_key(&handle)
            || matches!(handle, HANDLE_STDIN | HANDLE_STDOUT | HANDLE_STDERR)
    }

    pub(super) fn consume_wait_handle(&mut self, handle: u64) {
        if let Some(ev) = self.events.get_mut(&handle) {
            if !ev.manual_reset {
                ev.signaled = false;
            }
        } else if let Some(mtx) = self.mutexes.get_mut(&handle) {
            mtx.lock_count = mtx.lock_count.saturating_add(1);
        } else if let Some(sem) = self.semaphores.get_mut(&handle) {
            sem.count -= 1;
        }
    }

    pub(super) fn wait_for_single_object(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
    ) -> io::Result<u64> {
        if !self.is_waitable_handle(handle) {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(WAIT_FAILED);
        }
        if self.is_handle_signaled(handle) {
            self.consume_wait_handle(handle);
            Ok(WAIT_OBJECT_0)
        } else {
            Ok(WAIT_TIMEOUT)
        }
    }

    pub(super) fn wait_for_multiple_objects(
        &mut self,
        memory: &mut GuestAddressSpace,
        count: u32,
        handles_ptr: u64,
        wait_all: bool,
    ) -> io::Result<u64> {
        if count == 0 || count > 64 || handles_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(WAIT_FAILED);
        }
        let mut handles = Vec::with_capacity(count as usize);
        for i in 0..u64::from(count) {
            handles.push(read_u64(memory, handles_ptr.wrapping_add(i * 8))?);
        }
        if handles.iter().any(|&h| !self.is_waitable_handle(h)) {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(WAIT_FAILED);
        }
        if wait_all {
            if handles.iter().all(|&h| self.is_handle_signaled(h)) {
                for h in handles {
                    self.consume_wait_handle(h);
                }
                Ok(WAIT_OBJECT_0)
            } else {
                Ok(WAIT_TIMEOUT)
            }
        } else {
            for (i, &h) in handles.iter().enumerate() {
                if self.is_handle_signaled(h) {
                    self.consume_wait_handle(h);
                    return Ok(WAIT_OBJECT_0 + i as u64);
                }
            }
            Ok(WAIT_TIMEOUT)
        }
    }

    pub(super) fn create_mutex(
        &mut self,
        memory: &mut GuestAddressSpace,
        initial_owner: bool,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        let name = if name_ptr != 0 {
            let raw = if wide {
                read_utf16_z(memory, name_ptr, 256)?
            } else {
                read_ascii_z(memory, name_ptr, 256)?
            };
            if raw.is_empty() { None } else { Some(raw) }
        } else {
            None
        };
        if let Some(ref target) = name
            && let Some((&existing, _)) = self.mutexes.iter().find(|(_, m)| {
                m.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(target))
            })
        {
            self.set_last_error(memory, ERROR_ALREADY_EXISTS)?;
            return Ok(existing);
        }
        let handle = self.next_mutex_handle;
        self.next_mutex_handle = self.next_mutex_handle.wrapping_add(4);
        self.mutexes.insert(
            handle,
            MutexState {
                lock_count: u32::from(initial_owner),
                name,
            },
        );
        self.set_last_error(memory, 0)?;
        Ok(handle)
    }

    pub(super) fn release_mutex(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
    ) -> io::Result<u64> {
        let Some(mtx) = self.mutexes.get_mut(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        if mtx.lock_count == 0 {
            self.set_last_error(memory, ERROR_NOT_OWNER)?;
            return Ok(0);
        }
        mtx.lock_count -= 1;
        Ok(1)
    }

    pub(super) fn create_semaphore(
        &mut self,
        memory: &mut GuestAddressSpace,
        initial_count: i32,
        max_count: i32,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if max_count <= 0 || initial_count < 0 || initial_count > max_count {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let name = if name_ptr != 0 {
            let raw = if wide {
                read_utf16_z(memory, name_ptr, 256)?
            } else {
                read_ascii_z(memory, name_ptr, 256)?
            };
            if raw.is_empty() { None } else { Some(raw) }
        } else {
            None
        };
        if let Some(ref target) = name
            && let Some((&existing, _)) = self.semaphores.iter().find(|(_, s)| {
                s.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(target))
            })
        {
            self.set_last_error(memory, ERROR_ALREADY_EXISTS)?;
            return Ok(existing);
        }
        let handle = self.next_semaphore_handle;
        self.next_semaphore_handle = self.next_semaphore_handle.wrapping_add(4);
        self.semaphores.insert(
            handle,
            SemaphoreState {
                count: initial_count,
                max_count,
                name,
            },
        );
        self.set_last_error(memory, 0)?;
        Ok(handle)
    }

    pub(super) fn release_semaphore(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        release_count: i32,
        prev_count_ptr: u64,
    ) -> io::Result<u64> {
        if release_count <= 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let Some(sem) = self.semaphores.get_mut(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        let Some(next) = sem.count.checked_add(release_count) else {
            self.set_last_error(memory, ERROR_TOO_MANY_POSTS)?;
            return Ok(0);
        };
        if next > sem.max_count {
            self.set_last_error(memory, ERROR_TOO_MANY_POSTS)?;
            return Ok(0);
        }
        let prev = sem.count as u32;
        sem.count = next;
        if prev_count_ptr != 0 {
            write_u32(memory, prev_count_ptr, prev)?;
        }
        Ok(1)
    }
}
