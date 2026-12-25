//! wineserver client for a Win64 process.
//!
//! Linux builder hosts start the distribution `wineserver`. The client uses
//! ordinary pipes and the prefix socket. Product hosts keep the in-process
//! server on the i386 path; this client speaks the same protocol.

use adv_nt::protocol::{
    CloseHandleReply, CloseHandleRequest, CreateKeyReply, CreateKeyRequest, FIXED_SIZE,
    GetKeyValueReply, GetKeyValueRequest, InitFirstThreadReply, InitFirstThreadRequest,
    InitProcessDoneReply, InitProcessDoneRequest, OpenKeyReply, OpenKeyRequest, PROTOCOL_VERSION,
    Request,
};
use std::{
    fs,
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub struct ServerProcess {
    child: Option<Child>,
    stderr_reader: Option<JoinHandle<()>>,
    pub socket_dir: PathBuf,
}

pub struct Client {
    _socket: UnixStream,
    request: OwnedFd,
    reply: OwnedFd,
    _wait: OwnedFd,
    pub pid: u32,
    pub tid: u32,
}

impl ServerProcess {
    pub fn start(dist: &Path, prefix: &Path) -> io::Result<Self> {
        fs::create_dir_all(prefix)?;
        let binary = dist.join("bin/wineserver");
        if !binary.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Wine64 distribution has no wineserver",
            ));
        }
        let socket_dir = prefix_socket_dir(prefix)?;
        let socket = socket_dir.join("socket");
        // A previous server can leave the socket path behind after it exits.
        if socket.exists() && UnixStream::connect(&socket).is_err() {
            let _ = fs::remove_file(&socket);
        }
        let mut child = Command::new(&binary)
            .arg("-f")
            .env("WINEPREFIX", prefix)
            .env("WINEDEBUG", "-all")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let diagnostics = Arc::new(Mutex::new(Vec::<u8>::new()));
        let captured = Arc::clone(&diagnostics);
        let stderr_reader = child.stderr.take().map(|mut stderr| {
            std::thread::spawn(move || {
                let mut buffer = [0; 1024];
                while let Ok(n) = stderr.read(&mut buffer) {
                    if n == 0 {
                        break;
                    }
                    // Keep a bounded diagnostic while draining the pipe so
                    // later server output cannot stall the child.
                    let mut saved = captured.lock().unwrap_or_else(|e| e.into_inner());
                    let count = n.min(4096usize.saturating_sub(saved.len()));
                    saved.extend_from_slice(&buffer[..count]);
                }
            })
        });
        let mut process = Self {
            child: Some(child),
            stderr_reader,
            socket_dir,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let detail = || {
            let saved = diagnostics.lock().unwrap_or_else(|e| e.into_inner());
            String::from_utf8_lossy(&saved).trim().to_owned()
        };
        loop {
            if UnixStream::connect(&socket).is_ok() {
                return Ok(process);
            }
            if let Some(status) = process.child.as_mut().unwrap().try_wait()? {
                drop(process); // drains diagnostics and reaps the child
                return Err(io::Error::other(format!(
                    "wineserver exited during startup ({status}): {}",
                    detail()
                )));
            }
            if Instant::now() >= deadline {
                drop(process);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("wineserver did not publish a socket: {}", detail()),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ServerProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(reader) = self.stderr_reader.take() {
            let _ = reader.join();
        }
    }
}

impl Client {
    pub fn connect(socket_dir: &Path) -> io::Result<Self> {
        let socket = UnixStream::connect(socket_dir.join("socket"))?;
        socket.set_nonblocking(false)?;
        let (version, request_fd) = recv_fd(&socket)?;
        if version != PROTOCOL_VERSION {
            return Err(io::Error::other(format!(
                "wineserver protocol {version} does not match {PROTOCOL_VERSION}"
            )));
        }
        let request = unsafe { OwnedFd::from_raw_fd(request_fd) };
        let (reply, reply_write) = pipe()?;
        let (wait, wait_write) = pipe()?;
        send_fd(&socket, 0, reply_write.as_raw_fd())?;
        send_fd(&socket, 0, wait_write.as_raw_fd())?;
        let mut client = Self {
            _socket: socket,
            request,
            reply,
            _wait: wait,
            pid: 0,
            tid: 0,
        };
        let mut init = InitFirstThreadRequest {
            unix_pid: std::process::id() as i32,
            unix_tid: 1,
            reply_fd: reply_write.as_raw_fd(),
            wait_fd: wait_write.as_raw_fd(),
            ..Default::default()
        };
        let mut machines = [0u8; 16];
        let reply: InitFirstThreadReply = client.call(&mut init, &[], &mut machines)?;
        drop((reply_write, wait_write));
        if reply.header.error != 0 {
            return Err(io::Error::other(format!(
                "init_first_thread failed with {:#x}",
                reply.header.error
            )));
        }
        client.pid = reply.pid;
        client.tid = reply.tid;
        Ok(client)
    }

    pub fn open_key(
        &mut self,
        parent: u32,
        access: u32,
        attributes: u32,
        name: &[u8],
    ) -> io::Result<(u32, u32)> {
        let mut request = OpenKeyRequest {
            parent,
            access,
            attributes,
            ..Default::default()
        };
        let reply: OpenKeyReply = self.call(&mut request, &[name], &mut [])?;
        Ok((reply.header.error, reply.hkey))
    }

    pub fn create_key(
        &mut self,
        access: u32,
        options: u32,
        attributes: &[u8],
        name: &[u8],
    ) -> io::Result<(u32, u32)> {
        let mut request = CreateKeyRequest {
            access,
            options,
            ..Default::default()
        };
        let reply: CreateKeyReply = self.call(&mut request, &[attributes, name], &mut [])?;
        Ok((reply.header.error, reply.hkey))
    }

    pub fn key_value(
        &mut self,
        hkey: u32,
        name: &[u8],
        data: &mut [u8],
    ) -> io::Result<(u32, i32, u32, usize)> {
        let mut request = GetKeyValueRequest {
            hkey,
            ..Default::default()
        };
        request.header().req = GetKeyValueRequest::NUMBER;
        let mut fixed = [0u8; FIXED_SIZE];
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&request as *const GetKeyValueRequest).cast(),
                fixed.as_mut_ptr(),
                size_of::<GetKeyValueRequest>(),
            )
        };
        let size = self.call_raw(&mut fixed, &[name], data)?;
        let reply = unsafe { std::ptr::read_unaligned(fixed.as_ptr().cast::<GetKeyValueReply>()) };
        Ok((reply.header.error, reply.r#type, reply.total, size))
    }

    pub fn close_handle(&mut self, handle: u32) -> io::Result<u32> {
        let mut request = CloseHandleRequest {
            handle,
            ..Default::default()
        };
        let reply: CloseHandleReply = self.call(&mut request, &[], &mut [])?;
        Ok(reply.header.error)
    }

    pub fn init_process_done(&mut self, teb: u64, peb: u64) -> io::Result<()> {
        let mut request = InitProcessDoneRequest {
            teb,
            peb,
            ..Default::default()
        };
        let reply: InitProcessDoneReply = self.call(&mut request, &[], &mut [])?;
        if reply.header.error != 0 {
            return Err(io::Error::other(format!(
                "init_process_done failed with {:#x}",
                reply.header.error
            )));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn spawn_thread(
        &mut self,
        process: u32,
        access: u32,
        flags: u32,
        objattr: &[u8],
        unix_tid: i32,
        teb: u64,
        entry: u64,
    ) -> io::Result<Result<(u32, u32, bool, Self), u32>> {
        use adv_nt::protocol::{InitThreadRequest, NewThreadRequest};
        let (server_request, request) = pipe()?;
        let (reply, reply_write) = pipe()?;
        let (wait, wait_write) = pipe()?;
        let server_req_fd = server_request.as_raw_fd();
        send_fd(&self._socket, self.tid as i32, server_req_fd)?;
        drop(server_request);
        let mut new_req = NewThreadRequest {
            process,
            access,
            flags,
            request_fd: server_req_fd,
            ..Default::default()
        };
        let new_reply = self.call(&mut new_req, &[objattr], &mut [])?;
        if new_reply.header.error != 0 {
            return Ok(Err(new_reply.header.error));
        }
        let tid = new_reply.tid;
        let handle = new_reply.handle;
        let reply_fd = reply_write.as_raw_fd();
        let wait_fd = wait_write.as_raw_fd();
        send_fd(&self._socket, tid as i32, reply_fd)?;
        drop(reply_write);
        send_fd(&self._socket, tid as i32, wait_fd)?;
        drop(wait_write);
        let mut child = Self {
            _socket: self._socket.try_clone()?,
            request,
            reply,
            _wait: wait,
            pid: self.pid,
            tid,
        };
        let mut init = InitThreadRequest {
            unix_tid,
            reply_fd,
            wait_fd,
            teb,
            entry,
            ..Default::default()
        };
        let init_reply = child.call(&mut init, &[], &mut [])?;
        if init_reply.header.error != 0 {
            let _ = self.close_handle(handle);
            return Ok(Err(init_reply.header.error));
        }
        Ok(Ok((tid, handle, init_reply.suspend != 0, child)))
    }

    pub fn suspend_thread(&mut self, handle: u32) -> io::Result<(u32, i32)> {
        use adv_nt::protocol::SuspendThreadRequest;
        let mut req = SuspendThreadRequest {
            handle,
            ..Default::default()
        };
        let reply = self.call(&mut req, &[], &mut [])?;
        Ok((reply.header.error, reply.count))
    }

    pub fn resume_thread(&mut self, handle: u32) -> io::Result<(u32, i32)> {
        use adv_nt::protocol::ResumeThreadRequest;
        let mut req = ResumeThreadRequest {
            handle,
            ..Default::default()
        };
        let reply = self.call(&mut req, &[], &mut [])?;
        Ok((reply.header.error, reply.count))
    }

    pub fn terminate_thread(&mut self, handle: u32, exit_code: u32) -> io::Result<(u32, bool)> {
        use adv_nt::protocol::TerminateThreadRequest;
        let mut req = TerminateThreadRequest {
            handle,
            exit_code: exit_code as i32,
            ..Default::default()
        };
        let reply = self.call(&mut req, &[], &mut [])?;
        Ok((reply.header.error, reply.self_ != 0))
    }

    pub fn duplicate_handle(
        &mut self,
        src_process: u32,
        src_handle: u32,
        dst_process: u32,
        access: u32,
        attributes: u32,
        options: u32,
    ) -> io::Result<(u32, u32)> {
        use adv_nt::protocol::DupHandleRequest;
        let mut req = DupHandleRequest {
            src_process,
            src_handle,
            dst_process,
            access,
            attributes,
            options,
            ..Default::default()
        };
        let reply = self.call(&mut req, &[], &mut [])?;
        Ok((reply.header.error, reply.handle))
    }

    pub fn call_raw(
        &mut self,
        fixed: &mut [u8; FIXED_SIZE],
        data: &[&[u8]],
        reply_data: &mut [u8],
    ) -> io::Result<usize> {
        let request_size: u32 = data.iter().map(|part| part.len() as u32).sum();
        fixed[4..8].copy_from_slice(&request_size.to_ne_bytes());
        fixed[8..12].copy_from_slice(&(reply_data.len() as u32).to_ne_bytes());
        write_all(&self.request, fixed)?;
        for part in data {
            write_all(&self.request, part)?;
        }
        read_exact(&self.reply, fixed)?;
        let size = u32::from_le_bytes(fixed[4..8].try_into().unwrap()) as usize;
        if size > reply_data.len() {
            return Err(io::Error::other("server reply data exceeds the buffer"));
        }
        if size != 0 {
            read_exact(&self.reply, &mut reply_data[..size])?;
        }
        Ok(size)
    }

    // Keep global strings in the prefix's Wine server. Other clients, including
    // the Wine user libraries, see the same IDs, case folding and refcounts.
    pub(super) fn lookup_atom(&mut self, name: &[u8], add: bool) -> io::Result<(u32, u32)> {
        use adv_nt::protocol::{AddAtomRequest, FindAtomRequest};
        if add {
            let reply = self.call(&mut AddAtomRequest::default(), &[name], &mut [])?;
            Ok((reply.header.error, reply.atom))
        } else {
            let reply = self.call(&mut FindAtomRequest::default(), &[name], &mut [])?;
            Ok((reply.header.error, reply.atom))
        }
    }

    pub(super) fn delete_atom(&mut self, atom: u16) -> io::Result<u32> {
        use adv_nt::protocol::DeleteAtomRequest;
        let mut request = DeleteAtomRequest {
            atom: u32::from(atom),
            ..Default::default()
        };
        Ok(self.call(&mut request, &[], &mut [])?.header.error)
    }

    pub(super) fn call<R: Request>(
        &mut self,
        request: &mut R,
        data: &[&[u8]],
        reply_data: &mut [u8],
    ) -> io::Result<R::Reply> {
        request.header().req = R::NUMBER;
        let mut fixed = [0u8; FIXED_SIZE];
        unsafe {
            std::ptr::copy_nonoverlapping(
                (request as *const R).cast(),
                fixed.as_mut_ptr(),
                size_of::<R>(),
            )
        };
        self.call_raw(&mut fixed, data, reply_data)?;
        Ok(unsafe { std::ptr::read_unaligned(fixed.as_ptr().cast()) })
    }
}

fn prefix_socket_dir(prefix: &Path) -> io::Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(prefix)?;
    let uid = unsafe { libc::getuid() };
    Ok(PathBuf::from(format!(
        "/tmp/.wine-{uid}/server-{:x}-{:x}",
        meta.dev(),
        meta.ino()
    )))
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn write_all(fd: &OwnedFd, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let written = unsafe { libc::write(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
        if written <= 0 {
            return Err(io::Error::last_os_error());
        }
        bytes = &bytes[written as usize..];
    }
    Ok(())
}

fn read_exact(fd: &OwnedFd, mut bytes: &mut [u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let mut poll = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut poll, 1, 5000) };
        if ready <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "wineserver reply timed out",
            ));
        }
        let read = unsafe { libc::read(fd.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
        if read <= 0 {
            return Err(io::Error::last_os_error());
        }
        bytes = &mut bytes[read as usize..];
    }
    Ok(())
}

fn recv_fd(socket: &UnixStream) -> io::Result<(u32, RawFd)> {
    let mut version = [0u8; 4];
    let mut iov = libc::iovec {
        iov_base: version.as_mut_ptr().cast(),
        iov_len: version.len(),
    };
    let mut control = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len() as _;
    let mut poll = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut poll, 1, 5000) } <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "wineserver handshake timed out",
        ));
    }
    let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, 0) };
    if n < 4 {
        return Err(io::Error::last_os_error());
    }
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null() {
        return Err(io::Error::other("wineserver handshake sent no descriptor"));
    }
    let fd = unsafe { *(libc::CMSG_DATA(cmsg) as *const RawFd) };
    Ok((u32::from_ne_bytes(version), fd))
}

fn send_fd(socket: &UnixStream, value: i32, fd: RawFd) -> io::Result<()> {
    // Wine's client sends the thread id and the descriptor number together.
    let mut payload = [0u8; 8];
    payload[..4].copy_from_slice(&value.to_ne_bytes());
    payload[4..].copy_from_slice(&(fd as u32).to_ne_bytes());
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as _;
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
        *(libc::CMSG_DATA(cmsg) as *mut RawFd) = fd;
    }
    let n = unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, 0) };
    if n < 8 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// Silence unused import if Read/Write traits stay unused after libc paths.
#[allow(dead_code)]
fn _traits(_: &dyn Read, _: &dyn Write) {}

#[cfg(test)]
mod startup_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn reports_server_stderr_when_startup_fails() {
        let root = std::env::temp_dir().join(format!(
            "hitode-server-error-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("bin")).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let executable = root.join("bin/wineserver");
        fs::write(
            &executable,
            b"#!/bin/sh\nprintf 'test server refusal\\n' >&2\nexit 17\n",
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let error = match ServerProcess::start(&root, &root.join("prefix")) {
            Ok(_) => panic!("a server which exits cannot be ready"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("test server refusal"), "{error}");
        assert!(error.to_string().contains("17"), "{error}");
    }
}
