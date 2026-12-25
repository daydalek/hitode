//! wineserver client and in-process server for a Win64 process.
//!
//! The server runs inside this process on a coroutine stack (see
//! `adv-wineserver`); clients talk to it over the usual master socket and
//! per-thread pipes. Every request pumps the server through [`Progress`]
//! until the reply arrives, so no external `wineserver` binary is needed
//! on any host.

use adv_nt::protocol::{
    CloseHandleReply, CloseHandleRequest, CreateKeyReply, CreateKeyRequest, FIXED_SIZE,
    GetKeyValueReply, GetKeyValueRequest, InitProcessDoneReply, InitProcessDoneRequest,
    OpenKeyReply, OpenKeyRequest, Request,
};
use adv_nt::server::{Connection, Progress, Time};
use std::{
    cell::{Cell, RefCell},
    fs, io,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
struct GuestClock(Cell<Time>);

impl adv_wineserver::Clock for GuestClock {
    fn monotonic(&self) -> u64 {
        self.0.get().monotonic
    }

    fn unix(&self) -> u64 {
        self.0.get().unix
    }
}

struct Driver {
    server: Option<adv_wineserver::Server>,
    started: Instant,
}

thread_local! {
    static RUNNING: RefCell<Option<(PathBuf, Shared, PathBuf)>> = const { RefCell::new(None) };
}

#[derive(Clone)]
pub(super) struct Shared {
    driver: Rc<RefCell<Driver>>,
    clock: GuestClock,
}

impl Shared {
    fn step(&mut self, time: Time) {
        self.clock.0.set(time);
        let mut driver = self.driver.borrow_mut();
        if let Some(server) = driver.server.as_mut() {
            server.step(&self.clock);
        }
    }

    fn time(&self) -> Time {
        server_time(self.driver.borrow().started)
    }
}

impl Progress for Shared {
    fn run_server(&mut self, time: Time) {
        self.step(time);
    }
}

fn server_time(started: Instant) -> Time {
    let monotonic = started.elapsed().as_nanos() as u64 / 100;
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() * 10_000_000 + u64::from(d.subsec_nanos() / 100))
        .unwrap_or(0);
    Time { monotonic, unix }
}

/// The in-process wineserver for one prefix.
pub struct ServerProcess {
    shared: Shared,
    pub socket_dir: PathBuf,
}

impl ServerProcess {
    pub fn start(dist: &Path, prefix: &Path) -> io::Result<Self> {
        fs::create_dir_all(prefix)?;
        let prefix = prefix
            .canonicalize()
            .unwrap_or_else(|_| prefix.to_path_buf());
        if let Some((running_prefix, shared, socket_dir)) =
            RUNNING.with(|running| running.borrow().clone())
        {
            if running_prefix != prefix {
                return Err(io::Error::other(
                    "an in-process wineserver for a different prefix is already running",
                ));
            }
            return Ok(Self { shared, socket_dir });
        }
        let started = Instant::now();
        let clock = GuestClock(Cell::new(server_time(started)));
        let mut server = adv_wineserver::Server::start(
            &adv_wineserver::Config {
                prefix: prefix.clone(),
                server_dir: prefix.join("server"),
                install: dist.to_path_buf(),
                debug: 0,
                arch: "win64",
            },
            &clock,
        )
        .map_err(|e| io::Error::other(e.to_string()))?;
        server.keep_alive();
        let socket_dir = server
            .socket_dir()
            .ok_or_else(|| io::Error::other("in-process wineserver has no socket"))?;
        let shared = Shared {
            driver: Rc::new(RefCell::new(Driver {
                server: Some(server),
                started,
            })),
            clock: clock.clone(),
        };
        RUNNING.with(|running| {
            *running.borrow_mut() = Some((prefix, shared.clone(), socket_dir.clone()));
        });
        Ok(Self { shared, socket_dir })
    }

    pub fn shared(&self) -> Shared {
        self.shared.clone()
    }
}

pub struct Client {
    connection: Connection,
    progress: Shared,
    pub pid: u32,
    pub tid: u32,
}

impl Client {
    pub fn connect(shared: Shared, socket_dir: &Path) -> io::Result<Self> {
        let mut progress = shared.clone();
        let time = progress.time();
        let (connection, first) =
            Connection::connect(socket_dir, &mut progress, time).map_err(io::Error::other)?;
        Ok(Self {
            connection,
            progress: shared,
            pid: first.pid,
            tid: first.tid,
        })
    }

    fn request<R: Request>(
        &mut self,
        request: &mut R,
        data: &[&[u8]],
        reply_data: &mut [u8],
    ) -> io::Result<R::Reply> {
        let time = self.progress.time();
        let (reply, _) = self
            .connection
            .request(&mut self.progress, time, request, data, reply_data)
            .map_err(io::Error::other)?;
        Ok(reply)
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
        let reply: OpenKeyReply = self.request(&mut request, &[name], &mut [])?;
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
        let reply: CreateKeyReply = self.request(&mut request, &[attributes, name], &mut [])?;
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
        let reply: CloseHandleReply = self.request(&mut request, &[], &mut [])?;
        Ok(reply.header.error)
    }

    pub fn init_process_done(&mut self, teb: u64, peb: u64) -> io::Result<()> {
        let mut request = InitProcessDoneRequest {
            teb,
            peb,
            ..Default::default()
        };
        let reply: InitProcessDoneReply = self.request(&mut request, &[], &mut [])?;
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
        use adv_nt::protocol::NewThreadRequest;
        let prepared = self
            .connection
            .prepare_thread(self.tid)
            .map_err(io::Error::other)?;
        let request_fd = prepared.request_fd();
        let mut new_req = NewThreadRequest {
            process,
            access,
            flags,
            request_fd,
            ..Default::default()
        };
        let new_reply: adv_nt::protocol::NewThreadReply =
            self.request(&mut new_req, &[objattr], &mut [])?;
        if new_reply.header.error != 0 {
            return Ok(Err(new_reply.header.error));
        }
        let tid = new_reply.tid;
        let handle = new_reply.handle;
        let socket = self
            .connection
            .try_clone_socket()
            .map_err(io::Error::other)?;
        let mut progress = self.progress.clone();
        let time = progress.time();
        let (connection, suspended) =
            match prepared.init(socket, &mut progress, time, tid, unix_tid, teb, entry) {
                Ok(pair) => pair,
                Err(error) => {
                    let _ = self.close_handle(handle);
                    return Err(io::Error::other(error.to_string()));
                }
            };
        Ok(Ok((
            tid,
            handle,
            suspended,
            Self {
                connection,
                progress: self.progress.clone(),
                pid: self.pid,
                tid,
            },
        )))
    }

    pub fn suspend_thread(&mut self, handle: u32) -> io::Result<(u32, i32)> {
        use adv_nt::protocol::SuspendThreadRequest;
        let mut req = SuspendThreadRequest {
            handle,
            ..Default::default()
        };
        let reply = self.request(&mut req, &[], &mut [])?;
        Ok((reply.header.error, reply.count))
    }

    pub fn resume_thread(&mut self, handle: u32) -> io::Result<(u32, i32)> {
        use adv_nt::protocol::ResumeThreadRequest;
        let mut req = ResumeThreadRequest {
            handle,
            ..Default::default()
        };
        let reply = self.request(&mut req, &[], &mut [])?;
        Ok((reply.header.error, reply.count))
    }

    pub fn terminate_thread(&mut self, handle: u32, exit_code: u32) -> io::Result<(u32, bool)> {
        use adv_nt::protocol::TerminateThreadRequest;
        let mut req = TerminateThreadRequest {
            handle,
            exit_code: exit_code as i32,
            ..Default::default()
        };
        let reply = self.request(&mut req, &[], &mut [])?;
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
        let reply = self.request(&mut req, &[], &mut [])?;
        Ok((reply.header.error, reply.handle))
    }

    pub fn call_raw(
        &mut self,
        fixed: &mut [u8; FIXED_SIZE],
        data: &[&[u8]],
        reply_data: &mut [u8],
    ) -> io::Result<usize> {
        let time = self.progress.time();
        self.connection
            .call_raw(&mut self.progress, time, fixed, data, reply_data)
            .map_err(io::Error::other)
    }

    pub(super) fn lookup_atom(&mut self, name: &[u8], add: bool) -> io::Result<(u32, u32)> {
        use adv_nt::protocol::{AddAtomRequest, FindAtomRequest};
        if add {
            let reply = self.request(&mut AddAtomRequest::default(), &[name], &mut [])?;
            Ok((reply.header.error, reply.atom))
        } else {
            let reply = self.request(&mut FindAtomRequest::default(), &[name], &mut [])?;
            Ok((reply.header.error, reply.atom))
        }
    }

    pub(super) fn delete_atom(&mut self, atom: u16) -> io::Result<u32> {
        use adv_nt::protocol::DeleteAtomRequest;
        let mut request = DeleteAtomRequest {
            atom: u32::from(atom),
            ..Default::default()
        };
        Ok(self.request(&mut request, &[], &mut [])?.header.error)
    }

    pub(super) fn call<R: Request>(
        &mut self,
        request: &mut R,
        data: &[&[u8]],
        reply_data: &mut [u8],
    ) -> io::Result<R::Reply> {
        self.request(request, data, reply_data)
    }
}
