//! Blocking local IPC for the herdr-core-compatible endpoint.
//!
//! Unix uses a filesystem socket. Windows uses one named pipe per connection
//! in overlapped mode, because synchronous pipe reads would otherwise block
//! unrelated writes on Windows.

#[cfg(unix)]
pub use unix::{Listener, Stream, bind, connect, remove_endpoint};
#[cfg(windows)]
pub use windows::{Listener, Stream, bind, connect, owner_sid, remove_endpoint};

#[cfg(unix)]
mod unix {
    use std::fs;
    use std::io::{self, Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    pub struct Stream(UnixStream);

    impl Stream {
        pub fn try_clone(&self) -> io::Result<Stream> {
            self.0.try_clone().map(Stream)
        }

        pub fn shutdown_write(&self) -> io::Result<()> {
            self.0.shutdown(std::net::Shutdown::Write)
        }
    }

    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for Stream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    pub struct Listener {
        inner: UnixListener,
        path: PathBuf,
    }

    impl Listener {
        pub fn accept(&self) -> io::Result<Stream> {
            self.inner.accept().map(|(stream, _)| Stream(stream))
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    pub fn connect(path: &Path) -> io::Result<Stream> {
        UnixStream::connect(path).map(Stream)
    }

    #[cfg(target_os = "linux")]
    fn chmod_socket(path: &std::ffi::CStr) -> io::Result<()> {
        // Old glibc rejects AT_SYMLINK_NOFOLLOW even for a real socket. Pin the
        // inode with O_PATH|O_NOFOLLOW instead, prove it is a socket, then chmod
        // through /proc: the pinned descriptor makes path substitution irrelevant.
        unsafe {
            let fd = libc::open(path.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let result = (|| {
                let mut stat: libc::stat = std::mem::zeroed();
                if libc::fstat(fd, &mut stat) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "socket path was replaced before its permissions were set",
                    ));
                }
                let proc = std::ffi::CString::new(format!("/proc/self/fd/{fd}"))
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad fd path"))?;
                if libc::chmod(proc.as_ptr(), 0o600) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })();
            libc::close(fd);
            result
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    fn chmod_socket(path: &std::ffi::CStr) -> io::Result<()> {
        if unsafe {
            libc::fchmodat(
                libc::AT_FDCWD,
                path.as_ptr(),
                0o600,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn listener(inner: UnixListener, path: &Path) -> io::Result<Listener> {
        // The socket is terminal control: never inherit a permissive umask.
        // chmod without following a symlink: a shared directory could replace
        // the socket path before a plain chmod, retargeting it at a victim file.
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket path contains NUL"))?;
        chmod_socket(&c_path)?;
        Ok(Listener {
            inner,
            path: path.to_path_buf(),
        })
    }

    pub fn bind(path: &Path) -> io::Result<Listener> {
        if let Some(parent) = path.parent() {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        match UnixListener::bind(path) {
            Ok(inner) => listener(inner, path),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                if connect(path).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("another server is already listening at {}", path.display()),
                    ));
                }
                // A stale filesystem socket survives a crash; nothing can accept on it.
                // Never mistake a regular file at a configured path for one.
                use std::os::unix::fs::FileTypeExt;
                let kind = fs::symlink_metadata(path)?.file_type();
                if !kind.is_socket() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("{} exists and is not a socket", path.display()),
                    ));
                }
                fs::remove_file(path)?;
                UnixListener::bind(path).and_then(|inner| listener(inner, path))
            }
            Err(error) => Err(error),
        }
    }

    pub fn remove_endpoint(path: &Path) {
        let _ = fs::remove_file(path);
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        fn scratch(name: &str) -> PathBuf {
            std::env::temp_dir().join(format!("hc-rex-ipc-{name}-{}", std::process::id()))
        }

        #[test]
        fn bind_refuses_a_regular_file_and_keeps_it() {
            let path = scratch("regular");
            fs::write(&path, b"keep").unwrap();
            assert!(bind(&path).is_err());
            assert_eq!(fs::read(&path).unwrap(), b"keep");
            let _ = fs::remove_file(path);
        }

        #[test]
        fn bound_sockets_are_private() {
            let path = scratch("private");
            let listener = bind(&path).unwrap();
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            drop(listener);
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::ffi::OsStr;
    use std::io::{self, Read, Write};
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Security::Authorization::*;
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::*;
    use windows_sys::Win32::System::Pipes::*;
    use windows_sys::Win32::System::Threading::*;
    use windows_sys::core::BOOL;

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }

    fn check(ok: BOOL) -> io::Result<()> {
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn event() -> io::Result<OwnedHandle> {
        let handle = unsafe { CreateEventW(null(), 1, 0, null()) };
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
        }
    }

    struct Pipe {
        handle: OwnedHandle,
        read_stopped: OwnedHandle,
        nonblocking: AtomicBool,
    }

    impl Pipe {
        fn new(handle: HANDLE) -> io::Result<Self> {
            let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
            Ok(Self {
                handle,
                read_stopped: event()?,
                nonblocking: AtomicBool::new(false),
            })
        }

        fn raw(&self) -> HANDLE {
            self.handle.as_raw_handle() as HANDLE
        }

        fn io(
            &self,
            reading: bool,
            op: impl FnOnce(HANDLE, *mut OVERLAPPED) -> BOOL,
        ) -> io::Result<usize> {
            unsafe {
                let stopped = self.read_stopped.as_raw_handle();
                if reading && WaitForSingleObject(stopped, 0) == WAIT_OBJECT_0 {
                    return Ok(0);
                }
                let event = event()?;
                let mut ov: OVERLAPPED = zeroed();
                ov.hEvent = event.as_raw_handle() as HANDLE;
                if op(self.raw(), &mut ov) == 0 {
                    let err = GetLastError();
                    if err != ERROR_IO_PENDING {
                        return match err {
                            ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED => Ok(0),
                            _ => Err(io::Error::from_raw_os_error(err as i32)),
                        };
                    }
                    if reading {
                        let wait =
                            WaitForMultipleObjects(2, [stopped, ov.hEvent].as_ptr(), 0, INFINITE);
                        if wait != WAIT_OBJECT_0 + 1 {
                            let result = if wait == WAIT_OBJECT_0 {
                                Ok(0)
                            } else {
                                Err(io::Error::last_os_error())
                            };
                            CancelIoEx(self.raw(), &ov);
                            let mut ignored = 0;
                            GetOverlappedResult(self.raw(), &ov, &mut ignored, 1);
                            return result;
                        }
                    }
                }
                let mut n = 0u32;
                if GetOverlappedResult(self.raw(), &ov, &mut n, 1) == 0 {
                    return match GetLastError() {
                        ERROR_BROKEN_PIPE
                        | ERROR_NO_DATA
                        | ERROR_PIPE_NOT_CONNECTED
                        | ERROR_OPERATION_ABORTED => Ok(0),
                        err => Err(io::Error::from_raw_os_error(err as i32)),
                    };
                }
                Ok(n as usize)
            }
        }

        fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            if self.nonblocking.load(Ordering::Relaxed) && !buf.is_empty() {
                // Overlapped ReadFile waits when the pipe is empty, which would
                // starve the caller's write side. This stream has one reader, so
                // a positive byte count cannot be consumed before the read below.
                let mut available = 0u32;
                let ok = unsafe {
                    PeekNamedPipe(
                        self.raw(),
                        null_mut(),
                        0,
                        null_mut(),
                        &mut available,
                        null_mut(),
                    )
                };
                if ok == 0 {
                    return match unsafe { GetLastError() } {
                        ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED => Ok(0),
                        err => Err(io::Error::from_raw_os_error(err as i32)),
                    };
                }
                if available == 0 {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
            }
            self.io(true, |h, ov| unsafe {
                ReadFile(
                    h,
                    buf.as_mut_ptr(),
                    buf.len().min(u32::MAX as usize) as u32,
                    null_mut(),
                    ov,
                )
            })
        }

        fn write(&self, buf: &[u8]) -> io::Result<usize> {
            let n = self.io(false, |h, ov| unsafe {
                WriteFile(
                    h,
                    buf.as_ptr(),
                    buf.len().min(u32::MAX as usize) as u32,
                    null_mut(),
                    ov,
                )
            })?;
            if n == 0 && !buf.is_empty() {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            Ok(n)
        }
    }

    #[derive(Clone)]
    pub struct Stream(Arc<Pipe>);

    impl Stream {
        pub fn try_clone(&self) -> io::Result<Stream> {
            Ok(self.clone())
        }

        pub fn shutdown_write(&self) -> io::Result<()> {
            // Windows named pipes have no independent write-side shutdown.
            Ok(())
        }

        pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
            self.0.nonblocking.store(nonblocking, Ordering::Relaxed);
            Ok(())
        }
    }

    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for Stream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub fn connect(path: &Path) -> io::Result<Stream> {
        let name = wide(path.as_os_str());
        for _ in 0..50 {
            let h = unsafe {
                let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    null(),
                    OPEN_EXISTING,
                    flags,
                    null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                return Ok(Stream(Arc::new(Pipe::new(h)?)));
            }
            if unsafe { GetLastError() } != ERROR_PIPE_BUSY {
                return Err(io::Error::last_os_error());
            }
            unsafe { WaitNamedPipeW(name.as_ptr(), 100) };
        }
        Err(io::Error::from(io::ErrorKind::TimedOut))
    }

    pub fn owner_sid() -> io::Result<String> {
        unsafe {
            let mut token = null_mut();
            check(OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY,
                &mut token,
            ))?;
            let token = OwnedHandle::from_raw_handle(token as RawHandle);
            let mut n = 0u32;
            GetTokenInformation(
                token.as_raw_handle() as HANDLE,
                TokenUser,
                null_mut(),
                0,
                &mut n,
            );
            let mut user = vec![0usize; (n as usize).div_ceil(size_of::<usize>())];
            check(GetTokenInformation(
                token.as_raw_handle() as HANDLE,
                TokenUser,
                user.as_mut_ptr().cast(),
                n,
                &mut n,
            ))?;
            let mut sid = null_mut();
            check(ConvertSidToStringSidW(
                (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                &mut sid,
            ))?;
            let len = (0..).take_while(|&i| *sid.add(i) != 0).count();
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(sid, len));
            LocalFree(sid.cast());
            Ok(text)
        }
    }

    fn owner_sid_and_level() -> io::Result<(String, &'static str)> {
        unsafe {
            let sid_text = owner_sid()?;
            let mut token = null_mut();
            check(OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY,
                &mut token,
            ))?;
            let token = OwnedHandle::from_raw_handle(token as RawHandle);
            let mut elevation: TOKEN_ELEVATION = zeroed();
            let mut n = 0u32;
            check(GetTokenInformation(
                token.as_raw_handle() as HANDLE,
                TokenElevation,
                (&raw mut elevation).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut n,
            ))?;
            Ok((
                sid_text,
                if elevation.TokenIsElevated != 0 {
                    "HI"
                } else {
                    "ME"
                },
            ))
        }
    }

    fn pipe_security() -> io::Result<*const SECURITY_ATTRIBUTES> {
        static MADE: OnceLock<usize> = OnceLock::new();
        if let Some(sa) = MADE.get() {
            return Ok(*sa as *const SECURITY_ATTRIBUTES);
        }
        let (sid_text, level) = owner_sid_and_level()?;
        let sddl = wide(OsStr::new(&format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;{sid_text})S:(ML;;NRNW;;;{level})"
        )));
        unsafe {
            let mut sd = null_mut();
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            ))?;
            let sa = Box::leak(Box::new(SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            }));
            Ok(*MADE.get_or_init(|| sa as *const _ as usize) as *const SECURITY_ATTRIBUTES)
        }
    }

    fn new_instance(name: &[u16], first: bool) -> io::Result<Pipe> {
        let flags = PIPE_ACCESS_DUPLEX
            | FILE_FLAG_OVERLAPPED
            | if first {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                flags,
                mode,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                pipe_security()?,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Pipe::new(h)
    }

    pub struct Listener {
        name: Vec<u16>,
        next: Mutex<Option<Pipe>>,
        path: PathBuf,
    }

    impl Listener {
        pub fn accept(&self) -> io::Result<Stream> {
            let pipe = match self.next.lock().unwrap_or_else(|p| p.into_inner()).take() {
                Some(pipe) => pipe,
                None => new_instance(&self.name, false)?,
            };
            let connected = pipe.io(false, |h, ov| unsafe { ConnectNamedPipe(h, ov) });
            match connected {
                Ok(_) => {}
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) => {}
                Err(e) => return Err(e),
            }
            *self.next.lock().unwrap_or_else(|p| p.into_inner()) =
                Some(new_instance(&self.name, false)?);
            Ok(Stream(Arc::new(pipe)))
        }
    }

    pub fn bind(path: &Path) -> io::Result<Listener> {
        if connect(path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("another server is already listening at {}", path.display()),
            ));
        }
        let name = wide(path.as_os_str());
        let first = new_instance(&name, true).map_err(|error| {
            if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
                || error.raw_os_error() == Some(ERROR_FILE_EXISTS as i32)
            {
                io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("the pipe {} is already in use", path.display()),
                )
            } else {
                error
            }
        })?;
        Ok(Listener {
            name,
            next: Mutex::new(Some(first)),
            path: path.to_path_buf(),
        })
    }

    pub fn remove_endpoint(_: &Path) {}
}
