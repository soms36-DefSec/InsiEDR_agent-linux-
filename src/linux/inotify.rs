//! Linux `inotify` event-driven filesystem adapter.
//!
//! Uses `libc` syscalls behind `#[cfg(target_os = "linux")]` with automatic
//! descriptor cleanup on `Drop`, non-blocking reads, queue overflow (`IN_Q_OVERFLOW`)
//! detection, watch-limit handling, and unmount (`IN_UNMOUNT`) awareness.

use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InotifyEventKind {
    Created,
    Modified,
    Deleted,
    RenamedFrom,
    RenamedTo,
    AttributesChanged,
    Accessed,
    Opened,
    Unmounted,
    QueueOverflow,
    Other(u32),
}

#[derive(Debug, Clone)]
pub struct InotifyEvent {
    pub path: PathBuf,
    pub name: Option<String>,
    pub kind: InotifyEventKind,
    pub cookie: u32,
    pub is_dir: bool,
    pub raw_mask: u32,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{InotifyEvent, InotifyEventKind};
    use std::collections::HashMap;
    use std::ffi::{CStr, CString};
    use std::io;
    use std::mem;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    const EVENT_BUF_SIZE: usize = 64 * 1024;
    const WATCH_MASK: u32 = libc::IN_CREATE
        | libc::IN_MODIFY
        | libc::IN_CLOSE_WRITE
        | libc::IN_DELETE
        | libc::IN_DELETE_SELF
        | libc::IN_MOVED_FROM
        | libc::IN_MOVED_TO
        | libc::IN_MOVE_SELF
        | libc::IN_ATTRIB
        | libc::IN_ACCESS
        | libc::IN_OPEN
        | libc::IN_UNMOUNT;

    #[derive(Debug)]
    pub struct InotifyWatcher {
        fd: libc::c_int,
        watches: HashMap<libc::c_int, PathBuf>,
        buf: Vec<u8>,
        pub overflow_count: u64,
        pub watch_limit_errors: u64,
    }

    impl InotifyWatcher {
        pub fn new() -> io::Result<Self> {
            let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                fd,
                watches: HashMap::new(),
                buf: vec![0u8; EVENT_BUF_SIZE],
                overflow_count: 0,
                watch_limit_errors: 0,
            })
        }

        pub fn add_watch(&mut self, path: &Path) -> io::Result<libc::c_int> {
            let c_path = CString::new(path.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in path"))?;
            let wd = unsafe { libc::inotify_add_watch(self.fd, c_path.as_ptr(), WATCH_MASK) };
            if wd < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOSPC) {
                    self.watch_limit_errors += 1;
                }
                return Err(err);
            }
            self.watches.insert(wd, path.to_path_buf());
            Ok(wd)
        }

        pub fn watched_count(&self) -> usize {
            self.watches.len()
        }

        pub fn read_events(&mut self) -> io::Result<Vec<InotifyEvent>> {
            let mut events = Vec::new();
            let n = unsafe {
                libc::read(
                    self.fd,
                    self.buf.as_mut_ptr() as *mut libc::c_void,
                    self.buf.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(events);
                }
                return Err(err);
            }
            let total = n as usize;
            let header_size = mem::size_of::<libc::inotify_event>();
            let mut offset = 0usize;

            while offset + header_size <= total {
                let ptr = unsafe { self.buf.as_ptr().add(offset) as *const libc::inotify_event };
                let ev = unsafe { ptr.read_unaligned() };
                let name_len = ev.len as usize;
                let next_offset = offset + header_size + name_len;
                if next_offset > total {
                    break;
                }

                let name = if name_len > 0 {
                    let name_bytes = &self.buf[offset + header_size..next_offset];
                    CStr::from_bytes_until_nul(name_bytes)
                        .ok()
                        .and_then(|s| s.to_str().ok())
                        .map(|s| s.to_string())
                } else {
                    None
                };

                let base_path = self
                    .watches
                    .get(&ev.wd)
                    .cloned()
                    .unwrap_or_default();
                let full_path = match &name {
                    Some(n) if !base_path.as_os_str().is_empty() => base_path.join(n),
                    _ => base_path,
                };

                let is_dir = (ev.mask & libc::IN_ISDIR) != 0;
                let kind = if (ev.mask & libc::IN_Q_OVERFLOW) != 0 {
                    self.overflow_count += 1;
                    InotifyEventKind::QueueOverflow
                } else if (ev.mask & libc::IN_UNMOUNT) != 0 {
                    self.watches.remove(&ev.wd);
                    InotifyEventKind::Unmounted
                } else if (ev.mask & libc::IN_CREATE) != 0 {
                    InotifyEventKind::Created
                } else if (ev.mask & (libc::IN_MODIFY | libc::IN_CLOSE_WRITE)) != 0 {
                    InotifyEventKind::Modified
                } else if (ev.mask & (libc::IN_DELETE | libc::IN_DELETE_SELF)) != 0 {
                    InotifyEventKind::Deleted
                } else if (ev.mask & libc::IN_MOVED_FROM) != 0 {
                    InotifyEventKind::RenamedFrom
                } else if (ev.mask & (libc::IN_MOVED_TO | libc::IN_MOVE_SELF)) != 0 {
                    InotifyEventKind::RenamedTo
                } else if (ev.mask & libc::IN_ATTRIB) != 0 {
                    InotifyEventKind::AttributesChanged
                } else if (ev.mask & libc::IN_OPEN) != 0 {
                    InotifyEventKind::Opened
                } else if (ev.mask & libc::IN_ACCESS) != 0 {
                    InotifyEventKind::Accessed
                } else {
                    InotifyEventKind::Other(ev.mask)
                };

                events.push(InotifyEvent {
                    path: full_path,
                    name,
                    kind,
                    cookie: ev.cookie,
                    is_dir,
                    raw_mask: ev.mask,
                });
                offset = next_offset;
            }

            Ok(events)
        }
    }

    impl Drop for InotifyWatcher {
        fn drop(&mut self) {
            if self.fd >= 0 {
                unsafe {
                    libc::close(self.fd);
                }
                self.fd = -1;
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::InotifyWatcher;

#[cfg(not(target_os = "linux"))]
#[derive(Debug, Default)]
pub struct InotifyWatcher {
    pub overflow_count: u64,
    pub watch_limit_errors: u64,
}

#[cfg(not(target_os = "linux"))]
impl InotifyWatcher {
    pub fn new() -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "inotify is only supported on Linux",
        ))
    }

    pub fn add_watch(&mut self, _path: &std::path::Path) -> std::io::Result<i32> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "inotify is only supported on Linux",
        ))
    }

    pub fn watched_count(&self) -> usize {
        0
    }

    pub fn read_events(&mut self) -> std::io::Result<Vec<InotifyEvent>> {
        Ok(Vec::new())
    }
}
