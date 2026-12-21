//! Linux `fanotify` event-driven filesystem adapter.
//!
//! Uses `libc` syscalls behind `#[cfg(target_os = "linux")]` with automatic
//! descriptor cleanup on `Drop`, non-blocking reads, optional PID attribution
//! from `fanotify_event_metadata.pid`, and queue overflow (`FAN_Q_OVERFLOW`)
//! tracking. Requires `CAP_SYS_ADMIN` on most kernels for mount/filesystem marks.

use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FanotifyEventKind {
    Opened,
    Accessed,
    Modified,
    CloseWrite,
    QueueOverflow,
    Other(u64),
}

#[derive(Debug, Clone)]
pub struct FanotifyEvent {
    pub pid: Option<u32>,
    pub path: Option<PathBuf>,
    pub kind: FanotifyEventKind,
    pub raw_mask: u64,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{FanotifyEvent, FanotifyEventKind};
    use std::ffi::CString;
    use std::fs;
    use std::io;
    use std::mem;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    const EVENT_BUF_SIZE: usize = 64 * 1024;
    const MARK_MASK: u64 =
        libc::FAN_OPEN | libc::FAN_ACCESS | libc::FAN_MODIFY | libc::FAN_CLOSE_WRITE;

    #[derive(Debug)]
    pub struct FanotifyWatcher {
        fd: libc::c_int,
        marked_paths: usize,
        buf: Vec<u8>,
        pub overflow_count: u64,
    }

    impl FanotifyWatcher {
        pub fn new() -> io::Result<Self> {
            let flags = libc::FAN_CLASS_NOTIF | libc::FAN_NONBLOCK | libc::FAN_CLOEXEC;
            let event_f_flags = libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC;
            let fd = unsafe { libc::fanotify_init(flags as u32, event_f_flags as u32) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                fd,
                marked_paths: 0,
                buf: vec![0u8; EVENT_BUF_SIZE],
                overflow_count: 0,
            })
        }

        pub fn add_mark(&mut self, path: &Path) -> io::Result<()> {
            let c_path = CString::new(path.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in path"))?;
            let rc = unsafe {
                libc::fanotify_mark(
                    self.fd,
                    libc::FAN_MARK_ADD,
                    MARK_MASK,
                    libc::AT_FDCWD,
                    c_path.as_ptr(),
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            self.marked_paths += 1;
            Ok(())
        }

        pub fn marked_count(&self) -> usize {
            self.marked_paths
        }

        pub fn read_events(&mut self) -> io::Result<Vec<FanotifyEvent>> {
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
            let meta_size = mem::size_of::<libc::fanotify_event_metadata>();
            let mut offset = 0usize;

            while offset + meta_size <= total {
                let ptr = unsafe {
                    self.buf.as_ptr().add(offset) as *const libc::fanotify_event_metadata
                };
                let meta = unsafe { ptr.read_unaligned() };
                if meta.event_len < meta_size as u32 {
                    break;
                }
                let next_offset = offset + meta.event_len as usize;
                if next_offset > total {
                    break;
                }

                let pid = if meta.pid > 0 {
                    Some(meta.pid as u32)
                } else {
                    None
                };

                let path = if meta.fd >= 0 {
                    let link = format!("/proc/self/fd/{}", meta.fd);
                    let resolved = fs::read_link(&link).ok();
                    unsafe {
                        libc::close(meta.fd);
                    }
                    resolved
                } else {
                    None
                };

                let kind = if (meta.mask & libc::FAN_Q_OVERFLOW) != 0 {
                    self.overflow_count += 1;
                    FanotifyEventKind::QueueOverflow
                } else if (meta.mask & libc::FAN_CLOSE_WRITE) != 0 {
                    FanotifyEventKind::CloseWrite
                } else if (meta.mask & libc::FAN_MODIFY) != 0 {
                    FanotifyEventKind::Modified
                } else if (meta.mask & libc::FAN_OPEN) != 0 {
                    FanotifyEventKind::Opened
                } else if (meta.mask & libc::FAN_ACCESS) != 0 {
                    FanotifyEventKind::Accessed
                } else {
                    FanotifyEventKind::Other(meta.mask)
                };

                events.push(FanotifyEvent {
                    pid,
                    path,
                    kind,
                    raw_mask: meta.mask,
                });
                offset = next_offset;
            }

            Ok(events)
        }
    }

    impl Drop for FanotifyWatcher {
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
pub use imp::FanotifyWatcher;

#[cfg(not(target_os = "linux"))]
#[derive(Debug, Default)]
pub struct FanotifyWatcher {
    pub overflow_count: u64,
}

#[cfg(not(target_os = "linux"))]
impl FanotifyWatcher {
    pub fn new() -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "fanotify is only supported on Linux",
        ))
    }

    pub fn add_mark(&mut self, _path: &std::path::Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "fanotify is only supported on Linux",
        ))
    }

    pub fn marked_count(&self) -> usize {
        0
    }

    pub fn read_events(&mut self) -> std::io::Result<Vec<FanotifyEvent>> {
        Ok(Vec::new())
    }
}
