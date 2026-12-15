//! Linux implementation of the socket operations, calling into the kernel
//! directly via libc syscall wrappers. No lksctp-tools (libsctp) involved.

use std::cell::RefCell;
use std::io;
use std::mem::{self, MaybeUninit};
use std::net::{Shutdown, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread::LocalKey;

use crate::addr;
use crate::cmsg;
use crate::notification::{self, Notification};
use crate::sys;
use crate::types::{
    AssocId, AssocInfo, AssocStats, AssocStatus, EventType, Family, InitParams, PeerAddrInfo,
    PeerAddrParams, RcvInfo, RecvEntry, RecvMsg, RtoInfo, SackInfo, SendInfo, SendMsg, Style,
};

// -- buffer sizes ------------------------------------------------------------

/// Room for any sockaddr this crate packs or the kernel reports.
const NAME_SPACE: usize = 128;

/// Control buffer for sending one SCTP_SNDINFO cmsg.
const SND_CMSG_SPACE: usize = cmsg::space(size_of::<sys::sctp_sndinfo>());

/// Received control messages: room for SCTP_RCVINFO plus slack for
/// SCTP_NXTINFO or anything else the kernel decides to attach.
const RCV_CMSG_SPACE: usize = 192;

/// Most messages handed to one `sendmmsg`/`recvmmsg` call; the kernel
/// clamps `vlen` to `UIO_MAXIOV` (1024) anyway.
const MAX_MMSG: usize = 1024;

/// Storage for one sockaddr filled in by the kernel.
type NameBuf = [u8; NAME_SPACE];

/// Storage for one sockaddr this crate packs for the kernel.
type PackedAddr = [u8; addr::SOCKADDR_IN6_LEN];

/// Keeps cmsg buffers safely aligned for the kernel's cmsghdr writes.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct CmsgBuf<const N: usize>([u8; N]);

/// Backing storage one `sendmmsg` entry points into.
struct SendSlot {
    name: PackedAddr,
    namelen: usize,
    control: CmsgBuf<SND_CMSG_SPACE>,
    controllen: usize,
    iov: libc::iovec,
}

/// Backing storage one `recvmmsg` entry points into.
struct RecvSlot {
    name: NameBuf,
    control: CmsgBuf<RCV_CMSG_SPACE>,
    iov: libc::iovec,
}

/// Per-entry storage and headers for one batch call, kept per thread and
/// reused so that a steady stream of batches allocates (and zero-fills)
/// nothing: only growth to a larger batch than seen before on the thread
/// allocates. The pointers left behind from an earlier call are never read;
/// every call rewrites the entries it uses before the syscall.
///
/// Retained size is bounded by `MAX_MMSG` entries: about 400 KiB for
/// receive plus 160 KiB for send, per thread that used a full batch.
struct MmsgScratch<S> {
    slots: Vec<S>,
    hdrs: Vec<libc::mmsghdr>,
}

impl<S> MmsgScratch<S> {
    const fn new() -> Self {
        MmsgScratch {
            slots: Vec::new(),
            hdrs: Vec::new(),
        }
    }
}

thread_local! {
    static SEND_SCRATCH: RefCell<MmsgScratch<SendSlot>> = const { RefCell::new(MmsgScratch::new()) };
    static RECV_SCRATCH: RefCell<MmsgScratch<RecvSlot>> = const { RefCell::new(MmsgScratch::new()) };
}

/// Runs `f` with this thread's scratch, or with a fresh one if it is in
/// use (never expected) or already destroyed (thread teardown).
fn with_scratch<S: 'static, R>(
    key: &'static LocalKey<RefCell<MmsgScratch<S>>>,
    f: impl FnOnce(&mut MmsgScratch<S>) -> R,
) -> R {
    let mut f = Some(f);
    let done = key.try_with(|cell| {
        let mut scratch = cell.try_borrow_mut().ok()?;
        Some((f.take().expect("called once"))(&mut scratch))
    });
    match done {
        Ok(Some(r)) => r,
        _ => (f.take().expect("called once"))(&mut MmsgScratch::new()),
    }
}

/// Points `hdrs` at the first `n` slots, one header each. All pointers come
/// from one base pointer, so they stay valid together; `fill` sets the
/// header fields.
fn build_hdrs<S>(
    slots: &mut [S],
    hdrs: &mut Vec<libc::mmsghdr>,
    n: usize,
    fill: impl Fn(*mut S, &mut libc::msghdr),
) {
    debug_assert!(n <= slots.len());
    let base = slots.as_mut_ptr();
    hdrs.clear();
    hdrs.extend((0..n).map(|i| {
        let mut hdr: libc::mmsghdr = unsafe { mem::zeroed() };
        fill(unsafe { base.add(i) }, &mut hdr.msg_hdr);
        hdr
    }));
}

// -- syscall results ---------------------------------------------------------

fn cvt(ret: libc::c_int) -> io::Result<libc::c_int> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

fn cvt_size(ret: libc::ssize_t) -> io::Result<usize> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret as usize)
    }
}

fn checked_buffer_size(size: usize) -> io::Result<i32> {
    i32::try_from(size).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket buffer size exceeds i32::MAX",
        )
    })
}

/// Byte length of a packed address list, which the bindx/connectx options
/// take as an `int`; a list too long for that is refused rather than
/// truncated.
fn packed_len(len: usize) -> io::Result<i32> {
    i32::try_from(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "address list exceeds i32::MAX bytes",
        )
    })
}

/// Interprets a failed `SCTP_SOCKOPT_CONNECTX3`. `EINPROGRESS` means
/// "establishment continues in the background" on a non-blocking socket,
/// but the kernel returns the same value on a *blocking* socket whose
/// `SO_SNDTIMEO` expired (`sctp_wait_for_connect` jumps to `do_nonblock`),
/// which is a timeout from the caller's point of view.
fn classify_connectx_error(error: io::Error, fl_flags: i32) -> io::Result<()> {
    if error.raw_os_error() != Some(libc::EINPROGRESS) {
        Err(error)
    } else if fl_flags & libc::O_NONBLOCK != 0 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "SCTP association setup timed out (SO_SNDTIMEO)",
        ))
    }
}

// -- message headers -----------------------------------------------------------

/// Writes the SCTP_SNDINFO cmsg for `info` into `control`, returning the
/// control length to report in `msg_controllen`.
fn write_sndinfo(control: &mut CmsgBuf<SND_CMSG_SPACE>, info: &SendInfo) -> usize {
    let sndinfo = info.to_sys();
    let sndinfo_bytes: [u8; size_of::<sys::sctp_sndinfo>()] = unsafe { mem::transmute(sndinfo) };
    cmsg::write(
        &mut control.0,
        sys::IPPROTO_SCTP,
        sys::SCTP_CMSG_SNDINFO,
        &sndinfo_bytes,
    )
}

/// Extracts the SCTP_RCVINFO cmsg, if present, from received control data.
fn read_rcvinfo(control: &[u8]) -> Option<RcvInfo> {
    let mut info = None;
    for (level, ty, data) in cmsg::iter(control) {
        if level == sys::IPPROTO_SCTP
            && ty == sys::SCTP_CMSG_RCVINFO
            && data.len() >= size_of::<sys::sctp_rcvinfo>()
        {
            let raw: sys::sctp_rcvinfo =
                unsafe { std::ptr::read_unaligned(data.as_ptr() as *const sys::sctp_rcvinfo) };
            info = Some(RcvInfo::from_sys(&raw));
        }
    }
    info
}

/// Decodes a sockaddr of `len` bytes the kernel wrote into `name`; `None`
/// when it reported no address.
fn read_from(name: &[u8], len: libc::socklen_t) -> Option<SocketAddr> {
    let len = (len as usize).min(name.len());
    if len == 0 {
        return None;
    }
    addr::read_sockaddr(&name[..len]).map(|(a, _)| a)
}

/// The first `len` bytes (clamped to the buffer) of storage the kernel
/// filled in, without having zeroed it beforehand.
///
/// # Safety
/// The kernel must have written at least that many bytes of `buf`.
unsafe fn kernel_written<T>(buf: &MaybeUninit<T>, len: usize) -> &[u8] {
    let len = len.min(size_of::<T>());
    unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) }
}

/// Like [`read_from`], for calls that must report an address.
fn require_addr(name: &[u8], len: libc::socklen_t, what: &'static str) -> io::Result<SocketAddr> {
    read_from(name, len).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, what))
}

/// Packs `addr` into a kernel sockaddr_storage; zeroed when `None`
/// (meaning "association/endpoint default" for per-address sockopts).
fn pack_optional_addr(addr: Option<&SocketAddr>) -> sys::sockaddr_storage {
    let mut storage = sys::sockaddr_storage::zeroed();
    if let Some(a) = addr {
        addr::write_sockaddr(a, &mut storage.bytes);
    }
    storage
}

/// The received control length, bounded by the buffer this crate supplied.
// `msg_controllen` is `size_t` on glibc but `socklen_t` on musl.
#[allow(clippy::unnecessary_cast)]
fn controllen(hdr: &libc::msghdr) -> usize {
    (hdr.msg_controllen as usize).min(RCV_CMSG_SPACE)
}

fn is_notification(hdr: &libc::msghdr) -> bool {
    hdr.msg_flags & sys::MSG_NOTIFICATION != 0
}

fn is_eor(hdr: &libc::msghdr) -> bool {
    hdr.msg_flags & sys::MSG_EOR != 0
}

impl SendSlot {
    fn zeroed() -> SendSlot {
        SendSlot {
            name: [0; addr::SOCKADDR_IN6_LEN],
            namelen: 0,
            control: CmsgBuf([0; SND_CMSG_SPACE]),
            controllen: 0,
            iov: libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
        }
    }

    /// Points the slot at `msg`, writing only the bytes the kernel reads.
    fn fill(&mut self, msg: &SendMsg<'_>) {
        self.iov = libc::iovec {
            iov_base: msg.buf().as_ptr() as *mut libc::c_void,
            iov_len: msg.buf().len(),
        };
        self.controllen = write_sndinfo(&mut self.control, msg.info());
        self.namelen = match msg.addr() {
            Some(a) => addr::write_sockaddr(&a, &mut self.name),
            None => 0,
        };
    }
}

impl RecvSlot {
    fn zeroed() -> RecvSlot {
        RecvSlot {
            name: [0; NAME_SPACE],
            control: CmsgBuf([0; RCV_CMSG_SPACE]),
            iov: libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
        }
    }

    /// The first `len` received bytes (clamped to the buffer).
    ///
    /// # Safety
    /// The caller's buffer this slot points into must still be exclusively
    /// borrowed and not otherwise accessed.
    unsafe fn data(&self, len: usize) -> &[u8] {
        let len = len.min(self.iov.iov_len);
        unsafe { std::slice::from_raw_parts(self.iov.iov_base as *const u8, len) }
    }
}

// -- the socket ----------------------------------------------------------------

pub(crate) struct Socket {
    fd: OwnedFd,
    deferred: DeferredError,
}

/// An error a batch receive could not return alongside the items it did
/// receive. The next receive call reports it, as the kernel does for a
/// `recvmmsg` error that follows the first message.
#[derive(Default)]
struct DeferredError {
    set: AtomicBool,
    err: Mutex<Option<io::Error>>,
}

impl DeferredError {
    /// Stores `e` unless an earlier error is still pending.
    fn put(&self, e: io::Error) {
        let mut slot = self.err.lock().unwrap_or_else(PoisonError::into_inner);
        slot.get_or_insert(e);
        self.set.store(true, Ordering::Release);
    }

    /// Takes the pending error; one atomic load when there is none.
    fn take(&self) -> Option<io::Error> {
        if !self.set.load(Ordering::Acquire) {
            return None;
        }
        let mut slot = self.err.lock().unwrap_or_else(PoisonError::into_inner);
        self.set.store(false, Ordering::Relaxed);
        slot.take()
    }
}

impl Socket {
    fn from_owned(fd: OwnedFd) -> Socket {
        Socket {
            fd,
            deferred: DeferredError::default(),
        }
    }

    fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub(crate) fn new(family: Family, style: Style) -> io::Result<Socket> {
        let domain = match family {
            Family::Ipv4 => libc::AF_INET,
            Family::Ipv6 => libc::AF_INET6,
        };
        let ty = match style {
            Style::OneToOne => libc::SOCK_STREAM,
            Style::OneToMany => libc::SOCK_SEQPACKET,
        };
        let fd = cvt(unsafe { libc::socket(domain, ty | libc::SOCK_CLOEXEC, sys::IPPROTO_SCTP) })?;
        let sock = Socket::from_owned(unsafe { OwnedFd::from_raw_fd(fd) });
        sock.enable_rcvinfo()?;
        Ok(sock)
    }

    /// recv_msg() relies on the SCTP_RCVINFO cmsg; enabled on every socket
    /// this crate creates or obtains (accept/peeloff).
    fn enable_rcvinfo(&self) -> io::Result<()> {
        self.setsockopt(sys::SOL_SCTP, sys::SCTP_RECVRCVINFO, &1i32)
    }

    // -- generic sockopt plumbing ------------------------------------------

    fn setsockopt<T>(&self, level: i32, opt: i32, val: &T) -> io::Result<()> {
        cvt(unsafe {
            libc::setsockopt(
                self.raw(),
                level,
                opt,
                val as *const T as *const libc::c_void,
                size_of::<T>() as libc::socklen_t,
            )
        })?;
        Ok(())
    }

    fn getsockopt<T: Copy>(&self, level: i32, opt: i32) -> io::Result<T> {
        let mut val = MaybeUninit::<T>::zeroed();
        let mut len = size_of::<T>() as libc::socklen_t;
        cvt(unsafe {
            libc::getsockopt(
                self.raw(),
                level,
                opt,
                val.as_mut_ptr() as *mut libc::c_void,
                &mut len,
            )
        })?;
        // SAFETY: zero-initialized and (partially) overwritten by the kernel;
        // all T used here are plain-old-data for which any bytes are valid.
        Ok(unsafe { val.assume_init() })
    }

    /// getsockopt variant where fields of `val` are kernel inputs
    /// (e.g. `sstat_assoc_id` for SCTP_STATUS).
    fn getsockopt_inout<T>(&self, level: i32, opt: i32, val: &mut T) -> io::Result<()> {
        let mut len = size_of::<T>() as libc::socklen_t;
        cvt(unsafe {
            libc::getsockopt(
                self.raw(),
                level,
                opt,
                val as *mut T as *mut libc::c_void,
                &mut len,
            )
        })?;
        Ok(())
    }

    // -- addresses / connection setup --------------------------------------

    /// Calls `bind(2)` or `connect(2)` with `addr`.
    fn with_addr(
        &self,
        addr: &SocketAddr,
        call: unsafe extern "C" fn(
            libc::c_int,
            *const libc::sockaddr,
            libc::socklen_t,
        ) -> libc::c_int,
    ) -> io::Result<()> {
        let mut name: PackedAddr = [0; addr::SOCKADDR_IN6_LEN];
        let len = addr::write_sockaddr(addr, &mut name);
        cvt(unsafe {
            call(
                self.raw(),
                name.as_ptr() as *const libc::sockaddr,
                len as libc::socklen_t,
            )
        })?;
        Ok(())
    }

    /// Calls `getsockname(2)` or `getpeername(2)`.
    fn query_addr(
        &self,
        call: unsafe extern "C" fn(
            libc::c_int,
            *mut libc::sockaddr,
            *mut libc::socklen_t,
        ) -> libc::c_int,
        what: &'static str,
    ) -> io::Result<SocketAddr> {
        let mut name: NameBuf = [0; NAME_SPACE];
        let mut len = NAME_SPACE as libc::socklen_t;
        cvt(unsafe {
            call(
                self.raw(),
                name.as_mut_ptr() as *mut libc::sockaddr,
                &mut len,
            )
        })?;
        require_addr(&name, len, what)
    }

    pub(crate) fn bind(&self, addr: &SocketAddr) -> io::Result<()> {
        self.with_addr(addr, libc::bind)
    }

    fn bindx(&self, addrs: &[SocketAddr], opt: i32) -> io::Result<()> {
        let packed = addr::pack_addr_list(addrs);
        let len = packed_len(packed.len())?;
        cvt(unsafe {
            libc::setsockopt(
                self.raw(),
                sys::SOL_SCTP,
                opt,
                packed.as_ptr() as *const libc::c_void,
                len as libc::socklen_t,
            )
        })?;
        Ok(())
    }

    pub(crate) fn bindx_add(&self, addrs: &[SocketAddr]) -> io::Result<()> {
        self.bindx(addrs, sys::SCTP_SOCKOPT_BINDX_ADD)
    }

    pub(crate) fn bindx_remove(&self, addrs: &[SocketAddr]) -> io::Result<()> {
        self.bindx(addrs, sys::SCTP_SOCKOPT_BINDX_REM)
    }

    pub(crate) fn listen(&self, backlog: i32) -> io::Result<()> {
        cvt(unsafe { libc::listen(self.raw(), backlog) })?;
        Ok(())
    }

    pub(crate) fn accept(&self) -> io::Result<(Socket, SocketAddr)> {
        self.accept_with_flags(libc::SOCK_CLOEXEC)
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn accept_nonblocking(&self) -> io::Result<(Socket, SocketAddr)> {
        self.accept_with_flags(libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK)
    }

    fn accept_with_flags(&self, flags: i32) -> io::Result<(Socket, SocketAddr)> {
        let mut name: NameBuf = [0; NAME_SPACE];
        let mut len = NAME_SPACE as libc::socklen_t;
        let fd = cvt(unsafe {
            libc::accept4(
                self.raw(),
                name.as_mut_ptr() as *mut libc::sockaddr,
                &mut len,
                flags,
            )
        })?;
        let sock = Socket::from_owned(unsafe { OwnedFd::from_raw_fd(fd) });
        // Not all options are inherited across accept; re-enable explicitly.
        sock.enable_rcvinfo()?;
        let peer = require_addr(&name, len, "bad peer sockaddr")?;
        Ok((sock, peer))
    }

    pub(crate) fn connect(&self, addr: &SocketAddr) -> io::Result<()> {
        self.with_addr(addr, libc::connect)
    }

    /// `sctp_connectx()` via SCTP_SOCKOPT_CONNECTX3.
    ///
    /// Returns the new association id. On a non-blocking socket the kernel
    /// reports `EINPROGRESS`; the id is still valid, so that case is also
    /// returned as success (establishment completes asynchronously and is
    /// observed via `SCTP_COMM_UP`). On a blocking socket `EINPROGRESS`
    /// only occurs when the send timeout expired and is reported as
    /// `TimedOut`; see [`classify_connectx_error`].
    pub(crate) fn connectx(&self, addrs: &[SocketAddr]) -> io::Result<AssocId> {
        if addrs.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "no addresses"));
        }
        let mut packed = addr::pack_addr_list(addrs);
        let mut param = sys::sctp_getaddrs_old {
            assoc_id: 0,
            addr_num: packed_len(packed.len())?,
            addrs: packed.as_mut_ptr(),
        };
        let mut len = size_of::<sys::sctp_getaddrs_old>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                self.raw(),
                sys::SOL_SCTP,
                sys::SCTP_SOCKOPT_CONNECTX3,
                &mut param as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if ret == 0 {
            return Ok(AssocId(param.assoc_id));
        }
        let e = io::Error::last_os_error();
        let fl_flags = if e.raw_os_error() == Some(libc::EINPROGRESS) {
            cvt(unsafe { libc::fcntl(self.raw(), libc::F_GETFL) })?
        } else {
            0
        };
        classify_connectx_error(e, fl_flags)?;
        Ok(AssocId(param.assoc_id))
    }

    // -- data path ----------------------------------------------------------

    pub(crate) fn send_msg(
        &self,
        buf: &[u8],
        dest: Option<&SocketAddr>,
        info: &SendInfo,
    ) -> io::Result<usize> {
        let mut control = CmsgBuf([0u8; SND_CMSG_SPACE]);
        let clen = write_sndinfo(&mut control, info);

        let mut name: PackedAddr = [0; addr::SOCKADDR_IN6_LEN];
        let mut iov = libc::iovec {
            iov_base: buf.as_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        if let Some(a) = dest {
            msg.msg_namelen = addr::write_sockaddr(a, &mut name) as libc::socklen_t;
            msg.msg_name = name.as_mut_ptr() as *mut libc::c_void;
        }
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = clen as _;

        // MSG_NOSIGNAL: report EPIPE instead of raising SIGPIPE.
        cvt_size(unsafe { libc::sendmsg(self.raw(), &msg, libc::MSG_NOSIGNAL) })
    }

    /// Sends up to `MAX_MMSG` messages with one `sendmmsg(2)`, returning
    /// how many the kernel accepted (a prefix of `msgs`). Payloads are
    /// passed to the kernel in place.
    pub(crate) fn send_mmsg(&self, msgs: &[SendMsg<'_>]) -> io::Result<usize> {
        let msgs = &msgs[..msgs.len().min(MAX_MMSG)];
        if msgs.is_empty() {
            return Ok(0);
        }
        with_scratch(&SEND_SCRATCH, |MmsgScratch { slots, hdrs }| {
            if slots.len() < msgs.len() {
                slots.resize_with(msgs.len(), SendSlot::zeroed);
            }
            for (slot, msg) in slots.iter_mut().zip(msgs) {
                slot.fill(msg);
            }
            build_hdrs(slots, hdrs, msgs.len(), |slot, hdr| unsafe {
                if (*slot).namelen > 0 {
                    hdr.msg_name = (&raw mut (*slot).name).cast();
                    hdr.msg_namelen = (*slot).namelen as libc::socklen_t;
                }
                hdr.msg_iov = &raw mut (*slot).iov;
                hdr.msg_iovlen = 1;
                hdr.msg_control = (&raw mut (*slot).control).cast();
                hdr.msg_controllen = (*slot).controllen as _;
            });

            // MSG_NOSIGNAL: report EPIPE instead of raising SIGPIPE.
            let sent = cvt(unsafe {
                libc::sendmmsg(
                    self.raw(),
                    hdrs.as_mut_ptr(),
                    hdrs.len() as libc::c_uint,
                    libc::MSG_NOSIGNAL as _,
                )
            })?;
            Ok(sent as usize)
        })
    }

    pub(crate) fn recv_msg(
        &self,
        buf: &mut [u8],
        want_from: bool,
    ) -> io::Result<(RecvMsg, Option<SocketAddr>)> {
        if let Some(e) = self.deferred.take() {
            return Err(e);
        }
        // Left uninitialized: only the prefix the kernel reports writing
        // is read back.
        let mut name = MaybeUninit::<NameBuf>::uninit();
        let mut control = MaybeUninit::<CmsgBuf<RCV_CMSG_SPACE>>::uninit();

        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        if want_from {
            msg.msg_name = name.as_mut_ptr().cast();
            msg.msg_namelen = NAME_SPACE as libc::socklen_t;
        }
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = RCV_CMSG_SPACE as _;

        let n = cvt_size(unsafe { libc::recvmsg(self.raw(), &mut msg, 0) })?;
        // SAFETY: the kernel wrote `msg_namelen` (zero unless requested)
        // and `msg_controllen` bytes, which these clamp to the buffers.
        let name = unsafe { kernel_written(&name, msg.msg_namelen as usize) };
        let from = read_from(name, msg.msg_namelen);

        if is_notification(&msg) {
            let note = self.complete_notification(&buf[..n], is_eor(&msg))?;
            return Ok((RecvMsg::Notification(note), from));
        }
        let control = unsafe { kernel_written(&control, controllen(&msg)) };
        Ok((
            RecvMsg::Data {
                len: n,
                info: read_rcvinfo(control),
                eor: is_eor(&msg),
            },
            from,
        ))
    }

    /// Receives up to `MAX_MMSG` messages or notifications with one
    /// `recvmmsg(2)` into `bufs`, replacing the contents of `out`. Payloads
    /// land in `bufs` directly and are not copied afterwards.
    ///
    /// `MSG_WAITFORONE` makes the call wait (subject to blocking mode and
    /// `SO_RCVTIMEO`) only for the first message and return whatever else
    /// is already queued.
    pub(crate) fn recv_mmsg<B: AsMut<[u8]>>(
        &self,
        bufs: &mut [B],
        out: &mut Vec<RecvEntry>,
    ) -> io::Result<usize> {
        out.clear();
        let n = bufs.len().min(MAX_MMSG);
        if n == 0 {
            return Ok(0);
        }
        if let Some(e) = self.deferred.take() {
            return Err(e);
        }
        with_scratch(&RECV_SCRATCH, |MmsgScratch { slots, hdrs }| {
            if slots.len() < n {
                slots.resize_with(n, RecvSlot::zeroed);
            }
            // Each buffer is borrowed once; the slot keeps its pointer and
            // the length handed to the kernel, whatever the caller's AsMut
            // does.
            for (slot, buf) in slots.iter_mut().zip(&mut bufs[..n]) {
                let buf = buf.as_mut();
                slot.iov = libc::iovec {
                    iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                    iov_len: buf.len(),
                };
            }
            build_hdrs(slots, hdrs, n, |slot, hdr| unsafe {
                hdr.msg_name = (&raw mut (*slot).name).cast();
                hdr.msg_namelen = NAME_SPACE as libc::socklen_t;
                hdr.msg_iov = &raw mut (*slot).iov;
                hdr.msg_iovlen = 1;
                hdr.msg_control = (&raw mut (*slot).control).cast();
                hdr.msg_controllen = RCV_CMSG_SPACE as _;
            });

            let got = cvt(unsafe {
                libc::recvmmsg(
                    self.raw(),
                    hdrs.as_mut_ptr(),
                    n as libc::c_uint,
                    libc::MSG_WAITFORONE as _,
                    std::ptr::null_mut(),
                )
            })? as usize;
            self.collect_batch(&slots[..n], &hdrs[..got.min(n)], out)
        })
    }

    /// Turns the entries `recvmmsg` filled into `out`.
    ///
    /// A notification that fails to reassemble or parse is skipped. Its
    /// error is returned now if nothing else was received, and otherwise
    /// deferred to the next receive, so the items around it are kept.
    fn collect_batch(
        &self,
        slots: &[RecvSlot],
        hdrs: &[libc::mmsghdr],
        out: &mut Vec<RecvEntry>,
    ) -> io::Result<usize> {
        let got = hdrs.len();
        // SAFETY: the caller's buffers stay exclusively borrowed by
        // `recv_mmsg` and are not touched until it returns.
        let data = |i: usize| unsafe { slots[i].data(hdrs[i].msg_len as usize) };

        let mut first_err = None;
        let mut i = 0;
        while i < got {
            let hdr = &hdrs[i].msg_hdr;
            let from = read_from(&slots[i].name, hdr.msg_namelen);

            if is_notification(hdr) {
                let start = i;
                let parsed = if is_eor(hdr) {
                    notification::parse(data(i))
                } else {
                    // The kernel keeps reading the rest of a truncated
                    // message into the following slots; join them.
                    let mut assembled = data(i).to_vec();
                    let mut complete = false;
                    while i + 1 < got && is_notification(&hdrs[i + 1].msg_hdr) {
                        i += 1;
                        assembled.extend_from_slice(data(i));
                        if is_eor(&hdrs[i].msg_hdr) {
                            complete = true;
                            break;
                        }
                    }
                    if complete {
                        notification::parse(&assembled)
                    } else if i + 1 == got {
                        // The batch ran out of slots; the remainder is at
                        // the head of the receive queue.
                        self.reassemble_notification(assembled)
                            .and_then(|a| notification::parse(&a))
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "sctp notification reassembly desynchronized",
                        ))
                    }
                };
                match parsed {
                    Ok(note) => out.push(RecvEntry {
                        buf_index: start,
                        msg: RecvMsg::Notification(note),
                        from,
                    }),
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
                i += 1;
                continue;
            }

            let len = data(i).len();
            let info = read_rcvinfo(&slots[i].control.0[..controllen(hdr)]);
            // An empty buffer reads zero bytes of a real message (which the
            // kernel then re-reads into the next slot), so only a non-empty
            // one can tell EOF apart.
            let eof = len == 0 && info.is_none() && slots[i].iov.iov_len > 0;
            out.push(RecvEntry {
                buf_index: i,
                msg: RecvMsg::Data {
                    len,
                    info,
                    eor: is_eor(hdr),
                },
                from,
            });
            if eof {
                // After EOF every further slot repeats it.
                break;
            }
            i += 1;
        }

        match first_err {
            Some(e) if out.is_empty() => Err(e),
            Some(e) => {
                // A deferred WouldBlock would read as "no data" to the async
                // retry loop and lose the readiness edge; report the loss.
                let e = if e.kind() == io::ErrorKind::WouldBlock {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "sctp notification remainder missing",
                    )
                } else {
                    e
                };
                self.deferred.put(e);
                Ok(out.len())
            }
            None => Ok(out.len()),
        }
    }

    /// Parses a notification of which `head` was received. Unless that read
    /// ended the message (`eor`), the rest is read from the socket first.
    ///
    /// Simply erroring out on a truncated notification would leave the
    /// remainder queued in the kernel, and the next receive would misparse
    /// its tail bytes (which a peer can influence, e.g. via a large ERROR
    /// chunk) as a fresh notification, permanently desynchronizing the
    /// stream.
    fn complete_notification(&self, head: &[u8], eor: bool) -> io::Result<Notification> {
        if eor {
            notification::parse(head)
        } else {
            notification::parse(&self.reassemble_notification(head.to_vec())?)
        }
    }

    /// Appends the remaining fragments of a partially delivered
    /// notification to `out`, receiving straight into its spare capacity.
    ///
    /// The kernel keeps the rest of a partially consumed message at the head
    /// of the receive queue, readable immediately — so this loop cannot
    /// block (or return `WouldBlock` on a non-blocking socket) before
    /// reaching `MSG_EOR`. Growth is capped; an absurdly large notification
    /// is drained and reported as an error instead of buffered.
    fn reassemble_notification(&self, mut out: Vec<u8>) -> io::Result<Vec<u8>> {
        const MAX_NOTIFICATION: usize = 1 << 20;
        const CHUNK: usize = 4096;
        let mut oversized = false;
        let mut discard = MaybeUninit::<[u8; CHUNK]>::uninit();
        loop {
            let keep = !oversized && out.len() < MAX_NOTIFICATION;
            let (ptr, cap) = if keep {
                let room = MAX_NOTIFICATION - out.len();
                out.reserve(CHUNK.min(room));
                let spare = out.spare_capacity_mut();
                let cap = spare.len().min(room);
                (spare.as_mut_ptr().cast::<libc::c_void>(), cap)
            } else {
                (discard.as_mut_ptr().cast::<libc::c_void>(), CHUNK)
            };
            let mut iov = libc::iovec {
                iov_base: ptr,
                iov_len: cap,
            };
            let mut msg: libc::msghdr = unsafe { mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            let n = cvt_size(unsafe { libc::recvmsg(self.raw(), &mut msg, 0) })?;
            if !is_notification(&msg) {
                // Should be impossible; refuse to mix user data into a
                // notification rather than corrupt both streams.
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sctp notification reassembly desynchronized",
                ));
            }
            if keep {
                // SAFETY: the kernel initialized `n <= cap` spare bytes.
                unsafe { out.set_len(out.len() + n.min(cap)) };
            } else if n > 0 {
                oversized = true;
            }
            if is_eor(&msg) {
                return if oversized {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "sctp notification larger than 1 MiB discarded",
                    ))
                } else {
                    Ok(out)
                };
            }
        }
    }

    // -- socket options ------------------------------------------------------

    pub(crate) fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        let flags = cvt(unsafe { libc::fcntl(self.raw(), libc::F_GETFL) })?;
        let new = if nonblocking {
            flags | libc::O_NONBLOCK
        } else {
            flags & !libc::O_NONBLOCK
        };
        if new != flags {
            cvt(unsafe { libc::fcntl(self.raw(), libc::F_SETFL, new) })?;
        }
        Ok(())
    }

    pub(crate) fn subscribe_event(&self, event: EventType, on: bool) -> io::Result<()> {
        self.subscribe_event_for(AssocId::FUTURE, event, on)
    }

    pub(crate) fn subscribe_event_for(
        &self,
        assoc_id: AssocId,
        event: EventType,
        on: bool,
    ) -> io::Result<()> {
        let ev = sys::sctp_event {
            se_assoc_id: assoc_id.0,
            se_type: event.to_raw(),
            se_on: on as u8,
        };
        self.setsockopt(sys::SOL_SCTP, sys::SCTP_EVENT, &ev)
    }

    pub(crate) fn init_params(&self) -> io::Result<InitParams> {
        let raw: sys::sctp_initmsg = self.getsockopt(sys::SOL_SCTP, sys::SCTP_INITMSG)?;
        Ok(InitParams::from_sys(&raw))
    }

    pub(crate) fn set_init_params(&self, params: &InitParams) -> io::Result<()> {
        self.setsockopt(sys::SOL_SCTP, sys::SCTP_INITMSG, &params.to_sys())
    }

    pub(crate) fn nodelay(&self) -> io::Result<bool> {
        let v: i32 = self.getsockopt(sys::SOL_SCTP, sys::SCTP_NODELAY)?;
        Ok(v != 0)
    }

    pub(crate) fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.setsockopt(sys::SOL_SCTP, sys::SCTP_NODELAY, &(nodelay as i32))
    }

    pub(crate) fn reuse_address(&self) -> io::Result<bool> {
        let value: i32 = self.getsockopt(libc::SOL_SOCKET, libc::SO_REUSEADDR)?;
        Ok(value != 0)
    }

    pub(crate) fn set_reuse_address(&self, enabled: bool) -> io::Result<()> {
        self.setsockopt(libc::SOL_SOCKET, libc::SO_REUSEADDR, &(enabled as i32))
    }

    pub(crate) fn reuse_port(&self) -> io::Result<bool> {
        let value: i32 = self.getsockopt(sys::SOL_SCTP, sys::SCTP_REUSE_PORT)?;
        Ok(value != 0)
    }

    pub(crate) fn set_reuse_port(&self, enabled: bool) -> io::Result<()> {
        self.setsockopt(sys::SOL_SCTP, sys::SCTP_REUSE_PORT, &(enabled as i32))
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn set_abort_on_close(&self) -> io::Result<()> {
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        self.setsockopt(libc::SOL_SOCKET, libc::SO_LINGER, &linger)
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn is_listening(&self) -> io::Result<bool> {
        let value: i32 = self.getsockopt(libc::SOL_SOCKET, libc::SO_ACCEPTCONN)?;
        Ok(value != 0)
    }

    pub(crate) fn style(&self) -> io::Result<Style> {
        let kind: i32 = self.getsockopt(libc::SOL_SOCKET, libc::SO_TYPE)?;
        match kind {
            libc::SOCK_STREAM => Ok(Style::OneToOne),
            libc::SOCK_SEQPACKET => Ok(Style::OneToMany),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket type is neither SOCK_STREAM nor SOCK_SEQPACKET",
            )),
        }
    }

    pub(crate) fn set_autoclose(&self, seconds: u32) -> io::Result<()> {
        self.setsockopt(sys::SOL_SCTP, sys::SCTP_AUTOCLOSE, &seconds)
    }

    pub(crate) fn status(&self, assoc_id: AssocId) -> io::Result<AssocStatus> {
        let mut raw = sys::sctp_status {
            sstat_assoc_id: assoc_id.0,
            ..Default::default()
        };
        self.getsockopt_inout(sys::SOL_SCTP, sys::SCTP_STATUS, &mut raw)?;
        Ok(AssocStatus::from_sys(&raw))
    }

    pub(crate) fn peer_addr_info(
        &self,
        assoc_id: AssocId,
        addr: &SocketAddr,
    ) -> io::Result<PeerAddrInfo> {
        let mut storage = sys::sockaddr_storage::zeroed();
        addr::write_sockaddr(addr, &mut storage.bytes);
        let mut raw = sys::sctp_paddrinfo {
            spinfo_assoc_id: assoc_id.0,
            spinfo_address: storage,
            ..Default::default()
        };
        self.getsockopt_inout(sys::SOL_SCTP, sys::SCTP_GET_PEER_ADDR_INFO, &mut raw)?;
        Ok(PeerAddrInfo::from_sys(&raw))
    }

    pub(crate) fn peer_addr_params(
        &self,
        assoc_id: AssocId,
        addr: Option<&SocketAddr>,
    ) -> io::Result<PeerAddrParams> {
        let mut raw = sys::sctp_paddrparams {
            spp_assoc_id: assoc_id.0,
            spp_address: pack_optional_addr(addr),
            ..Default::default()
        };
        self.getsockopt_inout(sys::SOL_SCTP, sys::SCTP_PEER_ADDR_PARAMS, &mut raw)?;
        Ok(PeerAddrParams::from_sys(&raw))
    }

    pub(crate) fn set_peer_addr_params(
        &self,
        assoc_id: AssocId,
        addr: Option<&SocketAddr>,
        params: &PeerAddrParams,
    ) -> io::Result<()> {
        let raw = sys::sctp_paddrparams {
            spp_assoc_id: assoc_id.0,
            spp_address: pack_optional_addr(addr),
            spp_hbinterval: params.hb_interval,
            spp_pathmaxrxt: params.path_max_rxt,
            spp_pathmtu: params.path_mtu,
            spp_sackdelay: params.sack_delay,
            spp_flags: params.flags.bits(),
            spp_ipv6_flowlabel: params.ipv6_flowlabel,
            spp_dscp: params.dscp,
            ..Default::default()
        };
        self.setsockopt(sys::SOL_SCTP, sys::SCTP_PEER_ADDR_PARAMS, &raw)
    }

    pub(crate) fn rto_info(&self, assoc_id: AssocId) -> io::Result<RtoInfo> {
        let mut raw = sys::sctp_rtoinfo {
            srto_assoc_id: assoc_id.0,
            ..Default::default()
        };
        self.getsockopt_inout(sys::SOL_SCTP, sys::SCTP_RTOINFO, &mut raw)?;
        Ok(RtoInfo {
            initial: raw.srto_initial,
            max: raw.srto_max,
            min: raw.srto_min,
        })
    }

    pub(crate) fn assoc_info(&self, assoc_id: AssocId) -> io::Result<AssocInfo> {
        let mut raw = sys::sctp_assocparams {
            sasoc_assoc_id: assoc_id.0,
            ..Default::default()
        };
        self.getsockopt_inout(sys::SOL_SCTP, sys::SCTP_ASSOCINFO, &mut raw)?;
        Ok(AssocInfo {
            asocmaxrxt: raw.sasoc_asocmaxrxt,
            number_peer_destinations: raw.sasoc_number_peer_destinations,
            peer_rwnd: raw.sasoc_peer_rwnd,
            local_rwnd: raw.sasoc_local_rwnd,
            cookie_life: raw.sasoc_cookie_life,
        })
    }

    pub(crate) fn assoc_stats(&self, assoc_id: AssocId) -> io::Result<AssocStats> {
        let mut raw = sys::sctp_assoc_stats {
            sas_assoc_id: assoc_id.0,
            ..Default::default()
        };
        self.getsockopt_inout(sys::SOL_SCTP, sys::SCTP_GET_ASSOC_STATS, &mut raw)?;
        Ok(AssocStats::from_sys(&raw))
    }

    pub(crate) fn set_assoc_info(&self, assoc_id: AssocId, info: &AssocInfo) -> io::Result<()> {
        let raw = sys::sctp_assocparams {
            sasoc_assoc_id: assoc_id.0,
            sasoc_asocmaxrxt: info.asocmaxrxt,
            sasoc_cookie_life: info.cookie_life,
            ..Default::default()
        };
        self.setsockopt(sys::SOL_SCTP, sys::SCTP_ASSOCINFO, &raw)
    }

    pub(crate) fn delayed_sack(&self, assoc_id: AssocId) -> io::Result<SackInfo> {
        let mut raw = sys::sctp_sack_info {
            sack_assoc_id: assoc_id.0,
            ..Default::default()
        };
        self.getsockopt_inout(sys::SOL_SCTP, sys::SCTP_DELAYED_SACK, &mut raw)?;
        Ok(SackInfo {
            delay_ms: raw.sack_delay,
            freq: raw.sack_freq,
        })
    }

    pub(crate) fn set_delayed_sack(&self, assoc_id: AssocId, info: &SackInfo) -> io::Result<()> {
        let raw = sys::sctp_sack_info {
            sack_assoc_id: assoc_id.0,
            sack_delay: info.delay_ms,
            sack_freq: info.freq,
        };
        self.setsockopt(sys::SOL_SCTP, sys::SCTP_DELAYED_SACK, &raw)
    }

    pub(crate) fn set_rto_info(&self, assoc_id: AssocId, rto: &RtoInfo) -> io::Result<()> {
        let raw = sys::sctp_rtoinfo {
            srto_assoc_id: assoc_id.0,
            srto_initial: rto.initial,
            srto_max: rto.max,
            srto_min: rto.min,
        };
        self.setsockopt(sys::SOL_SCTP, sys::SCTP_RTOINFO, &raw)
    }

    pub(crate) fn set_primary(&self, assoc_id: AssocId, addr: &SocketAddr) -> io::Result<()> {
        let mut storage = sys::sockaddr_storage::zeroed();
        addr::write_sockaddr(addr, &mut storage.bytes);
        let raw = sys::sctp_prim {
            ssp_assoc_id: assoc_id.0,
            ssp_addr: storage,
        };
        self.setsockopt(sys::SOL_SCTP, sys::SCTP_PRIMARY_ADDR, &raw)
    }

    pub(crate) fn send_buffer_size(&self) -> io::Result<usize> {
        let v: i32 = self.getsockopt(libc::SOL_SOCKET, libc::SO_SNDBUF)?;
        Ok(v as usize)
    }

    pub(crate) fn set_send_buffer_size(&self, size: usize) -> io::Result<()> {
        self.setsockopt(
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            &checked_buffer_size(size)?,
        )
    }

    pub(crate) fn recv_buffer_size(&self) -> io::Result<usize> {
        let v: i32 = self.getsockopt(libc::SOL_SOCKET, libc::SO_RCVBUF)?;
        Ok(v as usize)
    }

    pub(crate) fn set_recv_buffer_size(&self, size: usize) -> io::Result<()> {
        self.setsockopt(
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &checked_buffer_size(size)?,
        )
    }

    fn set_timeout(&self, opt: i32, dur: Option<std::time::Duration>) -> io::Result<()> {
        let tv = match dur {
            Some(d) => {
                if d.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cannot set a zero duration timeout",
                    ));
                }
                libc::timeval {
                    tv_sec: d.as_secs().min(libc::time_t::MAX as u64) as libc::time_t,
                    // A nonzero duration below one microsecond must not
                    // become a zero timeval, which disables the timeout.
                    tv_usec: d.subsec_micros().max(u32::from(d.as_secs() == 0))
                        as libc::suseconds_t,
                }
            }
            None => libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
        };
        self.setsockopt(libc::SOL_SOCKET, opt, &tv)
    }

    fn timeout(&self, opt: i32) -> io::Result<Option<std::time::Duration>> {
        let tv: libc::timeval = self.getsockopt(libc::SOL_SOCKET, opt)?;
        Ok(if tv.tv_sec == 0 && tv.tv_usec == 0 {
            None
        } else {
            // Composed from parts so an unnormalized tv_usec (foreign fd)
            // cannot overflow a nanosecond field.
            Some(
                std::time::Duration::from_secs(tv.tv_sec.max(0) as u64)
                    + std::time::Duration::from_micros(tv.tv_usec.max(0) as u64),
            )
        })
    }

    pub(crate) fn set_recv_timeout(&self, dur: Option<std::time::Duration>) -> io::Result<()> {
        self.set_timeout(libc::SO_RCVTIMEO, dur)
    }

    pub(crate) fn recv_timeout(&self) -> io::Result<Option<std::time::Duration>> {
        self.timeout(libc::SO_RCVTIMEO)
    }

    pub(crate) fn set_send_timeout(&self, dur: Option<std::time::Duration>) -> io::Result<()> {
        self.set_timeout(libc::SO_SNDTIMEO, dur)
    }

    pub(crate) fn send_timeout(&self) -> io::Result<Option<std::time::Duration>> {
        self.timeout(libc::SO_SNDTIMEO)
    }

    pub(crate) fn take_error(&self) -> io::Result<Option<io::Error>> {
        let v: i32 = self.getsockopt(libc::SOL_SOCKET, libc::SO_ERROR)?;
        Ok(if v == 0 {
            None
        } else {
            Some(io::Error::from_raw_os_error(v))
        })
    }

    // -- address queries -----------------------------------------------------

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.query_addr(libc::getsockname, "bad local sockaddr")
    }

    pub(crate) fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.query_addr(libc::getpeername, "bad peer sockaddr")
    }

    fn getaddrs(&self, assoc_id: AssocId, opt: i32) -> io::Result<Vec<SocketAddr>> {
        self.getaddrs_with_capacity(assoc_id, opt, 8 + 64 * addr::SOCKADDR_IN6_LEN)
    }

    fn getaddrs_with_capacity(
        &self,
        assoc_id: AssocId,
        opt: i32,
        initial_capacity: usize,
    ) -> io::Result<Vec<SocketAddr>> {
        const MAX_CAPACITY: usize = 4 * 1024 * 1024;
        let mut capacity = initial_capacity.max(8);
        loop {
            let mut buf = vec![0u8; capacity];
            buf[0..4].copy_from_slice(&assoc_id.0.to_ne_bytes());
            let mut len = capacity as libc::socklen_t;
            let result = cvt(unsafe {
                libc::getsockopt(
                    self.raw(),
                    sys::SOL_SCTP,
                    opt,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    &mut len,
                )
            });
            match result {
                Ok(_) => {
                    let count = u32::from_ne_bytes(buf[4..8].try_into().unwrap()) as usize;
                    // GET_LOCAL_ADDRS omits the header from optlen, unlike GET_PEER_ADDRS.
                    // The returned address count is authoritative for both.
                    return Ok(addr::read_addr_list(&buf[8..], count));
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOMEM) && capacity < MAX_CAPACITY => {
                    capacity = (capacity * 2).min(MAX_CAPACITY);
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub(crate) fn local_addrs(&self, assoc_id: AssocId) -> io::Result<Vec<SocketAddr>> {
        self.getaddrs(assoc_id, sys::SCTP_GET_LOCAL_ADDRS)
    }

    pub(crate) fn peer_addrs(&self, assoc_id: AssocId) -> io::Result<Vec<SocketAddr>> {
        self.getaddrs(assoc_id, sys::SCTP_GET_PEER_ADDRS)
    }

    // -- association management ----------------------------------------------

    pub(crate) fn peeloff(&self, assoc_id: AssocId) -> io::Result<Socket> {
        self.peeloff_with_flags(assoc_id, libc::SOCK_CLOEXEC)
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn peeloff_nonblocking(&self, assoc_id: AssocId) -> io::Result<Socket> {
        self.peeloff_with_flags(assoc_id, libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK)
    }

    fn peeloff_with_flags(&self, assoc_id: AssocId, flags: i32) -> io::Result<Socket> {
        let mut flags_arg = sys::sctp_peeloff_flags_arg_t {
            p_arg: sys::sctp_peeloff_arg_t {
                associd: assoc_id.0,
                sd: -1,
            },
            flags: flags as u32,
        };
        self.getsockopt_inout(
            sys::SOL_SCTP,
            sys::SCTP_SOCKOPT_PEELOFF_FLAGS,
            &mut flags_arg,
        )?;
        let sock = Socket::from_owned(unsafe { OwnedFd::from_raw_fd(flags_arg.p_arg.sd) });
        sock.enable_rcvinfo()?;
        Ok(sock)
    }

    pub(crate) fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        if self.style()? == Style::OneToMany {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "shutdown(2) does not close one-to-many SCTP associations; use SCTP_EOF or close the socket",
            ));
        }
        let how = match how {
            Shutdown::Read => libc::SHUT_RD,
            Shutdown::Write => libc::SHUT_WR,
            Shutdown::Both => libc::SHUT_RDWR,
        };
        cvt(unsafe { libc::shutdown(self.raw(), how) })?;
        Ok(())
    }
}

impl AsRawFd for Socket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl IntoRawFd for Socket {
    fn into_raw_fd(self) -> RawFd {
        self.fd.into_raw_fd()
    }
}

impl FromRawFd for Socket {
    unsafe fn from_raw_fd(fd: RawFd) -> Socket {
        Socket::from_owned(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

impl std::fmt::Debug for Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SctpSocket")
            .field("fd", &self.raw())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Ppid;

    #[test]
    fn connectx_in_progress_depends_on_blocking_mode() {
        let in_progress = || io::Error::from_raw_os_error(libc::EINPROGRESS);
        assert!(classify_connectx_error(in_progress(), libc::O_NONBLOCK).is_ok());
        assert_eq!(
            classify_connectx_error(in_progress(), 0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        let refused = io::Error::from_raw_os_error(libc::ECONNREFUSED);
        assert_eq!(
            classify_connectx_error(refused, libc::O_NONBLOCK)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ECONNREFUSED)
        );
    }

    #[test]
    fn length_conversions_refuse_overflow() {
        assert_eq!(checked_buffer_size(4096).unwrap(), 4096);
        let err = checked_buffer_size(i32::MAX as usize + 1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(packed_len(28).unwrap(), 28);
        let err = packed_len(i32::MAX as usize + 1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn address_decoding_clamps_and_rejects_empty() {
        let addr: SocketAddr = "192.0.2.7:3868".parse().unwrap();
        let mut name: NameBuf = [0; NAME_SPACE];
        let len = addr::write_sockaddr(&addr, &mut name) as libc::socklen_t;
        assert_eq!(read_from(&name, len), Some(addr));
        // A length beyond the buffer (as a foreign kernel could report)
        // is clamped instead of indexing out of bounds.
        assert_eq!(read_from(&name[..len as usize], 4096), Some(addr));
        assert_eq!(read_from(&name, 0), None);
        let err = require_addr(&name, 0, "missing").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "missing");
    }

    #[test]
    fn rcvinfo_found_among_other_cmsgs() {
        // Field by field, so the struct's padding stays zeroed bytes.
        let mut bytes = [0u8; size_of::<sys::sctp_rcvinfo>()];
        let raw = bytes.as_mut_ptr() as *mut sys::sctp_rcvinfo;
        unsafe {
            (&raw mut (*raw).rcv_sid).write_unaligned(5);
            (&raw mut (*raw).rcv_ssn).write_unaligned(9);
            (&raw mut (*raw).rcv_ppid).write_unaligned(Ppid::M3UA.to_wire());
            (&raw mut (*raw).rcv_assoc_id).write_unaligned(42);
        }
        let mut control = CmsgBuf([0u8; RCV_CMSG_SPACE]);
        let a = cmsg::write(
            &mut control.0,
            sys::IPPROTO_SCTP,
            sys::SCTP_CMSG_SNDINFO,
            &[0; 8],
        );
        let b = cmsg::write(
            &mut control.0[a..],
            sys::IPPROTO_SCTP,
            sys::SCTP_CMSG_RCVINFO,
            &bytes,
        );
        let info = read_rcvinfo(&control.0[..a + b]).expect("rcvinfo present");
        assert_eq!((info.sid, info.ssn, info.ppid), (5, 9, Ppid::M3UA));
        assert_eq!(info.assoc_id, AssocId(42));
        // A truncated payload is ignored rather than read past its end.
        let cut = a + cmsg::cmsg_len(bytes.len()) - 1;
        assert!(read_rcvinfo(&control.0[..cut]).is_none());
        assert!(read_rcvinfo(&[]).is_none());
    }

    /// Creates a socket, or returns `None` (skipping the test) only when the
    /// kernel genuinely lacks SCTP; any other failure is a real error.
    fn socket_or_skip(style: Style) -> Option<Socket> {
        match Socket::new(Family::Ipv4, style) {
            Ok(sock) => Some(sock),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EPROTONOSUPPORT)
                        | Some(libc::ESOCKTNOSUPPORT)
                        | Some(libc::EAFNOSUPPORT)
                ) =>
            {
                eprintln!("skipping: kernel SCTP unavailable ({e})");
                None
            }
            Err(e) => panic!("socket creation failed unexpectedly: {e}"),
        }
    }

    /// A connected one-to-one pair `(client, server)`, or `None` without
    /// kernel SCTP.
    fn pair_or_skip() -> Option<(Socket, Socket)> {
        let listener = socket_or_skip(Style::OneToOne)?;
        listener.bind(&"127.0.0.1:0".parse().unwrap()).unwrap();
        listener.listen(1).unwrap();
        let client = Socket::new(Family::Ipv4, Style::OneToOne).unwrap();
        client.connectx(&[listener.local_addr().unwrap()]).unwrap();
        let (server, _) = listener.accept().unwrap();
        server
            .set_recv_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        Some((client, server))
    }

    /// Without SCTP_RCVINFO (as on an adopted fd), a zero-length read into
    /// an empty buffer looks like EOF; it must not end the batch, since the
    /// kernel re-reads that message into the next buffer.
    #[test]
    fn batch_empty_buffer_is_not_eof() {
        let Some((client, server)) = pair_or_skip() else {
            return;
        };
        server
            .setsockopt(sys::SOL_SCTP, sys::SCTP_RECVRCVINFO, &0i32)
            .unwrap();
        client
            .send_msg(b"hello", None, &SendInfo::default())
            .unwrap();

        let mut bufs = [Vec::new(), vec![0u8; 64]];
        let mut out = Vec::new();
        server.recv_mmsg(&mut bufs, &mut out).unwrap();
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(matches!(
            out[0].msg,
            RecvMsg::Data {
                len: 0,
                info: None,
                eor: false
            }
        ));
        assert_eq!(out[1].buf_index, 1);
        let RecvMsg::Data { len, eor, .. } = out[1].msg else {
            panic!("expected data: {:?}", out[1]);
        };
        assert!(eor);
        assert_eq!(&bufs[1][..len], b"hello");
    }

    /// A reused send slot carries nothing over from its previous message.
    #[test]
    fn send_slot_refill_clears_address() {
        let addr: SocketAddr = "192.0.2.1:2905".parse().unwrap();
        let mut slot = SendSlot::zeroed();
        slot.fill(&SendMsg::to(b"first", addr, SendInfo::default()));
        assert_eq!(slot.namelen, addr::SOCKADDR_IN_LEN);
        slot.fill(&SendMsg::new(b"x", SendInfo::default()));
        assert_eq!(slot.namelen, 0);
        assert_eq!(slot.iov.iov_len, 1);
        assert_eq!(slot.controllen, SND_CMSG_SPACE);
    }

    /// The per-thread batch scratch is reused across calls of different
    /// sizes and with different buffers without leaking stale state.
    #[test]
    fn batch_scratch_reuse_across_sizes() {
        let Some((client, server)) = pair_or_skip() else {
            return;
        };
        let info = SendInfo::default();
        let msgs = [
            SendMsg::new(b"a", info),
            SendMsg::new(b"bb", info),
            SendMsg::new(b"ccc", info),
        ];
        let mut sent = 0;
        while sent < msgs.len() {
            sent += client.send_mmsg(&msgs[sent..]).unwrap();
        }
        assert_eq!(client.send_mmsg(&msgs[..1]).unwrap(), 1);

        let mut out = Vec::new();
        let mut got = Vec::new();
        let mut large = vec![vec![0u8; 16]; 8];
        while got.len() < 3 {
            server.recv_mmsg(&mut large, &mut out).unwrap();
            for e in &out {
                let RecvMsg::Data { len, .. } = e.msg else {
                    panic!("unexpected {e:?}");
                };
                got.push(large[e.buf_index][..len].to_vec());
            }
        }
        drop(large);
        let mut small = [[0u8; 4]];
        if got.len() == 3 {
            assert_eq!(server.recv_mmsg(&mut small, &mut out).unwrap(), 1);
            let RecvMsg::Data { len, .. } = out[0].msg else {
                panic!("unexpected {:?}", out[0]);
            };
            got.push(small[0][..len].to_vec());
        }
        assert_eq!(got, [&b"a"[..], b"bb", b"ccc", b"a"]);
    }

    /// An error a batch had to defer is reported by the next receive of
    /// either kind, once, and receiving then resumes.
    #[test]
    fn deferred_error_is_reported_once() {
        let Some((client, server)) = pair_or_skip() else {
            return;
        };
        client
            .send_msg(b"after", None, &SendInfo::default())
            .unwrap();

        server.deferred.put(io::Error::other("first"));
        server.deferred.put(io::Error::other("second"));
        let mut bufs = [vec![0u8; 64]];
        let mut out = Vec::new();
        let err = server.recv_mmsg(&mut bufs, &mut out).unwrap_err();
        assert_eq!(err.to_string(), "first");
        // An empty batch neither receives nor consumes a deferred error.
        server.deferred.put(io::Error::other("third"));
        let mut none: [Vec<u8>; 0] = [];
        assert_eq!(server.recv_mmsg(&mut none, &mut out).unwrap(), 0);
        let mut buf = [0u8; 64];
        let err = server.recv_msg(&mut buf, false).unwrap_err();
        assert_eq!(err.to_string(), "third");

        let (msg, _) = server.recv_msg(&mut buf, false).unwrap();
        assert!(matches!(msg, RecvMsg::Data { len: 5, .. }));
    }

    #[test]
    fn address_query_grows_after_enomem() {
        let Some(sock) = socket_or_skip(Style::OneToOne) else {
            return;
        };
        let first: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let second: SocketAddr = "127.0.0.2:0".parse().unwrap();
        sock.bindx_add(&[first, second]).unwrap();
        let port = sock.local_addr().unwrap().port();
        let addrs = sock
            .getaddrs_with_capacity(AssocId::FUTURE, sys::SCTP_GET_LOCAL_ADDRS, 8)
            .unwrap();
        assert_eq!(addrs.len(), 2);
        assert!(addrs.contains(&SocketAddr::new(first.ip(), port)));
        assert!(addrs.contains(&SocketAddr::new(second.ip(), port)));
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn async_accept_is_nonblocking() {
        let Some(listener) = socket_or_skip(Style::OneToOne) else {
            return;
        };
        listener.bind(&"127.0.0.1:0".parse().unwrap()).unwrap();
        listener.listen(1).unwrap();
        let client = Socket::new(Family::Ipv4, Style::OneToOne).unwrap();
        client.connectx(&[listener.local_addr().unwrap()]).unwrap();
        let (accepted, _) = listener.accept_nonblocking().unwrap();
        let flags = cvt(unsafe { libc::fcntl(accepted.raw(), libc::F_GETFL) }).unwrap();
        assert_ne!(flags & libc::O_NONBLOCK, 0);
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn async_peeloff_is_nonblocking() {
        let Some(server) = socket_or_skip(Style::OneToMany) else {
            return;
        };
        server
            .subscribe_event(EventType::AssocChange, true)
            .unwrap();
        server.bind(&"127.0.0.1:0".parse().unwrap()).unwrap();
        server.listen(1).unwrap();
        let client = Socket::new(Family::Ipv4, Style::OneToOne).unwrap();
        client.connectx(&[server.local_addr().unwrap()]).unwrap();
        let mut buf = [0u8; 256];
        let assoc_id = loop {
            if let (RecvMsg::Notification(notification::Notification::AssocChange(change)), _) =
                server.recv_msg(&mut buf, false).unwrap()
            {
                break change.assoc_id;
            }
        };
        let peeled = server.peeloff_nonblocking(assoc_id).unwrap();
        let flags = cvt(unsafe { libc::fcntl(peeled.raw(), libc::F_GETFL) }).unwrap();
        assert_ne!(flags & libc::O_NONBLOCK, 0);
    }
}
