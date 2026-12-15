//! Linux `/dev/net/tun` device opener.
//!
//! Opens a Layer 3 TUN interface (`IFF_TUN | IFF_NO_PI`) in non-blocking,
//! close-on-exec mode. All `unsafe` syscall boundaries live here.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

/// Maximum length of a Linux network interface name excluding the NUL byte.
pub const MAX_IFNAME_LEN: usize = libc::IFNAMSIZ - 1;

// Linux TUNSETIFF ioctl request code (`_IOW('T', 202, int)` = 0x400454ca).
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
/// `_IOW('T', 216, int)`.
const TUNSETVNETHDRSZ: libc::c_ulong = 0x4004_54d8;
/// `_IOW('T', 208, unsigned int)`.
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_VNET_HDR: libc::c_short = 0x4000;

/// Length of the `virtio_net_hdr` prefix carried by every packet on a
/// [`LinuxTun`] opened with `IFF_VNET_HDR`.
pub const VIRTIO_NET_HDR_LEN: usize = 10;
/// `VIRTIO_NET_HDR_F_NEEDS_CSUM`: the kernel completes the checksum that
/// starts at `csum_start`; the checksum field holds the pseudo-header sum.
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
/// `VIRTIO_NET_HDR_GSO_NONE`: not a GSO frame.
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
/// `VIRTIO_NET_HDR_GSO_TCPV4`: GSO frame, IPv4 TCP (TSO).
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
/// `VIRTIO_NET_HDR_GSO_TCPV6`: GSO frame, IPv6 TCP.
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
/// `VIRTIO_NET_HDR_GSO_ECN`: ECN-capable GSO/GRO frame; OR-ed with
/// `VIRTIO_NET_HDR_GSO_TCPV4`/`VIRTIO_NET_HDR_GSO_TCPV6` (e.g. `0x81`/`0x84`).
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;
/// `TUN_F_CSUM`: kernel completes partial checksums on this device.
pub const TUN_F_CSUM: u32 = 0x01;
/// `TUN_F_TSO4`: kernel segments IPv4 TCP superpackets on this device.
pub const TUN_F_TSO4: u32 = 0x02;
/// `TUN_F_TSO6`: kernel segments IPv6 TCP superpackets on this device.
pub const TUN_F_TSO6: u32 = 0x04;

/// The 10-byte `virtio_net_hdr` prefix (little-endian fields) carried by
/// every packet when `IFF_VNET_HDR` is set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VirtioNetHdr {
    /// Writes the header into the first [`VIRTIO_NET_HDR_LEN`] bytes of `out`.
    /// Returns `false` when `out` is too short.
    pub fn encode(&self, out: &mut [u8]) -> bool {
        let Some(dst) = out.first_chunk_mut::<VIRTIO_NET_HDR_LEN>() else {
            return false;
        };
        dst[0] = self.flags;
        dst[1] = self.gso_type;
        dst[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        dst[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        dst[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        dst[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
        true
    }

    /// Decodes a header from the first [`VIRTIO_NET_HDR_LEN`] bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let src = bytes.first_chunk::<VIRTIO_NET_HDR_LEN>()?;
        Some(Self {
            flags: src[0],
            gso_type: src[1],
            hdr_len: u16::from_le_bytes([src[2], src[3]]),
            gso_size: u16::from_le_bytes([src[4], src[5]]),
            csum_start: u16::from_le_bytes([src[6], src[7]]),
            csum_offset: u16::from_le_bytes([src[8], src[9]]),
        })
    }
}

const MAX_EINTR_RETRIES: usize = 32;

/// Minimal `struct ifreq` layout needed for `TUNSETIFF`.
#[repr(C, align(8))]
struct IfReq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

const _: () = assert!(std::mem::size_of::<IfReq>() == std::mem::size_of::<libc::ifreq>());
const _: () = assert!(std::mem::align_of::<IfReq>() == std::mem::align_of::<libc::ifreq>());

/// An owned Linux TUN file descriptor (`IFF_TUN | IFF_NO_PI`).
pub struct LinuxTun {
    fd: OwnedFd,
    name: String,
    vnet_hdr: bool,
}

impl LinuxTun {
    /// Opens `/dev/net/tun` and attaches to or creates the TUN interface `name`.
    ///
    /// Requires `CAP_NET_ADMIN` (or a pre-created persistent TUN owned by the
    /// process user).
    pub fn open(name: &str) -> io::Result<Self> {
        validate_ifname(name)?;
        // Prefer `IFF_VNET_HDR` so the kernel can coalesce/segment TCP
        // superpackets and complete checksums (`TUNSETOFFLOAD`). A kernel
        // without VNET_HDR/GSO support rejects one of these ioctls with
        // `EINVAL`/`EOPNOTSUPP`; reopen plain so startup never depends on it.
        match Self::open_with_flags(name, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, true) {
            Ok(tun) => Ok(tun),
            Err(_) => Self::open_with_flags(name, IFF_TUN | IFF_NO_PI, false),
        }
    }

    fn open_with_flags(name: &str, flags: libc::c_short, vnet_hdr: bool) -> io::Result<Self> {
        let path = CString::new("/dev/net/tun")
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid tun device path"))?;

        // SAFETY: `path` is a valid NUL-terminated C string. `open` returns a
        // new owned file descriptor or -1 on error.
        let raw_fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_fd` was just returned by `open(2)` and is uniquely owned.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let actual_name = tunsetiff(fd.as_raw_fd(), name, flags)?;

        if vnet_hdr {
            // SAFETY: `fd` is a valid `/dev/net/tun` descriptor attached by
            // `TUNSETIFF` above; `size` is a valid initialized `c_int` and
            // the kernel does not retain the pointer after the ioctl.
            let mut size = VIRTIO_NET_HDR_LEN as libc::c_int;
            let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETVNETHDRSZ as _, &mut size) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is a valid `/dev/net/tun` descriptor; `TUNSETOFFLOAD`
            // takes the offload bitmask by value as an `unsigned long`.
            let offload = (TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6) as libc::c_ulong;
            let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOFFLOAD as _, offload) };
            if rc < 0 {
                // Staged fallback: a kernel without TSO offload may still
                // accept checksum completion alone; keep VNET_HDR around.
                // SAFETY: `fd` is a valid `/dev/net/tun` descriptor;
                // `TUNSETOFFLOAD` takes the offload bitmask by value as an
                // `unsigned long`.
                let offload = TUN_F_CSUM as libc::c_ulong;
                let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOFFLOAD as _, offload) };
                if rc < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }

        Ok(Self {
            fd,
            name: actual_name,
            vnet_hdr,
        })
    }

    /// Wraps a TUN descriptor that another layer created and detached.
    ///
    /// `raw_fd` is the descriptor Android's
    /// `ParcelFileDescriptor.detachFd()` returns. Ownership transfers to this
    /// [`LinuxTun`] at the call, so the caller must never use, duplicate, or
    /// close `raw_fd` again. Every error path closes it, so a failed start
    /// cannot leak the descriptor.
    ///
    /// The descriptor must already be attached to a TUN interface, because a
    /// detached `VpnService` fd cannot be re-configured with `TUNSETIFF`.
    pub fn from_detached_fd(raw_fd: RawFd, name: &str) -> io::Result<Self> {
        if raw_fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "detached TUN file descriptor must not be negative",
            ));
        }
        // SAFETY: `detachFd()` handed over the only owner of `raw_fd`, so this
        // call takes exclusive ownership. `OwnedFd` closes the descriptor on
        // every early return below, which keeps the transfer leak-free.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        validate_ifname(name)?;
        crate::fd::set_nonblocking(fd.as_raw_fd())?;
        crate::fd::set_cloexec(fd.as_raw_fd())?;
        Ok(Self {
            fd,
            name: name.to_owned(),
            vnet_hdr: false,
        })
    }

    /// Whether packets carry the 10-byte `virtio_net_hdr` prefix and
    /// GRO/GSO + checksum offload are enabled on this device.
    pub fn has_vnet_hdr(&self) -> bool {
        self.vnet_hdr
    }

    /// Returns the kernel-assigned interface name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Performs a non-blocking read of one IP packet from the TUN device,
    /// retrying bounded `EINTR` interruptions.
    pub fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        for _ in 0..MAX_EINTR_RETRIES {
            // SAFETY: `buf` is a valid writable slice of length `buf.len()`, and
            // `self.fd` is a valid owned file descriptor.
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "TUN read interrupted repeatedly",
        ))
    }

    /// Performs a non-blocking write of one IP packet to the TUN device,
    /// retrying bounded `EINTR` interruptions.
    pub fn write_packet(&self, buf: &[u8]) -> io::Result<usize> {
        for _ in 0..MAX_EINTR_RETRIES {
            // SAFETY: `buf` is a valid readable slice of length `buf.len()`, and
            // `self.fd` is a valid owned file descriptor.
            let n = unsafe {
                libc::write(
                    self.fd.as_raw_fd(),
                    buf.as_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "TUN write interrupted repeatedly",
        ))
    }
}

impl AsRawFd for LinuxTun {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl AsFd for LinuxTun {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Runs `TUNSETIFF` for `name`/`flags` on a fresh `/dev/net/tun` descriptor
/// and returns the kernel-assigned interface name.
fn tunsetiff(fd: RawFd, name: &str, flags: libc::c_short) -> io::Result<String> {
    let mut req = IfReq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: flags,
        _pad: [0; 22],
    };
    for (dst, &src) in req.ifr_name.iter_mut().zip(name.as_bytes()) {
        *dst = src as libc::c_char;
    }
    // SAFETY: `fd` is a valid `/dev/net/tun` descriptor and `req` is a
    // properly initialized `IfReq` with NUL-terminated `ifr_name` matching
    // Linux's `struct ifreq` layout for `TUNSETIFF`.
    let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let actual_len = req
        .ifr_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(MAX_IFNAME_LEN);
    let actual_bytes: Vec<u8> = req.ifr_name[..actual_len]
        .iter()
        .map(|&b| b as u8)
        .collect();
    String::from_utf8(actual_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned non-UTF-8 TUN interface name",
        )
    })
}

/// Validates a Linux interface name (`1..=15` ASCII alphanumerics, `-`, or `_`).
pub fn validate_ifname(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() > MAX_IFNAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TUN interface name must be 1..={MAX_IFNAME_LEN} bytes"),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN interface name may contain only ASCII letters, digits, '-' and '_'",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtio_net_hdr_constants_match_linux_uapi() {
        assert_eq!(VIRTIO_NET_HDR_LEN, 10);
        assert_eq!(VIRTIO_NET_HDR_F_NEEDS_CSUM, 1);
        assert_eq!(VIRTIO_NET_HDR_GSO_NONE, 0);
        assert_eq!(VIRTIO_NET_HDR_GSO_TCPV4, 1);
        assert_eq!(VIRTIO_NET_HDR_GSO_TCPV6, 4);
        assert_eq!(VIRTIO_NET_HDR_GSO_ECN, 0x80);
        assert_eq!(TUN_F_CSUM, 0x01);
        assert_eq!(TUN_F_TSO4, 0x02);
        assert_eq!(TUN_F_TSO6, 0x04);
        assert_eq!(TUNSETVNETHDRSZ, 0x4004_54d8);
        assert_eq!(TUNSETOFFLOAD, 0x4004_54d0);
    }

    #[test]
    fn virtio_net_hdr_encode_decode_round_trip() {
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 60,
            gso_size: 1440,
            csum_start: 40,
            csum_offset: 16,
        };
        let mut buf = [0xAAu8; 16];
        assert!(hdr.encode(&mut buf));
        assert_eq!(
            &buf[10..],
            &[0xAA; 6],
            "encode must not touch trailing bytes"
        );
        // Little-endian field bytes.
        assert_eq!(buf[0], 1);
        assert_eq!(buf[1], 4);
        assert_eq!(&buf[2..4], &60u16.to_le_bytes());
        assert_eq!(&buf[4..6], &1440u16.to_le_bytes());
        assert_eq!(&buf[6..8], &40u16.to_le_bytes());
        assert_eq!(&buf[8..10], &16u16.to_le_bytes());
        assert_eq!(VirtioNetHdr::decode(&buf), Some(hdr));
        assert_eq!(VirtioNetHdr::decode(&buf[..9]), None);
        assert_eq!(VirtioNetHdr::decode(&[]), None);
        let mut short = [0u8; 9];
        assert!(!hdr.encode(&mut short));
        assert_eq!(VirtioNetHdr::default().gso_type, VIRTIO_NET_HDR_GSO_NONE);
    }

    #[test]
    fn validate_ifname_accepts_valid_and_rejects_invalid_names() {
        assert!(validate_ifname("beamtun0").is_ok());
        assert!(validate_ifname("tun_1-a").is_ok());
        assert!(validate_ifname("a").is_ok());
        assert!(validate_ifname("0123456789abcde").is_ok()); // exact 15-byte max
        assert!(validate_ifname("").is_err());
        assert!(validate_ifname("0123456789abcdef").is_err()); // 16 bytes
        assert!(validate_ifname("tun/0").is_err());
        assert!(validate_ifname("tun 0").is_err());
        assert!(validate_ifname("tun\0a").is_err());
        assert!(validate_ifname("tunğ0").is_err());
    }

    mod detached_fd {
        use super::*;
        use std::io::Read;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;

        /// Returns a detached raw fd plus its live peer, like `detachFd()`.
        fn detached_socket() -> (RawFd, UnixStream) {
            let (stream, peer) = UnixStream::pair().expect("socketpair");
            peer.set_nonblocking(true).expect("nonblocking peer");
            (stream.into_raw_fd(), peer)
        }

        /// Observes closure via peer EOF instead of probing the raw fd number,
        /// avoiding flakes when another parallel test thread reuses the closed fd.
        fn peer_saw_eof(peer: &mut UnixStream) -> bool {
            let mut byte = [0u8; 1];
            matches!(peer.read(&mut byte), Ok(0))
        }

        fn get_flags(fd: RawFd, command: libc::c_int) -> libc::c_int {
            // SAFETY: `F_GETFL` and `F_GETFD` take no variadic argument and do
            // not dereference a user pointer. `fd` is a valid descriptor in
            // these tests.
            unsafe { libc::fcntl(fd, command) }
        }

        #[test]
        fn rejects_negative_fd() {
            let Err(error) = LinuxTun::from_detached_fd(-1, "tun0") else {
                panic!("a negative descriptor must be rejected");
            };
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }

        #[test]
        fn invalid_name_closes_the_detached_fd() {
            for name in ["", "0123456789abcdef", "tun\0", "tun/0"] {
                let (raw, mut peer) = detached_socket();
                let Err(error) = LinuxTun::from_detached_fd(raw, name) else {
                    panic!("an invalid interface name {name:?} must be rejected");
                };
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
                assert!(
                    peer_saw_eof(&mut peer),
                    "{name:?} must close the descriptor"
                );
            }
        }

        #[test]
        fn valid_detached_fd_is_nonblocking_cloexec_and_owned() {
            let (raw, mut peer) = detached_socket();
            // Clear both flags first, so the assertions prove that
            // `from_detached_fd` sets them instead of inheriting them.
            // SAFETY: `F_SETFD`/`F_SETFL` consume their `c_int` argument by
            // value and `raw` is a valid owned descriptor here.
            unsafe {
                assert!(libc::fcntl(raw, libc::F_SETFD, 0) >= 0);
                let flags = libc::fcntl(raw, libc::F_GETFL);
                assert!(flags >= 0);
                assert!(libc::fcntl(raw, libc::F_SETFL, flags & !libc::O_NONBLOCK) >= 0);
            }
            assert_eq!(get_flags(raw, libc::F_GETFL) & libc::O_NONBLOCK, 0);
            assert_eq!(get_flags(raw, libc::F_GETFD) & libc::FD_CLOEXEC, 0);

            let tun = LinuxTun::from_detached_fd(raw, "beamtun0").expect("valid detached fd");

            assert_eq!(tun.name(), "beamtun0");
            assert!(!tun.has_vnet_hdr(), "detached fd keeps vnet_hdr off");
            assert_ne!(get_flags(raw, libc::F_GETFL) & libc::O_NONBLOCK, 0);
            assert_ne!(get_flags(raw, libc::F_GETFD) & libc::FD_CLOEXEC, 0);

            drop(tun);
            assert!(
                peer_saw_eof(&mut peer),
                "dropping the TUN must close its descriptor"
            );
        }

        #[test]
        fn read_and_write_packet_round_trip_and_would_block() {
            use std::io::Write;

            let (raw, mut peer) = detached_socket();
            let tun = LinuxTun::from_detached_fd(raw, "beamtun0").expect("valid detached fd");

            // Empty nonblocking socket must return WouldBlock without blocking.
            let mut buf = [0u8; 64];
            let err = tun.read_packet(&mut buf).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

            // Peer -> TUN read_packet
            let inbound = b"\x45\x00\x00\x14inbound-pkt";
            peer.write_all(inbound).unwrap();
            let n = tun.read_packet(&mut buf).unwrap();
            assert_eq!(&buf[..n], inbound);

            // TUN -> peer write_packet
            let outbound = b"\x45\x00\x00\x14outbound-pkt";
            let written = tun.write_packet(outbound).unwrap();
            assert_eq!(written, outbound.len());
            let mut received = [0u8; 64];
            let m = peer.read(&mut received).unwrap();
            assert_eq!(&received[..m], outbound);
        }
    }
}
