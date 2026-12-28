//! Linux kTLS TLS 1.3 socket installation.
//!
//! The caller completes the TLS 1.3 handshake in user space, derives the key
//! material and record sequence numbers, then installs them on a connected
//! TCP socket with [`install_tls13_ktls`]. The kernel encrypts and decrypts
//! TLS records afterwards, so ordinary socket reads, writes and `splice`
//! operate on plaintext.

use std::fmt;
use std::io;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::RawFd;
#[cfg(target_os = "windows")]
use std::os::windows::io::RawSocket as RawFd;
use std::sync::OnceLock;
use std::sync::atomic::{Ordering, compiler_fence};

/// TLS 1.3 traffic keys for one direction.
///
/// The arrays are overwritten with volatile zero writes when this value is
/// dropped.
pub enum KtlsCipher {
    /// AES-128-GCM (`TLS_CIPHER_AES_GCM_128`).
    Aes128Gcm {
        /// 16-byte key.
        key: [u8; 16],
        /// 8-byte implicit IV.
        iv: [u8; 8],
        /// 4-byte salt.
        salt: [u8; 4],
    },
    /// AES-256-GCM (`TLS_CIPHER_AES_GCM_256`).
    Aes256Gcm {
        /// 32-byte key.
        key: [u8; 32],
        /// 8-byte implicit IV.
        iv: [u8; 8],
        /// 4-byte salt.
        salt: [u8; 4],
    },
    /// ChaCha20-Poly1305 (`TLS_CIPHER_CHACHA20_POLY1305`).
    ChaCha20Poly1305 {
        /// 32-byte key.
        key: [u8; 32],
        /// 12-byte implicit IV.
        iv: [u8; 12],
    },
}

/// Complete kTLS key material and record sequence state for a socket.
pub struct KtlsKeys {
    /// Keys used to encrypt outgoing records.
    pub tx: KtlsCipher,
    /// First outgoing record sequence number.
    pub tx_seq: u64,
    /// Keys used to decrypt incoming records.
    pub rx: KtlsCipher,
    /// First incoming record sequence number.
    pub rx_seq: u64,
}

/// Failure while preparing or installing kTLS state on a socket.
#[derive(Debug)]
pub enum KtlsError {
    /// kTLS is not supported by this target or kernel.
    Unsupported,
    /// Setting `SOL_TCP`/`TCP_ULP` to `"tls"` failed.
    SetUlp(io::Error),
    /// Setting `SOL_TLS`/`TLS_TX` failed.
    SetTx(io::Error),
    /// Setting `SOL_TLS`/`TLS_RX` failed.
    SetRx(io::Error),
}

impl fmt::Display for KtlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("kTLS is not supported on this target"),
            Self::SetUlp(error) => write!(f, "setting TCP_ULP to tls failed: {error}"),
            Self::SetTx(error) => write!(f, "setting TLS_TX failed: {error}"),
            Self::SetRx(error) => write!(f, "setting TLS_RX failed: {error}"),
        }
    }
}

impl std::error::Error for KtlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unsupported => None,
            Self::SetUlp(error) | Self::SetTx(error) | Self::SetRx(error) => Some(error),
        }
    }
}

impl Drop for KtlsCipher {
    fn drop(&mut self) {
        match self {
            Self::Aes128Gcm { key, iv, salt } => {
                zeroize_bytes(key);
                zeroize_bytes(iv);
                zeroize_bytes(salt);
            }
            Self::Aes256Gcm { key, iv, salt } => {
                zeroize_bytes(key);
                zeroize_bytes(iv);
                zeroize_bytes(salt);
            }
            Self::ChaCha20Poly1305 { key, iv } => {
                zeroize_bytes(key);
                zeroize_bytes(iv);
            }
        }
    }
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: `byte` is a valid, aligned, exclusively borrowed `u8`.
        // The volatile write stores a valid bit pattern and stays within the
        // slice; the compiler fence below prevents reordering around the wipe.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Installs TLS 1.3 kTLS transmit and receive state on a connected TCP socket.
///
/// The socket must already be connected. `TCP_ULP` is set to `"tls"`, then
/// `TLS_TX`, then `TLS_RX`.
///
/// If this returns an error after `TCP_ULP` or `TLS_TX` succeeded, the socket
/// is partially configured. In particular, when `TLS_RX` fails after `TLS_TX`
/// succeeded, the caller MUST abort and close the socket, never continue with
/// user-space TLS on that socket.
pub fn install_tls13_ktls(fd: RawFd, keys: &KtlsKeys) -> Result<(), KtlsError> {
    install_tls13_ktls_impl(fd, keys)
}

/// Attaches the Linux kTLS ULP to a connected TCP socket without installing keys.
///
/// The socket must be in `ESTABLISHED` state. Until keys are installed, the
/// socket keeps its ordinary TCP send and receive behavior. Attaching while
/// the socket is still established lets the caller install keys later even if
/// the peer has already sent data or a FIN. Returns [`KtlsError::Unsupported`]
/// on non-Linux targets.
pub fn attach_tls_ulp(fd: RawFd) -> Result<(), KtlsError> {
    attach_tls_ulp_impl(fd)
}

/// Installs TLS 1.3 TX and RX keys on a socket that already has the kTLS ULP.
///
/// If `TLS_TX` succeeds and `TLS_RX` fails, the socket is partially configured
/// and the caller MUST abort and close it, never continue with user-space TLS
/// on that socket.
pub fn install_tls13_ktls_keys(fd: RawFd, keys: &KtlsKeys) -> Result<(), KtlsError> {
    install_tls13_ktls_keys_impl(fd, keys)
}

#[cfg(target_os = "linux")]
const SOL_TLS: libc::c_int = 282;
#[cfg(target_os = "linux")]
const TLS_TX: libc::c_int = 1;
#[cfg(target_os = "linux")]
const TLS_RX: libc::c_int = 2;
#[cfg(target_os = "linux")]
const TCP_ULP: libc::c_int = 31;
#[cfg(target_os = "linux")]
const TLS_1_3_VERSION: u16 = 0x0304;
#[cfg(target_os = "linux")]
const TLS_CIPHER_AES_GCM_128: u16 = 51;
#[cfg(target_os = "linux")]
const TLS_CIPHER_AES_GCM_256: u16 = 52;
#[cfg(target_os = "linux")]
const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

/// `struct tls_crypto_info` from `uapi/linux/tls.h`.
#[cfg(target_os = "linux")]
#[repr(C)]
struct TlsCryptoInfo {
    version: u16,
    cipher_type: u16,
}

/// `struct tls12_crypto_info_aes_gcm_128` from `uapi/linux/tls.h`.
#[cfg(target_os = "linux")]
#[repr(C)]
struct Tls12CryptoInfoAesGcm128 {
    info: TlsCryptoInfo,
    iv: [u8; 8],
    key: [u8; 16],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

/// `struct tls12_crypto_info_aes_gcm_256` from `uapi/linux/tls.h`.
#[cfg(target_os = "linux")]
#[repr(C)]
struct Tls12CryptoInfoAesGcm256 {
    info: TlsCryptoInfo,
    iv: [u8; 8],
    key: [u8; 32],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

/// `struct tls12_crypto_info_chacha20_poly1305` from `uapi/linux/tls.h`.
#[cfg(target_os = "linux")]
#[repr(C)]
struct Tls12CryptoInfoChacha20Poly1305 {
    info: TlsCryptoInfo,
    iv: [u8; 12],
    key: [u8; 32],
    salt: [u8; 0],
    rec_seq: [u8; 8],
}

#[cfg(target_os = "linux")]
const _: () = {
    use std::mem::{align_of, offset_of, size_of};

    assert!(SOL_TLS == 282);
    assert!(TLS_TX == 1);
    assert!(TLS_RX == 2);
    assert!(TCP_ULP == 31);
    assert!(TLS_1_3_VERSION == 0x0304);
    assert!(TLS_CIPHER_AES_GCM_128 == 51);
    assert!(TLS_CIPHER_AES_GCM_256 == 52);
    assert!(TLS_CIPHER_CHACHA20_POLY1305 == 54);

    assert!(size_of::<TlsCryptoInfo>() == 4);
    assert!(align_of::<TlsCryptoInfo>() == 2);
    assert!(offset_of!(TlsCryptoInfo, version) == 0);
    assert!(offset_of!(TlsCryptoInfo, cipher_type) == 2);

    assert!(size_of::<Tls12CryptoInfoAesGcm128>() == 40);
    assert!(align_of::<Tls12CryptoInfoAesGcm128>() == 2);
    assert!(offset_of!(Tls12CryptoInfoAesGcm128, info) == 0);
    assert!(offset_of!(Tls12CryptoInfoAesGcm128, iv) == 4);
    assert!(offset_of!(Tls12CryptoInfoAesGcm128, key) == 12);
    assert!(offset_of!(Tls12CryptoInfoAesGcm128, salt) == 28);
    assert!(offset_of!(Tls12CryptoInfoAesGcm128, rec_seq) == 32);

    assert!(size_of::<Tls12CryptoInfoAesGcm256>() == 56);
    assert!(align_of::<Tls12CryptoInfoAesGcm256>() == 2);
    assert!(offset_of!(Tls12CryptoInfoAesGcm256, info) == 0);
    assert!(offset_of!(Tls12CryptoInfoAesGcm256, iv) == 4);
    assert!(offset_of!(Tls12CryptoInfoAesGcm256, key) == 12);
    assert!(offset_of!(Tls12CryptoInfoAesGcm256, salt) == 44);
    assert!(offset_of!(Tls12CryptoInfoAesGcm256, rec_seq) == 48);

    assert!(size_of::<Tls12CryptoInfoChacha20Poly1305>() == 56);
    assert!(align_of::<Tls12CryptoInfoChacha20Poly1305>() == 2);
    assert!(offset_of!(Tls12CryptoInfoChacha20Poly1305, info) == 0);
    assert!(offset_of!(Tls12CryptoInfoChacha20Poly1305, iv) == 4);
    assert!(offset_of!(Tls12CryptoInfoChacha20Poly1305, key) == 16);
    assert!(offset_of!(Tls12CryptoInfoChacha20Poly1305, salt) == 48);
    assert!(offset_of!(Tls12CryptoInfoChacha20Poly1305, rec_seq) == 48);
};

#[cfg(target_os = "linux")]
fn zeroize_raw<T>(value: &mut T) {
    let bytes = std::ptr::from_mut(value).cast::<u8>();
    let size = std::mem::size_of::<T>();
    for offset in 0..size {
        // SAFETY: `offset` is in `0..size_of::<T>()`, so the pointer stays
        // within the live `value` object. This helper is only called with the
        // three plain-data kTLS crypto-info structs, whose every byte is an
        // initialized integer or `u8` array. Volatile writes cannot be elided.
        unsafe { std::ptr::write_volatile(bytes.add(offset), 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[cfg(target_os = "linux")]
fn set_tcp_ulp(fd: RawFd) -> io::Result<()> {
    const ULP_NAME: &[u8] = b"tls\0";

    // SAFETY: `ULP_NAME` is a live four-byte buffer and `optlen` matches its
    // length. `setsockopt` copies at most that many bytes and retains no
    // pointer. The kernel validates `fd` and the option name.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_ULP,
            ULP_NAME.as_ptr().cast::<libc::c_void>(),
            ULP_NAME.len() as libc::socklen_t,
        )
    };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn set_tls_crypto<T>(fd: RawFd, option: libc::c_int, info: &T) -> io::Result<()> {
    let length = std::mem::size_of::<T>();
    let length = libc::socklen_t::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "kTLS info too large"))?;

    // SAFETY: `info` points to a live `T` and `length` is exactly the size of
    // `T`. `setsockopt` copies at most `length` bytes and retains no pointer.
    // The kernel validates `fd`, `SOL_TLS`, and the option value.
    let result = unsafe {
        libc::setsockopt(
            fd,
            SOL_TLS,
            option,
            std::ptr::from_ref(info).cast::<libc::c_void>(),
            length,
        )
    };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn install_direction(
    fd: RawFd,
    option: libc::c_int,
    cipher: &KtlsCipher,
    seq: u64,
) -> io::Result<()> {
    let rec_seq = seq.to_be_bytes();
    match cipher {
        KtlsCipher::Aes128Gcm { key, iv, salt } => {
            let mut info = Tls12CryptoInfoAesGcm128 {
                info: TlsCryptoInfo {
                    version: TLS_1_3_VERSION,
                    cipher_type: TLS_CIPHER_AES_GCM_128,
                },
                iv: *iv,
                key: *key,
                salt: *salt,
                rec_seq,
            };
            let result = set_tls_crypto(fd, option, &info);
            zeroize_raw(&mut info);
            result
        }
        KtlsCipher::Aes256Gcm { key, iv, salt } => {
            let mut info = Tls12CryptoInfoAesGcm256 {
                info: TlsCryptoInfo {
                    version: TLS_1_3_VERSION,
                    cipher_type: TLS_CIPHER_AES_GCM_256,
                },
                iv: *iv,
                key: *key,
                salt: *salt,
                rec_seq,
            };
            let result = set_tls_crypto(fd, option, &info);
            zeroize_raw(&mut info);
            result
        }
        KtlsCipher::ChaCha20Poly1305 { key, iv } => {
            let mut info = Tls12CryptoInfoChacha20Poly1305 {
                info: TlsCryptoInfo {
                    version: TLS_1_3_VERSION,
                    cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                },
                iv: *iv,
                key: *key,
                salt: [],
                rec_seq,
            };
            let result = set_tls_crypto(fd, option, &info);
            zeroize_raw(&mut info);
            result
        }
    }
}

#[cfg(target_os = "linux")]
fn attach_tls_ulp_impl(fd: RawFd) -> Result<(), KtlsError> {
    set_tcp_ulp(fd).map_err(KtlsError::SetUlp)
}

#[cfg(not(target_os = "linux"))]
fn attach_tls_ulp_impl(_fd: RawFd) -> Result<(), KtlsError> {
    Err(KtlsError::Unsupported)
}

#[cfg(target_os = "linux")]
fn install_tls13_ktls_keys_impl(fd: RawFd, keys: &KtlsKeys) -> Result<(), KtlsError> {
    install_direction(fd, TLS_TX, &keys.tx, keys.tx_seq).map_err(KtlsError::SetTx)?;
    install_direction(fd, TLS_RX, &keys.rx, keys.rx_seq).map_err(KtlsError::SetRx)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn install_tls13_ktls_keys_impl(_fd: RawFd, _keys: &KtlsKeys) -> Result<(), KtlsError> {
    Err(KtlsError::Unsupported)
}

#[cfg(target_os = "linux")]
fn install_tls13_ktls_impl(fd: RawFd, keys: &KtlsKeys) -> Result<(), KtlsError> {
    attach_tls_ulp_impl(fd)?;
    install_tls13_ktls_keys_impl(fd, keys)
}

#[cfg(not(target_os = "linux"))]
fn install_tls13_ktls_impl(_fd: RawFd, _keys: &KtlsKeys) -> Result<(), KtlsError> {
    Err(KtlsError::Unsupported)
}

/// Checks whether the host kernel supports TLS 1.3 kTLS TX and RX.
///
/// The probe connects a temporary loopback TCP socket pair, installs `TCP_ULP`
/// plus dummy AES-128-GCM `TLS_TX` and `TLS_RX` state on one endpoint, and
/// closes both sockets. It returns `true` only when every step succeeds, and
/// `false` on any setup or kernel error. The result is cached for the process
/// and the probe never panics.
#[must_use]
pub fn probe_ktls_support() -> bool {
    static PROBE: OnceLock<bool> = OnceLock::new();
    *PROBE.get_or_init(probe_ktls_support_impl)
}

#[cfg(target_os = "linux")]
fn probe_ktls_support_impl() -> bool {
    probe_ktls_support_with(install_tls13_ktls_impl)
}

#[cfg(target_os = "linux")]
fn probe_ktls_support_with(
    install: impl FnOnce(RawFd, &KtlsKeys) -> Result<(), KtlsError>,
) -> bool {
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) else {
        return false;
    };
    let Ok(address) = listener.local_addr() else {
        return false;
    };
    let Ok(client) = TcpStream::connect_timeout(&address, Duration::from_secs(1)) else {
        return false;
    };
    let Ok((server, _)) = listener.accept() else {
        return false;
    };

    let keys = KtlsKeys {
        tx: KtlsCipher::Aes128Gcm {
            key: [0x11; 16],
            iv: [0x22; 8],
            salt: [0x33; 4],
        },
        tx_seq: 0,
        rx: KtlsCipher::Aes128Gcm {
            key: [0x44; 16],
            iv: [0x55; 8],
            salt: [0x66; 4],
        },
        rx_seq: 0,
    };
    let supported = install(client.as_raw_fd(), &keys).is_ok();
    drop(keys);
    drop((client, server, listener));
    supported
}

#[cfg(not(target_os = "linux"))]
fn probe_ktls_support_impl() -> bool {
    false
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{
        KtlsCipher, KtlsKeys, SOL_TLS, TCP_ULP, TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_128,
        TLS_CIPHER_AES_GCM_256, TLS_CIPHER_CHACHA20_POLY1305, TLS_RX, TLS_TX,
        Tls12CryptoInfoAesGcm128, Tls12CryptoInfoAesGcm256, Tls12CryptoInfoChacha20Poly1305,
        TlsCryptoInfo, attach_tls_ulp, install_tls13_ktls, install_tls13_ktls_keys,
        probe_ktls_support,
    };
    use std::fs::File;
    use std::io::{Read, Write};
    use std::mem::{align_of, size_of};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    #[test]
    fn ktls_abi_layout_matches_uapi_tls_h() {
        assert_eq!(SOL_TLS, 282);
        assert_eq!(TLS_TX, 1);
        assert_eq!(TLS_RX, 2);
        assert_eq!(TCP_ULP, 31);
        assert_eq!(TLS_1_3_VERSION, 0x0304);
        assert_eq!(TLS_CIPHER_AES_GCM_128, 51);
        assert_eq!(TLS_CIPHER_AES_GCM_256, 52);
        assert_eq!(TLS_CIPHER_CHACHA20_POLY1305, 54);

        assert_eq!(size_of::<TlsCryptoInfo>(), 4);
        assert_eq!(align_of::<TlsCryptoInfo>(), 2);
        assert_eq!(size_of::<Tls12CryptoInfoAesGcm128>(), 40);
        assert_eq!(align_of::<Tls12CryptoInfoAesGcm128>(), 2);
        assert_eq!(size_of::<Tls12CryptoInfoAesGcm256>(), 56);
        assert_eq!(align_of::<Tls12CryptoInfoAesGcm256>(), 2);
        assert_eq!(size_of::<Tls12CryptoInfoChacha20Poly1305>(), 56);
        assert_eq!(align_of::<Tls12CryptoInfoChacha20Poly1305>(), 2);
    }

    #[test]
    fn probe_ktls_support_runs_without_panicking() {
        let first = probe_ktls_support();
        assert_eq!(first, probe_ktls_support());
        if first {
            // A supported probe must leave the host able to install keys on a
            // fresh loopback pair through the split ULP + key API as well.
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let address = listener.local_addr().unwrap();
            let client = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
            let (_server, _) = listener.accept().unwrap();
            attach_tls_ulp(client.as_raw_fd()).expect("attached ULP");
            install_tls13_ktls_keys(
                client.as_raw_fd(),
                &KtlsKeys {
                    tx: test_cipher(0x71),
                    tx_seq: 0,
                    rx: test_cipher(0x72),
                    rx_seq: 0,
                },
            )
            .expect("dummy TLS 1.3 keys install on supported host");
        }
    }

    #[test]
    fn probe_returns_false_when_any_install_step_fails() {
        assert!(!super::probe_ktls_support_with(|_, _| {
            Err(super::KtlsError::Unsupported)
        }));
    }

    #[test]
    fn attach_ulp_then_install_keys_after_peer_fin() {
        if !probe_ktls_support() {
            eprintln!("skipping late kTLS key install test: TLS 1.3 kTLS is not available");
            return;
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
        let (server, _) = listener.accept().unwrap();
        attach_tls_ulp(client.as_raw_fd()).expect("attach ULP while established");
        drop(server);
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(
            client.peek(&mut byte).expect("wait for FIN"),
            0,
            "peer close must arrive before key installation"
        );
        install_tls13_ktls_keys(
            client.as_raw_fd(),
            &KtlsKeys {
                tx: test_cipher(0x91),
                tx_seq: 0,
                rx: test_cipher(0x92),
                rx_seq: 0,
            },
        )
        .expect("attached ULP accepts keys after FIN");
    }

    #[test]
    fn install_on_unconnected_socket_fails_without_panicking() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let error = install_tls13_ktls(
            listener.as_raw_fd(),
            &KtlsKeys {
                tx: test_cipher(0x81),
                tx_seq: 0,
                rx: test_cipher(0x82),
                rx_seq: 0,
            },
        )
        .expect_err("listening socket cannot install kTLS");
        assert!(matches!(
            error,
            super::KtlsError::SetUlp(_) | super::KtlsError::Unsupported
        ));
    }

    fn test_cipher(tag: u8) -> KtlsCipher {
        KtlsCipher::Aes128Gcm {
            key: [tag; 16],
            iv: [tag.wrapping_add(1); 8],
            salt: [tag.wrapping_add(2); 4],
        }
    }

    #[test]
    fn loopback_tls13_send_recv_and_splice_round_trip() {
        if !probe_ktls_support() {
            eprintln!("skipping kTLS loopback test: TLS ULP is not available on this host");
            return;
        }

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let mut client = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        drop(listener);

        for stream in [&client, &server] {
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
        }

        install_tls13_ktls(
            client.as_raw_fd(),
            &KtlsKeys {
                tx: test_cipher(0x11),
                tx_seq: 0,
                rx: test_cipher(0x22),
                rx_seq: 0,
            },
        )
        .unwrap();
        install_tls13_ktls(
            server.as_raw_fd(),
            &KtlsKeys {
                tx: test_cipher(0x22),
                tx_seq: 0,
                rx: test_cipher(0x11),
                rx_seq: 0,
            },
        )
        .unwrap();

        let sent = b"beam kTLS TLS 1.3 send/recv plaintext";
        client.write_all(sent).unwrap();
        client.flush().unwrap();
        let mut received = vec![0_u8; sent.len()];
        server.read_exact(&mut received).unwrap();
        assert_eq!(received, sent);

        let spliced = b"beam kTLS TLS 1.3 splice plaintext";
        client.write_all(spliced).unwrap();
        client.flush().unwrap();

        let (pipe_read, pipe_write) = crate::pipe().unwrap();
        let mut moved = 0;
        while moved < spliced.len() {
            let count = crate::splice(
                server.as_raw_fd(),
                pipe_write.as_raw_fd(),
                spliced.len() - moved,
                crate::SpliceFlags::MOVE,
            )
            .unwrap();
            assert!(count > 0, "unexpected EOF while splicing kTLS plaintext");
            moved += count;
        }
        drop(pipe_write);

        let mut plaintext = Vec::new();
        let mut reader = File::from(pipe_read);
        reader.read_to_end(&mut plaintext).unwrap();
        assert_eq!(plaintext, spliced);
    }
}

#[cfg(all(test, not(target_os = "linux")))]
mod unsupported_tests {
    use super::probe_ktls_support;

    #[test]
    fn probe_returns_false_on_unsupported_target() {
        assert!(!probe_ktls_support());
    }
}
