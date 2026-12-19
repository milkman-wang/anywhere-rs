use std::fs::{self, OpenOptions};
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use anywhere_core::networking::dns::{DnsPolicy, DnsResolver, DnsUpstream};
use anywhere_core::networking::transport::{
    BoxFuture, DialResolution, Dialer, Platform, SystemPlatform,
};
use anywhere_core::{AnywhereError, DnsError};
use nix::libc;
use nix::net::if_::if_nametoindex;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, setsockopt, socket, sockopt};

use super::router;

pub(super) fn attach(name: &str, vnet: bool) -> io::Result<OwnedFd> {
    // TUNSETIFF creates missing interfaces. Look up the name in this namespace first.
    if_nametoindex(name).map_err(|e| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("cannot find interface {name}: {e}"),
        )
    })?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| io::Error::new(e.kind(), format!("cannot open /dev/net/tun: {e}")))?;
    configure(file.as_raw_fd(), name, vnet)?;
    Ok(file.into())
}

#[allow(unsafe_code, reason = "No safe API for these Linux TUN ioctls")]
fn configure(fd: libc::c_int, name: &str, vnet: bool) -> io::Result<()> {
    let flags = libc::IFF_TUN | libc::IFF_NO_PI | if vnet { libc::IFF_VNET_HDR } else { 0 };
    let mut request = libc::ifreq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_ifru: libc::__c_anonymous_ifr_ifru {
            ifru_flags: flags as libc::c_short,
        },
    };
    for (byte, dst) in name.bytes().zip(&mut request.ifr_name) {
        *dst = byte as libc::c_char;
    }
    let check = |rc, op| {
        if rc == -1 {
            let e = io::Error::last_os_error();
            Err(io::Error::new(
                e.kind(),
                format!("{name}: {op} failed: {e}"),
            ))
        } else {
            Ok(())
        }
    };
    // SAFETY: The kernel synchronously accesses a full ifreq with a bounded, NUL-terminated name.
    // VNETHDRSZ takes an int pointer and OFFLOAD a mask by value. Neither pointer escapes.
    unsafe {
        check(
            libc::ioctl(fd, libc::TUNSETIFF, &mut request),
            "TUNSETIFF (requires an idle TUN interface)",
        )?;
        if vnet {
            let size: libc::c_int = 10;
            check(
                libc::ioctl(fd, libc::TUNSETVNETHDRSZ, &size),
                "TUNSETVNETHDRSZ(10)",
            )?;
            let offload = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6;
            check(
                libc::ioctl(fd, libc::TUNSETOFFLOAD, offload),
                "TUNSETOFFLOAD(CSUM/TSO4/TSO6)",
            )?;
        } else {
            // A persistent interface may retain offloads. Raw IP cannot carry partial checksums.
            check(libc::ioctl(fd, libc::TUNSETOFFLOAD, 0), "TUNSETOFFLOAD(0)")?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct RouterPlatform(Option<u32>);

impl RouterPlatform {
    pub fn new(mark: Option<u32>) -> io::Result<Self> {
        let platform = Self(mark);
        if mark.is_some() {
            // Report missing privileges before taking over the interface.
            let probe = socket(
                AddressFamily::Inet,
                SockType::Datagram,
                SockFlag::SOCK_CLOEXEC,
                None,
            )?;
            platform.protect(probe.as_fd())?;
        }
        Ok(platform)
    }
}

impl Platform for RouterPlatform {
    fn protect(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        if let Some(mark) = self.0 {
            setsockopt(&fd, sockopt::Mark, &mark).map_err(|e| {
                eprintln!("Cannot set SO_MARK={mark:#x}, check CAP_NET_ADMIN: {e}");
                io::Error::from(e)
            })?;
        }
        Ok(())
    }

    fn resolve<'a>(
        &'a self,
        host: &'a str,
        resolution: DialResolution,
    ) -> BoxFuture<'a, anywhere_core::Result<Vec<IpAddr>>> {
        if self.0.is_none() {
            return SystemPlatform.resolve(host, resolution);
        }
        // getaddrinfo has no socket hook. Use the system files and send marked DNS requests.
        Box::pin(async move {
            let (local, servers) = tokio::task::spawn_blocking(|| {
                (
                    fs::read_to_string("/etc/hosts").unwrap_or_default(),
                    fs::read_to_string("/etc/resolv.conf"),
                )
            })
            .await
            .map_err(|e| dns_error(host, e))?;
            let ips = router::hosts(&local, host);
            if !ips.is_empty() {
                return Ok(ips);
            }
            let servers = router::nameservers(&servers.map_err(|e| dns_error(host, e))?);
            if servers.is_empty() {
                return Err(dns_error(host, "no usable nameserver in /etc/resolv.conf").into());
            }
            let policy = DnsPolicy::new(servers.into_iter().map(DnsUpstream::Udp));
            DnsResolver::with_policy(Dialer::new(*self), policy)
                .resolve(host)
                .await
        })
    }
}

fn dns_error(host: &str, detail: impl ToString) -> AnywhereError {
    AnywhereError::Dns(DnsError::ResolutionFailed {
        host: Some(host.into()),
        detail: Some(detail.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_device_is_never_created() {
        let name = "aw-no-such-tun";
        assert_eq!(
            attach(name, true).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(if_nametoindex(name).is_err());
        assert!(attach("lo", false).is_err());
    }

    #[test]
    fn socket_mark_or_explicit_permission_failure() {
        use nix::sys::socket::getsockopt;
        let platform = match RouterPlatform::new(Some(255)) {
            Ok(platform) => platform,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("{e}"),
        };
        for family in [AddressFamily::Inet, AddressFamily::Inet6] {
            for kind in [SockType::Stream, SockType::Datagram] {
                let fd = socket(family, kind, SockFlag::SOCK_CLOEXEC, None).unwrap();
                platform.protect(fd.as_fd()).unwrap();
                assert_eq!(getsockopt(&fd, sockopt::Mark).unwrap(), 255);
            }
        }
    }
}
