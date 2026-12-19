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
    // TUNSETIFF 对不存在的名称会创建设备，先在当前网络命名空间查找。
    if_nametoindex(name)
        .map_err(|e| io::Error::new(io::ErrorKind::NotFound, format!("找不到接口 {name}: {e}")))?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| io::Error::new(e.kind(), format!("打开 /dev/net/tun 失败: {e}")))?;
    configure(file.as_raw_fd(), name, vnet)?;
    Ok(file.into())
}

#[allow(unsafe_code, reason = "Linux TUN ioctl 没有对应的安全接口")]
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
            Err(io::Error::new(e.kind(), format!("{name}: {op} 失败: {e}")))
        } else {
            Ok(())
        }
    };
    // SAFETY: fd 是刚打开的 tun 文件。内核同步读写完整 ifreq，名称已限长并以 NUL 结尾。
    // VNETHDRSZ 读取 int 指针，OFFLOAD 直接取整型位掩码，内核不保留指针。
    unsafe {
        check(
            libc::ioctl(fd, libc::TUNSETIFF, &mut request),
            "TUNSETIFF（需要空闲的 TUN 接口）",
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
            // 持久设备可能沿用上次的卸载设置，裸 IP 模式没有部分校验和元数据。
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
            // 在接管 TUN 前验证权限，避免首个拨号错误只出现在内部流日志里。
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
                eprintln!("设置 SO_MARK={mark:#x} 失败，请检查 CAP_NET_ADMIN: {e}");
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
        // libc 的 getaddrinfo 不提供 socket 钩子。只读系统配置，查询走带标记的 IP 上游。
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
                return Err(dns_error(host, "/etc/resolv.conf 缺少可用的 nameserver").into());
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
