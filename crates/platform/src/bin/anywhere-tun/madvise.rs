use nix::errno::Errno;
use nix::libc::{self, c_int, c_void, size_t};

/// Replaces musl's `madvise` for the allocator. Router kernels are often built without
/// CONFIG_ADVISE_SYSCALLS, and then freed memory would never return to the system.
/// Mapping the range again has the same effect as MADV_DONTNEED.
///
/// # Safety
/// The range must be whole pages of the caller's private, anonymous, writable memory.
#[unsafe(no_mangle)]
unsafe extern "C" fn madvise(addr: *mut c_void, len: size_t, advice: c_int) -> c_int {
    // SAFETY: the kernel checks the arguments, and the caller gives up the range's contents.
    unsafe {
        if libc::syscall(libc::SYS_madvise, addr, len, advice) == 0 {
            return 0;
        }
        if advice != libc::MADV_DONTNEED || Errno::last() != Errno::ENOSYS {
            return -1;
        }
        let map = libc::mmap(
            addr,
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE | libc::MAP_FIXED,
            -1,
            0,
        );
        // The kernel may already have removed the old mapping, and the allocator would reuse the hole.
        if map == libc::MAP_FAILED {
            std::process::abort();
        }
        0
    }
}
