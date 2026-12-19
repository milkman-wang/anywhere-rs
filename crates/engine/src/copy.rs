use std::io;
use std::net::Shutdown;

use socket2::SockRef;
use tokio::net::TcpStream;

const BUFFER: usize = 64 * 1024;

pub(crate) fn finish(socket: &TcpStream) -> bool {
    SockRef::from(socket).shutdown(Shutdown::Write).is_ok()
}

pub(crate) async fn write(socket: &TcpStream, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        socket.writable().await?;
        match socket.try_write(data) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => data = &data[n..],
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Count only bytes delivered to the destination. Each direction owns its pipe.
pub(crate) async fn copy(
    source: &TcpStream,
    destination: &TcpStream,
    mut progress: impl FnMut(usize, bool),
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if splice(source, destination, &mut progress).await? {
        return Ok(());
    }
    let mut buffer = vec![0; BUFFER];
    loop {
        source.readable().await?;
        match source.try_read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                write(destination, &buffer[..n]).await?;
                progress(n, false);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(target_os = "linux")]
async fn splice(
    source: &TcpStream,
    destination: &TcpStream,
    progress: &mut impl FnMut(usize, bool),
) -> io::Result<bool> {
    use rustix::io::{Errno, read};
    use rustix::pipe::{PipeFlags, SpliceFlags, pipe_with, splice};
    use tokio::io::Interest;

    let Ok((rx, tx)) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK) else {
        return Ok(false);
    };
    let flags = SpliceFlags::NONBLOCK | SpliceFlags::MOVE;
    let unsupported = |e: &io::Error| {
        matches!(
            Errno::from_io_error(e),
            Some(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP | Errno::PERM)
        )
    };
    loop {
        // Read only into an empty pipe. EAGAIN therefore belongs to the socket.
        let mut pending = match source
            .async_io(Interest::READABLE, || {
                Ok(splice(source, None, &tx, None, BUFFER, flags)?)
            })
            .await
        {
            Ok(0) => return Ok(true),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if unsupported(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        while pending > 0 {
            match destination
                .async_io(Interest::WRITABLE, || {
                    Ok(splice(&rx, None, destination, None, pending, flags)?)
                })
                .await
            {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    pending -= n;
                    progress(n, true);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if unsupported(&e) => {
                    // The input was consumed. Drain it before switching to read/write.
                    let mut tail = vec![0; pending];
                    while pending > 0 {
                        let n = match read(&rx, &mut tail[..pending]) {
                            Err(Errno::INTR) => continue,
                            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                            n => n?,
                        };
                        write(destination, &tail[..n]).await?;
                        progress(n, false);
                        pending -= n;
                    }
                    return Ok(false);
                }
                Err(e) => return Err(e),
            }
        }
    }
}
