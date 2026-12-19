#[cfg(unix)]
mod unix;

#[cfg(unix)]
fn main() -> std::io::Result<()> {
    unix::main()
}

#[cfg(not(unix))]
fn main() {
    eprintln!("anywhere-tun needs a Unix TUN descriptor");
    std::process::exit(2);
}
