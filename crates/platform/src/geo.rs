//! Streaming reader for the geosite.dat and geoip.dat files xray uses.
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

fn corrupt() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "corrupt geo file")
}

fn varint(mut next: impl FnMut() -> io::Result<u8>) -> io::Result<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let byte = next()?;
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Ok(value);
        }
    }
    Err(corrupt())
}

enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn number(&mut self) -> io::Result<u64> {
        varint(|| self.0.split_off_first().copied().ok_or_else(corrupt))
    }

    fn next(&mut self) -> io::Result<Option<(u64, Value<'a>)>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let tag = self.number()?;
        let value = match tag & 7 {
            0 => Value::Number(self.number()?),
            2 => {
                let len = usize::try_from(self.number()?).map_err(|_| corrupt())?;
                Value::Bytes(self.0.split_off(..len).ok_or_else(corrupt)?)
            }
            _ => return Err(corrupt()),
        };
        Ok(Some((tag >> 3, value)))
    }
}

/// Calls `visit` with the wanted categories only. The rest are never held in memory.
fn categories<T>(
    path: &Path,
    wanted: &HashMap<String, T>,
    mut visit: impl FnMut(&T, u64, Value<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
    let file = File::open(path).map_err(named)?;
    let size = file.metadata()?.len();
    let mut file = BufReader::with_capacity(64 * 1024, file);
    let mut missing: HashSet<&str> = wanted.keys().map(String::as_str).collect();
    let mut entry = Vec::new();
    let mut position = 0;
    while position < size && !missing.is_empty() {
        let mut head = 0;
        let mut number = |file: &mut BufReader<File>| {
            varint(|| {
                let mut byte = [0];
                file.read_exact(&mut byte)?;
                head += 1;
                Ok(byte[0])
            })
        };
        if number(&mut file).map_err(named)? != 0x0a {
            return Err(named(corrupt()));
        }
        let len = number(&mut file).map_err(named)?;
        let end = position + head + len;
        if end > size {
            return Err(named(corrupt()));
        }
        // The writers put the name first, so a short read settles most entries.
        entry.clear();
        file.by_ref().take(len.min(256)).read_to_end(&mut entry)?;
        let name = match Fields(&entry).next() {
            Ok(Some((1, Value::Bytes(name)))) => String::from_utf8_lossy(name).to_lowercase(),
            _ => return Err(named(corrupt())),
        };
        let rest = len - entry.len() as u64;
        if let Some(target) = wanted.get(&name) {
            missing.remove(name.as_str());
            file.by_ref().take(rest).read_to_end(&mut entry)?;
            let mut fields = Fields(&entry);
            while let Some((field, value)) = fields.next().map_err(named)? {
                visit(target, field, value).map_err(named)?;
            }
        } else {
            file.seek_relative(rest as i64)?;
        }
        position = end;
    }
    if !missing.is_empty() {
        let missing = missing.into_iter().collect::<Vec<_>>().join(", ");
        return Err(named(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no category {missing}"),
        )));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DomainKind {
    Keyword,
    Regex,
    Suffix,
    Full,
}

pub(crate) fn sites<T>(
    path: &Path,
    wanted: &HashMap<String, T>,
    mut visit: impl FnMut(&T, DomainKind, &str, &[&str]) -> io::Result<()>,
) -> io::Result<()> {
    categories(path, wanted, |target, field, value| {
        let (2, Value::Bytes(domain)) = (field, value) else {
            return Ok(());
        };
        let mut fields = Fields(domain);
        let mut kind = DomainKind::Keyword;
        let mut value = "";
        let mut attributes = Vec::new();
        while let Some(field) = fields.next()? {
            match field {
                (1, Value::Number(n)) => {
                    kind = match n {
                        0 => DomainKind::Keyword,
                        1 => DomainKind::Regex,
                        2 => DomainKind::Suffix,
                        3 => DomainKind::Full,
                        _ => return Err(corrupt()),
                    };
                }
                (2, Value::Bytes(text)) => value = str::from_utf8(text).map_err(|_| corrupt())?,
                (3, Value::Bytes(attribute)) => {
                    if let Some((1, Value::Bytes(key))) = Fields(attribute).next()? {
                        attributes.push(str::from_utf8(key).map_err(|_| corrupt())?);
                    }
                }
                _ => {}
            }
        }
        if value.is_empty() {
            return Err(corrupt());
        }
        visit(target, kind, value, &attributes)
    })
}

pub(crate) fn addresses<T>(
    path: &Path,
    wanted: &HashMap<String, T>,
    mut visit: impl FnMut(&T, IpAddr, u32),
) -> io::Result<()> {
    categories(path, wanted, |target, field, value| {
        let (2, Value::Bytes(cidr)) = (field, value) else {
            return Ok(());
        };
        let mut fields = Fields(cidr);
        let mut address = None;
        let mut prefix = 0;
        while let Some(field) = fields.next()? {
            match field {
                (1, Value::Bytes(raw)) => {
                    address = <[u8; 4]>::try_from(raw)
                        .map(|raw| Ipv4Addr::from(raw).into())
                        .or_else(|_| {
                            <[u8; 16]>::try_from(raw).map(|raw| Ipv6Addr::from(raw).into())
                        })
                        .ok();
                }
                (2, Value::Number(n)) => prefix = u32::try_from(n).map_err(|_| corrupt())?,
                _ => {}
            }
        }
        visit(target, address.ok_or_else(corrupt)?, prefix);
        Ok(())
    })
}
