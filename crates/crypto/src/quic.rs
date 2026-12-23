//! The server side of BoringSSL's TLS 1.3 handshake for QUIC.
use std::ffi::c_int;
use std::fmt;
use std::ptr;
use std::sync::{Mutex, OnceLock, PoisonError};

use boring::error::ErrorStack;
use boring::ex_data::Index;
use boring::ssl::{Ssl, SslContext, SslContextBuilder, SslRef};
use boring_sys as ffi;
use foreign_types::ForeignTypeRef;

const INTERNAL_ERROR: u8 = 80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Initial,
    EarlyData,
    Handshake,
    Application,
}

impl Level {
    fn new(level: ffi::ssl_encryption_level_t) -> Self {
        match level.0 {
            0 => Self::Initial,
            1 => Self::EarlyData,
            2 => Self::Handshake,
            _ => Self::Application,
        }
    }
}

/// What the handshake produced, in order.
pub enum Output {
    /// The number of the cipher suite and its traffic secret.
    ReadSecret(Level, u16, Vec<u8>),
    WriteSecret(Level, u16, Vec<u8>),
    Data(Level, Vec<u8>),
}

impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadSecret(level, ..) => f.debug_tuple("ReadSecret").field(level).finish(),
            Self::WriteSecret(level, ..) => f.debug_tuple("WriteSecret").field(level).finish(),
            Self::Data(level, data) => f.debug_tuple("Data").field(level).field(data).finish(),
        }
    }
}

#[derive(Debug)]
pub struct Failure {
    /// The TLS alert for the peer.
    pub alert: u8,
    pub detail: String,
}

impl From<ErrorStack> for Failure {
    fn from(error: ErrorStack) -> Self {
        Self {
            alert: INTERNAL_ERROR,
            detail: error.to_string(),
        }
    }
}

#[derive(Default)]
struct State {
    output: Vec<Output>,
    alert: Option<u8>,
}

fn index() -> Index<Ssl, Mutex<State>> {
    static INDEX: OnceLock<Index<Ssl, Mutex<State>>> = OnceLock::new();
    *INDEX.get_or_init(|| Ssl::new_ex_index().expect("an index for one type"))
}

static METHOD: ffi::SSL_QUIC_METHOD = ffi::SSL_QUIC_METHOD {
    set_read_secret: Some(set_read_secret),
    set_write_secret: Some(set_write_secret),
    add_handshake_data: Some(add_handshake_data),
    flush_flight: Some(flush_flight),
    send_alert: Some(send_alert),
};

/// # Safety
/// `ssl` must be valid during the call.
unsafe fn update(ssl: *mut ffi::SSL, change: impl FnOnce(&mut State)) -> c_int {
    // SAFETY: Guaranteed by the caller.
    let ssl = unsafe { SslRef::from_ptr(ssl) };
    let Some(state) = ssl.ex_data(index()) else {
        return 0;
    };
    change(&mut state.lock().unwrap_or_else(PoisonError::into_inner));
    1
}

/// # Safety
/// `data` must be valid for `len` bytes, unless `len` is zero.
unsafe fn copy(data: *const u8, len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    // SAFETY: Guaranteed by the caller.
    unsafe { std::slice::from_raw_parts(data, len) }.to_vec()
}

unsafe extern "C" fn set_read_secret(
    ssl: *mut ffi::SSL,
    level: ffi::ssl_encryption_level_t,
    cipher: *const ffi::SSL_CIPHER,
    secret: *const u8,
    len: usize,
) -> c_int {
    // SAFETY: BoringSSL passes valid pointers.
    unsafe {
        let suite = ffi::SSL_CIPHER_get_protocol_id(cipher);
        let output = Output::ReadSecret(Level::new(level), suite, copy(secret, len));
        update(ssl, |state| state.output.push(output))
    }
}

unsafe extern "C" fn set_write_secret(
    ssl: *mut ffi::SSL,
    level: ffi::ssl_encryption_level_t,
    cipher: *const ffi::SSL_CIPHER,
    secret: *const u8,
    len: usize,
) -> c_int {
    // SAFETY: BoringSSL passes valid pointers.
    unsafe {
        let suite = ffi::SSL_CIPHER_get_protocol_id(cipher);
        let output = Output::WriteSecret(Level::new(level), suite, copy(secret, len));
        update(ssl, |state| state.output.push(output))
    }
}

unsafe extern "C" fn add_handshake_data(
    ssl: *mut ffi::SSL,
    level: ffi::ssl_encryption_level_t,
    data: *const u8,
    len: usize,
) -> c_int {
    // SAFETY: BoringSSL passes valid pointers.
    unsafe {
        let output = Output::Data(Level::new(level), copy(data, len));
        update(ssl, |state| state.output.push(output))
    }
}

unsafe extern "C" fn flush_flight(_: *mut ffi::SSL) -> c_int {
    1
}

unsafe extern "C" fn send_alert(
    ssl: *mut ffi::SSL,
    _: ffi::ssl_encryption_level_t,
    alert: u8,
) -> c_int {
    // SAFETY: BoringSSL passes a valid pointer.
    unsafe { update(ssl, |state| state.alert = Some(alert)) }
}

/// Makes the handshakes of a context use QUIC instead of TLS records.
pub fn enable(builder: &mut SslContextBuilder) -> Result<(), ErrorStack> {
    // SAFETY: The context is valid, and the method table is static.
    match unsafe { ffi::SSL_CTX_set_quic_method(builder.as_ptr(), &raw const METHOD) } {
        1 => Ok(()),
        _ => Err(ErrorStack::get()),
    }
}

pub struct ServerHandshake {
    ssl: Ssl,
    is_complete: bool,
}

impl fmt::Debug for ServerHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerHandshake")
            .field("is_complete", &self.is_complete)
            .finish_non_exhaustive()
    }
}

impl ServerHandshake {
    /// The context must have passed through `enable`.
    pub fn new(context: &SslContext) -> Result<Self, ErrorStack> {
        let mut ssl = Ssl::new(context)?;
        ssl.set_ex_data(index(), Mutex::new(State::default()));
        // SAFETY: The connection is valid.
        unsafe { ffi::SSL_set_accept_state(ssl.as_ptr()) };
        Ok(Self {
            ssl,
            is_complete: false,
        })
    }

    pub fn set_transport_parameters(&mut self, parameters: &[u8]) -> Result<(), ErrorStack> {
        // SAFETY: The connection is valid. BoringSSL copies the parameters.
        let result = unsafe {
            ffi::SSL_set_quic_transport_params(
                self.ssl.as_ptr(),
                parameters.as_ptr(),
                parameters.len(),
            )
        };
        if result == 1 {
            Ok(())
        } else {
            Err(ErrorStack::get())
        }
    }

    /// Continues the handshake with received CRYPTO data.
    pub fn receive(&mut self, level: Level, data: &[u8]) -> Result<Vec<Output>, Failure> {
        let level = ffi::ssl_encryption_level_t(match level {
            Level::Initial => 0,
            Level::EarlyData => 1,
            Level::Handshake => 2,
            Level::Application => 3,
        });
        let ssl = self.ssl.as_ptr();
        // SAFETY: The connection and the data are valid during the calls.
        let continued = unsafe {
            if ffi::SSL_provide_quic_data(ssl, level, data.as_ptr(), data.len()) != 1 {
                false
            } else if self.is_complete {
                ffi::SSL_process_quic_post_handshake(ssl) == 1
            } else {
                let result = ffi::SSL_do_handshake(ssl);
                self.is_complete = result == 1;
                self.is_complete
                    || ffi::SSL_get_error(ssl, result) == ffi::SSL_ERROR_WANT_READ as c_int
            }
        };
        let state = self.ssl.ex_data(index()).expect("set at the start");
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        if !continued {
            // Post-handshake messages are the only data after completion.
            return Err(Failure {
                alert: state.alert.unwrap_or(INTERNAL_ERROR),
                detail: ErrorStack::get().to_string(),
            });
        }
        Ok(std::mem::take(&mut state.output))
    }

    pub fn is_complete(&self) -> bool {
        self.is_complete
    }

    /// Available after the ClientHello.
    pub fn peer_transport_parameters(&self) -> Option<Vec<u8>> {
        let (mut data, mut len) = (ptr::null(), 0);
        // SAFETY: The connection is valid, and it owns the returned bytes.
        unsafe {
            ffi::SSL_get_peer_quic_transport_params(self.ssl.as_ptr(), &mut data, &mut len);
            (len != 0).then(|| copy(data, len))
        }
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.ssl.selected_alpn_protocol()
    }
}
