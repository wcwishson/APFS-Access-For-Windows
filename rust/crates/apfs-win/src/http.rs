//! Downloads with the HTTP client and the proxy settings of Windows.

use std::ffi::c_void;
use std::io::{Error, Result};

use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpCrackUrl, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts, WINHTTP_INTERNET_SCHEME_HTTPS, URL_COMPONENTS,
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE,
};

use crate::wide::to_wide_nul;

const AGENT: &str = "APFSAccessPortable/1.0";

struct Handle(*mut c_void);

impl Handle {
    fn new(handle: *mut c_void) -> Result<Self> {
        if handle.is_null() { Err(problem()) } else { Ok(Handle(handle)) }
    }

    fn number(&self, header: u32) -> Option<u32> {
        let (mut value, mut size) = (0u32, 4u32);
        let none = std::ptr::null_mut();
        // SAFETY: the request is open and `value` has the four bytes `size` names.
        let read = unsafe {
            WinHttpQueryHeaders(self.0, header | WINHTTP_QUERY_FLAG_NUMBER, std::ptr::null(), (&raw mut value).cast(), &mut size, none)
        };
        (read != 0).then_some(value)
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed only here.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

/// The last error. Windows has no text for those of its HTTP client, 12001 and up.
fn problem() -> Error {
    let error = Error::last_os_error();
    match error.raw_os_error() {
        Some(code @ 12001..=12999) => Error::other(format!("The server could not be reached. Check the internet connection and try again. (Error {code})")),
        _ => error,
    }
}

fn done(result: i32) -> Result<()> {
    if result == 0 { Err(problem()) } else { Ok(()) }
}

/// Gets `url` and hands the content over piece by piece.
/// Only HTTPS is used, also after a redirection; this PC itself may be asked without it.
pub fn get(url: &str, limit: u64, take: &mut dyn FnMut(&[u8])) -> Result<()> {
    let text: Vec<u16> = url.encode_utf16().collect();
    // SAFETY: the structure is plain data; the lengths ask for pointers into `text`, which outlives
    // them; every string is NUL-terminated and every handle is closed once by its owner. Children
    // are declared after their parents and so closed first.
    unsafe {
        let mut parts = URL_COMPONENTS { dwStructSize: size_of::<URL_COMPONENTS>() as u32, ..std::mem::zeroed() };
        (parts.dwHostNameLength, parts.dwUrlPathLength, parts.dwExtraInfoLength) = (u32::MAX, u32::MAX, u32::MAX);
        done(WinHttpCrackUrl(text.as_ptr(), text.len() as u32, 0, &mut parts))?;
        let part = |start: *const u16, length: u32| String::from_utf16_lossy(std::slice::from_raw_parts(start, length as usize));
        let host = part(parts.lpszHostName, parts.dwHostNameLength);
        let path = part(parts.lpszUrlPath, parts.dwUrlPathLength + parts.dwExtraInfoLength);
        let is_secure = parts.nScheme == WINHTTP_INTERNET_SCHEME_HTTPS;
        if !is_secure && host != "127.0.0.1" {
            return Err(Error::other("Only HTTPS addresses are used."));
        }
        let none = std::ptr::null();
        let session = Handle::new(WinHttpOpen(to_wide_nul(AGENT).as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, none, none, 0))?;
        done(WinHttpSetTimeouts(session.0, 15_000, 15_000, 30_000, 30_000))?;
        let server = Handle::new(WinHttpConnect(session.0, to_wide_nul(&host).as_ptr(), parts.nPort, 0))?;
        let flags = if is_secure { WINHTTP_FLAG_SECURE } else { 0 };
        let request = WinHttpOpenRequest(server.0, to_wide_nul("GET").as_ptr(), to_wide_nul(&path).as_ptr(), none, none, std::ptr::null(), flags);
        let request = Handle::new(request)?;
        done(WinHttpSendRequest(request.0, none, 0, std::ptr::null(), 0, 0, 0))?;
        done(WinHttpReceiveResponse(request.0, std::ptr::null_mut()))?;
        let status = request.number(WINHTTP_QUERY_STATUS_CODE).unwrap_or_default();
        if status != 200 {
            return Err(Error::other(format!("The server answered with status {status}.")));
        }
        let announced = request.number(WINHTTP_QUERY_CONTENT_LENGTH).map(u64::from);
        let too_long = || Error::other("The server sent more than expected.");
        if announced.is_some_and(|size| size > limit) {
            return Err(too_long());
        }
        let mut buffer = vec![0u8; 64 * 1024];
        let mut received = 0u64;
        loop {
            let mut count = 0;
            done(WinHttpReadData(request.0, buffer.as_mut_ptr().cast(), buffer.len() as u32, &mut count))?;
            received += u64::from(count);
            match count {
                0 if announced.is_some_and(|size| size != received) => return Err(Error::other("The download ended too early.")),
                0 => return Ok(()),
                _ if received > limit => return Err(too_long()),
                _ => take(&buffer[..count as usize]),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_server_that_is_not_there_is_named_in_words() {
        // Nobody listens on a port that was just given back.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let error = super::get(&format!("http://127.0.0.1:{port}/"), 10, &mut |_| ()).unwrap_err().to_string();
        assert!(error.starts_with("The server could not be reached."), "{error}");
    }
}
