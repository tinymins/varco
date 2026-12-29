// Both crates use the same syscall! syntax, but resolve WinSock names differently.
macro_rules! win7_socket {
    (WSASocketW($af:expr, $kind:expr, $protocol:expr, $info:expr, $group:expr, $flags:expr $(,)?),
     $test:path, $invalid:expr $(,)?) => {{
        open_win7_socket($flags, |flags| {
            syscall!(WSASocketW($af, $kind, $protocol, $info, $group, flags), $test, $invalid)
        })
    }};
}

fn open_win7_socket(flags: u32, mut open: impl FnMut(u32) -> io::Result<usize>) -> io::Result<usize> {
    use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::Networking::WinSock::{WSAEINVAL, WSAEPROTOTYPE, closesocket};

    // Windows 7 RTM can reject WSA_FLAG_NO_HANDLE_INHERIT with 10041 (TCP) or 10022 (UDP).
    match open(flags) {
        Err(err)
            if flags & WSA_FLAG_NO_HANDLE_INHERIT != 0
                && matches!(err.raw_os_error(), Some(WSAEPROTOTYPE | WSAEINVAL)) =>
        {
            let socket = open(flags & !WSA_FLAG_NO_HANDLE_INHERIT)?;
            if unsafe { SetHandleInformation(socket as HANDLE, HANDLE_FLAG_INHERIT, 0) } == 0 {
                let error = io::Error::last_os_error();
                unsafe { closesocket(socket) };
                return Err(error);
            }
            Ok(socket)
        }
        result => result,
    }
}
