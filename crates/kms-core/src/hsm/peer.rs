use std::collections::BTreeSet;
#[cfg(unix)]
use std::io;

/// Parse a comma-separated UID allow-list. An absent/blank setting allows only the
/// effective UID of the service, never every local process.
pub fn parse_allowed_uids(value: Option<&str>, default_uid: u32) -> Result<BTreeSet<u32>, String> {
    let Some(value) = value.filter(|value| !value.trim().is_empty()) else {
        return Ok([default_uid].into_iter().collect());
    };

    let mut allowed = BTreeSet::new();
    for item in value.split(',').map(str::trim) {
        if item.is_empty() {
            return Err("UID allow-list contains an empty entry".into());
        }
        let uid = item
            .parse::<u32>()
            .map_err(|_| "UID allow-list contains an invalid entry".to_string())?;
        allowed.insert(uid);
    }
    if allowed.is_empty() {
        return Err("UID allow-list must not be empty".into());
    }
    Ok(allowed)
}

#[cfg(target_os = "linux")]
pub fn peer_uid(stream: &tokio::net::UnixStream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;

    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `credentials` points to writable storage of exactly `length` bytes and
    // `stream` owns a valid connected AF_UNIX socket descriptor.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected Unix peer credential size",
        ));
    }
    // SAFETY: getsockopt succeeded and returned the exact structure size above.
    let credentials = unsafe { credentials.assume_init() };
    Ok(credentials.uid)
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn peer_uid(_stream: &tokio::net::UnixStream) -> io::Result<u32> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Unix peer credential verification is implemented for Linux only",
    ))
}

#[cfg(test)]
mod tests {
    use super::parse_allowed_uids;

    #[test]
    fn uid_allow_list_defaults_to_one_uid_and_parses_explicit_entries() {
        assert_eq!(parse_allowed_uids(None, 1001).unwrap(), [1001].into());
        assert_eq!(
            parse_allowed_uids(Some("1001, 1002,1001"), 9).unwrap(),
            [1001, 1002].into()
        );
    }

    #[test]
    fn uid_allow_list_rejects_malformed_entries() {
        assert!(parse_allowed_uids(Some("1,,2"), 1).is_err());
        assert!(parse_allowed_uids(Some("not-a-uid"), 1).is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unix_socket_peer_uid_is_available_for_connected_streams() {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let peer = super::peer_uid(&server).unwrap();
        assert_eq!(peer, unsafe { libc::geteuid() });
        drop(client);
    }
}
