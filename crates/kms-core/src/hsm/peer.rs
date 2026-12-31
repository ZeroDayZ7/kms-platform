use std::collections::BTreeSet;
#[cfg(unix)]
use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIdentity {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HsmPeerRole {
    Kms,
    Operator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsmPeerPolicy {
    kms: PeerIdentity,
    operator: PeerIdentity,
}

impl PeerCredentials {
    pub fn identity(self) -> PeerIdentity {
        PeerIdentity {
            uid: self.uid,
            gid: self.gid,
        }
    }
}

pub fn verify_peer_identity(
    actual: PeerCredentials,
    expected: PeerIdentity,
) -> Result<(), std::io::Error> {
    if actual.identity() == expected {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Unix peer credentials do not match the configured identity",
        ))
    }
}

impl HsmPeerPolicy {
    pub fn new(kms: PeerIdentity, operator: PeerIdentity) -> Result<Self, String> {
        if kms.uid == operator.uid {
            return Err("KMS and operator UIDs must be distinct".into());
        }
        Ok(Self { kms, operator })
    }

    pub fn from_env() -> Result<Self, String> {
        let kms = PeerIdentity {
            uid: parse_required_id("VHSM_KMS_CLIENT_UID")?,
            gid: parse_required_id("VHSM_KMS_CLIENT_GID")?,
        };
        let operator = PeerIdentity {
            uid: parse_required_id("VHSM_OPERATOR_CLIENT_UID")?,
            gid: parse_required_id("VHSM_OPERATOR_CLIENT_GID")?,
        };
        Self::new(kms, operator)
    }

    pub fn role_for(&self, peer: PeerIdentity) -> Option<HsmPeerRole> {
        if peer == self.kms {
            Some(HsmPeerRole::Kms)
        } else if peer == self.operator {
            Some(HsmPeerRole::Operator)
        } else {
            None
        }
    }
}

pub fn expected_server_identity_from_env() -> Result<PeerIdentity, String> {
    Ok(PeerIdentity {
        uid: parse_required_id("VHSM_SERVER_UID")?,
        gid: parse_required_id("VHSM_SERVER_GID")?,
    })
}

fn parse_required_id(name: &str) -> Result<u32, String> {
    let value = std::env::var(name).map_err(|_| format!("Required setting {name} is missing"))?;
    value
        .parse::<u32>()
        .map_err(|_| format!("Required setting {name} is invalid"))
}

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
pub fn peer_credentials(stream: &tokio::net::UnixStream) -> io::Result<PeerCredentials> {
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
    Ok(PeerCredentials {
        pid: credentials.pid,
        uid: credentials.uid,
        gid: credentials.gid,
    })
}

#[cfg(target_os = "linux")]
pub fn peer_uid(stream: &tokio::net::UnixStream) -> io::Result<u32> {
    peer_credentials(stream).map(|credentials| credentials.uid)
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn peer_credentials(_stream: &tokio::net::UnixStream) -> io::Result<PeerCredentials> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Unix peer credential verification is implemented for Linux only",
    ))
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn peer_uid(stream: &tokio::net::UnixStream) -> io::Result<u32> {
    peer_credentials(stream).map(|credentials| credentials.uid)
}

#[cfg(test)]
mod tests {
    use super::{
        HsmPeerPolicy, HsmPeerRole, PeerCredentials, PeerIdentity, parse_allowed_uids,
        verify_peer_identity,
    };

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

    #[test]
    fn hsm_peer_policy_requires_distinct_uids_and_matches_uid_and_gid() {
        let policy = HsmPeerPolicy::new(
            PeerIdentity {
                uid: 1001,
                gid: 1002,
            },
            PeerIdentity {
                uid: 1003,
                gid: 1004,
            },
        )
        .unwrap();
        assert_eq!(
            policy.role_for(PeerIdentity {
                uid: 1001,
                gid: 1002
            }),
            Some(HsmPeerRole::Kms)
        );
        assert_eq!(
            policy.role_for(PeerIdentity {
                uid: 1003,
                gid: 1004
            }),
            Some(HsmPeerRole::Operator)
        );
        assert_eq!(policy.role_for(PeerIdentity { uid: 1001, gid: 9 }), None);
        assert!(
            HsmPeerPolicy::new(
                PeerIdentity { uid: 7, gid: 1 },
                PeerIdentity { uid: 7, gid: 2 },
            )
            .is_err()
        );
    }

    #[test]
    fn server_identity_verification_requires_uid_and_gid_match() {
        let actual = PeerCredentials {
            pid: 10,
            uid: 1001,
            gid: 1002,
        };
        assert!(verify_peer_identity(actual, actual.identity()).is_ok());
        assert!(verify_peer_identity(actual, PeerIdentity { uid: 9, gid: 1002 }).is_err());
        assert!(verify_peer_identity(actual, PeerIdentity { uid: 1001, gid: 9 }).is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unix_socket_peer_uid_is_available_for_connected_streams() {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let peer = super::peer_credentials(&server).unwrap();
        assert_eq!(peer.uid, unsafe { libc::geteuid() });
        assert_eq!(peer.gid, unsafe { libc::getegid() });
        assert!(verify_peer_identity(peer, peer.identity()).is_ok());
        assert!(
            verify_peer_identity(
                peer,
                super::PeerIdentity {
                    uid: peer.uid.wrapping_add(1),
                    gid: peer.gid,
                }
            )
            .is_err()
        );
        assert!(
            verify_peer_identity(
                peer,
                super::PeerIdentity {
                    uid: peer.uid,
                    gid: peer.gid.wrapping_add(1),
                }
            )
            .is_err()
        );
        drop(client);
    }
}
