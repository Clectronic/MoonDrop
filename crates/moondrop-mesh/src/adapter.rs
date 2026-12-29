//! Read-only adapter inspection. The installer owns firewall policy.
use crate::{config::NAME, MeshError};
use std::{
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use windows::{
    core::GUID,
    Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, NO_ERROR},
        NetworkManagement::IpHelper::{
            ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToGuid, GetAdaptersAddresses,
            GetIfEntry2, GAA_FLAG_INCLUDE_ALL_INTERFACES, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
        },
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PhysicalAddr {
    pub luid: u64,
    pub addr: IpAddr,
}

/// Normalizes a physical address for network-migration detection: IPv4 addresses
/// are kept verbatim while IPv6 addresses are masked to their `/64` prefix so
/// RFC 4941 temporary address suffix rotations do not look like a new network.
pub fn normalize_physical_addr(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

/// Computes a sorted, deduplicated physical network identity from raw interface
/// addresses, normalizing IPv6 addresses to `/64` prefixes.
pub fn physical_network_identity(addrs: &[IpAddr]) -> Vec<IpAddr> {
    let mut ids: Vec<IpAddr> = addrs.iter().copied().map(normalize_physical_addr).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

pub(crate) fn normalize_physical_endpoints(endpoints: &[PhysicalAddr]) -> Vec<PhysicalAddr> {
    let mut ids: Vec<PhysicalAddr> = endpoints
        .iter()
        .map(|entry| PhysicalAddr {
            luid: entry.luid,
            addr: normalize_physical_addr(entry.addr),
        })
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

#[derive(Default)]
pub(super) struct Adapters {
    pub present: bool,
    pub assigned: bool,
    pub physical: Vec<PhysicalAddr>,
}

pub(super) fn inspect(expected: Ipv4Addr) -> Result<Adapters, MeshError> {
    let mut size = 15 * 1024;
    for _ in 0..3 {
        // u64 backs the variable-sized IP Helper list with the required alignment on x64.
        let mut storage = vec![0u64; (size as usize).div_ceil(8)];
        let mut row = storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: size is in bytes and does not exceed the allocated buffer.
        let status = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0.into(),
                GAA_FLAG_INCLUDE_ALL_INTERFACES,
                None,
                Some(row),
                &mut size,
            )
        };
        if status == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        if status == ERROR_NO_DATA.0 {
            return Ok(Adapters::default());
        }
        if status != NO_ERROR.0 {
            return Err(MeshError::Unavailable);
        }
        let mut result = Adapters::default();
        // SAFETY: all row and address pointers are produced by the successful call
        // above and consumed before storage is released or modified.
        unsafe {
            while let Some(adapter) = row.as_ref() {
                row = adapter.Next;
                let mut alias = [0u16; 257];
                if ConvertInterfaceLuidToAlias(&adapter.Luid, &mut alias) != NO_ERROR {
                    return Err(MeshError::Unavailable);
                }
                let len = alias.iter().position(|c| *c == 0).unwrap_or(alias.len());
                let name = String::from_utf16_lossy(&alias[..len]);
                let tunnel = name.eq_ignore_ascii_case(NAME);
                if tunnel {
                    let mut guid = GUID::zeroed();
                    let owned = uuid::Uuid::new_v5(
                        &uuid::Uuid::NAMESPACE_URL,
                        b"urn:moondrop:wintun:moondrop",
                    );
                    if ConvertInterfaceLuidToGuid(&adapter.Luid, &mut guid) != NO_ERROR
                        || guid.to_u128() != owned.as_u128()
                        || result.present
                    {
                        return Err(MeshError::AdapterConflict);
                    }
                    result.present = true;
                } else {
                    // HardwareInterface is bit 0 of MIB_IF_ROW2's status bitfield.
                    let mut interface = MIB_IF_ROW2 {
                        InterfaceLuid: adapter.Luid,
                        ..Default::default()
                    };
                    if GetIfEntry2(&mut interface) != NO_ERROR {
                        return Err(MeshError::Unavailable);
                    }
                    if interface.InterfaceAndOperStatusFlags._bitfield & 1 == 0 {
                        continue;
                    }
                }
                let luid = adapter.Luid.Value;
                let mut unicast = adapter.FirstUnicastAddress;
                while let Some(u) = unicast.as_ref() {
                    unicast = u.Next;
                    let p = u.Address.lpSockaddr;
                    let Some(sa) = p.as_ref() else {
                        continue;
                    };
                    let n = u.Address.iSockaddrLength;
                    let addr = match sa.sa_family {
                        AF_INET if n >= size_of::<SOCKADDR_IN>() as i32 => {
                            let raw = (*p.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr;
                            IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
                        }
                        AF_INET6 if n >= size_of::<SOCKADDR_IN6>() as i32 => {
                            IpAddr::V6(Ipv6Addr::from((*p.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte))
                        }
                        _ => continue,
                    };
                    if tunnel {
                        result.assigned |= addr == expected;
                    } else if matches!(adapter.IfType, 6 | 71 | 243 | 244)
                        && adapter.OperStatus.0 == 1
                        && match addr {
                            IpAddr::V4(v) => {
                                v != expected
                                    && !v.is_loopback()
                                    && !v.is_link_local()
                                    && !v.is_unspecified()
                                    && !v.is_multicast()
                                    && !v.is_broadcast()
                            }
                            IpAddr::V6(v) => v.segments()[0] & 0xe000 == 0x2000,
                        }
                    {
                        result.physical.push(PhysicalAddr {
                            luid,
                            addr: normalize_physical_addr(addr),
                        });
                    }
                }
            }
        }
        result.physical.sort_unstable();
        result.physical.dedup();
        return Ok(result);
    }
    Err(MeshError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_temporary_suffix_rotation_normalizes_to_same_prefix() {
        let a = physical_network_identity(&[
            "192.168.5.9".parse().unwrap(),
            "240e:476:1e08:c7::1111".parse().unwrap(),
            "240e:476:1e08:c7:abcd:1234:5678:9abc".parse().unwrap(),
        ]);
        let b = physical_network_identity(&[
            "192.168.5.9".parse().unwrap(),
            "240e:476:1e08:c7::2222".parse().unwrap(),
        ]);
        assert_eq!(a, b);
        assert_eq!(
            a,
            vec![
                "192.168.5.9".parse::<IpAddr>().unwrap(),
                "240e:476:1e08:c7::".parse::<IpAddr>().unwrap(),
            ]
        );

        let moved_prefix = physical_network_identity(&[
            "192.168.5.9".parse().unwrap(),
            "240e:476:1e08:c8::2222".parse().unwrap(),
        ]);
        assert_ne!(a, moved_prefix);

        let moved_v4 = physical_network_identity(&[
            "192.168.5.10".parse().unwrap(),
            "240e:476:1e08:c7::2222".parse().unwrap(),
        ]);
        assert_ne!(a, moved_v4);
    }

    #[test]
    fn physical_endpoints_distinguish_adapter_switch_on_same_prefix() {
        let wifi = normalize_physical_endpoints(&[PhysicalAddr {
            luid: 101,
            addr: "240e:476:1e08:c7::aaaa".parse().unwrap(),
        }]);
        let wifi_rotated = normalize_physical_endpoints(&[
            PhysicalAddr {
                luid: 101,
                addr: "240e:476:1e08:c7::bbbb".parse().unwrap(),
            },
            PhysicalAddr {
                luid: 101,
                addr: "240e:476:1e08:c7::cccc".parse().unwrap(),
            },
        ]);
        let ethernet = normalize_physical_endpoints(&[PhysicalAddr {
            luid: 202,
            addr: "240e:476:1e08:c7::bbbb".parse().unwrap(),
        }]);
        assert_eq!(wifi, wifi_rotated);
        assert_ne!(wifi, ethernet);
    }
}
