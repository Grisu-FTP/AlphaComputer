//! What this server counts as one address.

use std::net::{IpAddr, Ipv6Addr};

/// An IPv6 customer is handed a /64 at the least and often a /56, which is 256
/// of them. **The larger is what is counted**: by the /64, one subscriber would
/// be as many addresses as a limit needs.
const V6_PREFIX: u32 = 56;

/// The network every per-address limit is kept by.
pub fn network_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << (128 - V6_PREFIX))))
        }
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_subscriber_is_one_network_however_many_addresses_it_has() {
        let of = |s: &str| network_of(s.parse().unwrap());
        assert_eq!(of("2001:db8:0:1200::1"), of("2001:db8:0:12ff:ffff::9"));
        assert_ne!(of("2001:db8:0:1200::1"), of("2001:db8:0:1300::1"));
        assert_ne!(of("198.51.100.1"), of("198.51.100.2"));
        assert_eq!(of("::ffff:198.51.100.1"), of("198.51.100.1"));
    }
}
