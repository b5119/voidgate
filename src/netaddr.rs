//! IPv4-mapped IPv6 canonicalisation, shared by the client ACL and the
//! policy engine so both see one spelling of every address.

use std::net::IpAddr;

use ipnet::IpNet;

/// Canonicalises an IPv4-mapped IPv6 address to its IPv4 form.
pub(crate) fn canonical_client(client: IpAddr) -> IpAddr {
    match client {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// Rewrites a v4-mapped v6 CIDR (`::ffff:a.b.c.d/n`, `n >= 96`) into the
/// equivalent IPv4 CIDR (`a.b.c.d/(n-96)`).
pub(crate) fn canonical_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => match v6.addr().to_ipv4_mapped() {
            // prefix_len - 96 is at most 32, so the IPv4 prefix is always valid.
            Some(ip) => IpNet::new_assert(IpAddr::V4(ip), v6.prefix_len() - 96),
            None => net,
        },
        other => other,
    }
}
