use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) fn is_public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_ipv4(address),
        IpAddr::V6(address) => is_public_ipv6(address),
    }
}

fn is_public_ipv4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !matches!(
        (a, b, c),
        (0, _, _)
            | (10, _, _)
            | (100, 64..=127, _)
            | (127, _, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0)
            | (192, 0, 2)
            | (192, 88, 99)
            | (192, 168, _)
            | (198, 18..=19, _)
            | (198, 51, 100)
            | (203, 0, 113)
            | (224..=255, _, _)
    )
}

fn is_public_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segments = address.segments();
    let is_6to4 = segments[0] == 0x2002;
    let is_teredo = segments[0] == 0x2001 && segments[1] == 0x0000;
    let is_benchmarking = segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0x0000;
    let is_orchid =
        segments[0] == 0x2001 && (segments[1] & 0xfff0 == 0x0010 || segments[1] & 0xfff0 == 0x0020);
    let is_documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;

    segments[0] & 0xe000 == 0x2000
        && !address.is_unspecified()
        && !address.is_loopback()
        && segments[0] & 0xfe00 != 0xfc00
        && segments[0] & 0xffc0 != 0xfe80
        && segments[0] & 0xffc0 != 0xfec0
        && segments[0] & 0xff00 != 0xff00
        && !is_6to4
        && !is_teredo
        && !is_benchmarking
        && !is_orchid
        && !is_documentation
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_reserved_and_documentation_addresses_are_rejected() {
        for address in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.168.1.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "64:ff9b::7f00:1",
            "2001:db8::1",
            "2002:c000:0201::1",
            "2001:0000:4136:e378::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                !is_public_ip(address.parse().expect("test IP")),
                "accepted {address}"
            );
        }
        assert!(is_public_ip("1.1.1.1".parse().expect("public IPv4")));
        assert!(is_public_ip(
            "2606:4700:4700::1111".parse().expect("public IPv6")
        ));
    }
}
