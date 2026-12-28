//! VLESS and XUDP address encoding.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Address type values used by VLESS and XUDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AddressType {
    /// IPv4 address.
    Ipv4 = 1,
    /// Domain name.
    Domain = 2,
    /// IPv6 address.
    Ipv6 = 3,
}

/// A destination address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// IPv4 address.
    Ipv4(Ipv4Addr),
    /// Domain name.
    Domain(String),
    /// IPv6 address.
    Ipv6(Ipv6Addr),
}

/// A destination address and port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetLocation {
    /// Destination address.
    pub address: Address,
    /// Destination port.
    pub port: u16,
}

/// Errors returned while parsing or encoding an address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    /// The input ended before the address was complete.
    #[error("truncated address")]
    Truncated,
    /// The address type is not 1, 2, or 3.
    #[error("unsupported address type {0}")]
    UnsupportedType(u8),
    /// A domain name is empty or longer than 255 bytes.
    #[error("invalid domain length {0}")]
    InvalidDomainLength(usize),
    /// A domain name is not valid UTF-8.
    #[error("domain name is not valid UTF-8")]
    InvalidDomain,
    /// A parsed address could not be represented.
    #[error("invalid address")]
    InvalidAddress,
}

impl NetLocation {
    /// Parses `port(2) | atyp(1) | address` and returns the value plus the
    /// remaining bytes.
    pub fn parse_port_address(input: &[u8]) -> Result<(Self, &[u8]), AddressError> {
        let (port_bytes, rest) = input
            .split_first_chunk::<2>()
            .ok_or(AddressError::Truncated)?;
        let port = u16::from_be_bytes(*port_bytes);
        let (&address_type, rest) = rest.split_first().ok_or(AddressError::Truncated)?;
        let (address, rest) = Address::parse(address_type, rest)?;
        Ok((Self { address, port }, rest))
    }

    /// Encodes this location as `port(2) | atyp(1) | address`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), AddressError> {
        out.extend_from_slice(&self.port.to_be_bytes());
        self.address.encode(out)
    }
}

impl Address {
    /// Parses an address of `address_type` and returns the value plus the
    /// remaining bytes.
    pub fn parse(address_type: u8, input: &[u8]) -> Result<(Self, &[u8]), AddressError> {
        match address_type {
            1 => {
                let (bytes, rest) = input
                    .split_first_chunk::<4>()
                    .ok_or(AddressError::Truncated)?;
                Ok((Self::Ipv4(Ipv4Addr::from(*bytes)), rest))
            }
            2 => {
                let (&length, rest) = input.split_first().ok_or(AddressError::Truncated)?;
                let length = usize::from(length);
                if length == 0 {
                    return Err(AddressError::InvalidDomainLength(0));
                }
                let (domain, rest) = rest
                    .split_at_checked(length)
                    .ok_or(AddressError::Truncated)?;
                let domain = std::str::from_utf8(domain)
                    .map_err(|_| AddressError::InvalidDomain)?
                    .to_owned();
                Ok((Self::Domain(domain), rest))
            }
            3 => {
                let (bytes, rest) = input
                    .split_first_chunk::<16>()
                    .ok_or(AddressError::Truncated)?;
                Ok((Self::Ipv6(Ipv6Addr::from(*bytes)), rest))
            }
            other => Err(AddressError::UnsupportedType(other)),
        }
    }

    /// Encodes this address as `atyp(1) | address`.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), AddressError> {
        match self {
            Self::Ipv4(address) => {
                out.push(AddressType::Ipv4 as u8);
                out.extend_from_slice(&address.octets());
            }
            Self::Domain(domain) => {
                let length = u8::try_from(domain.len())
                    .map_err(|_| AddressError::InvalidDomainLength(domain.len()))?;
                if length == 0 {
                    return Err(AddressError::InvalidDomainLength(0));
                }
                out.push(AddressType::Domain as u8);
                out.push(length);
                out.extend_from_slice(domain.as_bytes());
            }
            Self::Ipv6(address) => {
                out.push(AddressType::Ipv6 as u8);
                out.extend_from_slice(&address.octets());
            }
        }
        Ok(())
    }

    /// Returns the address type byte.
    pub fn address_type(&self) -> AddressType {
        match self {
            Self::Ipv4(_) => AddressType::Ipv4,
            Self::Domain(_) => AddressType::Domain,
            Self::Ipv6(_) => AddressType::Ipv6,
        }
    }
}

/// Returns true when `ip` is not globally routable and is rejected by the
/// default server egress policy.
///
/// IPv4: loopback (`127/8`), unspecified (`0/8`), RFC 1918 private (`10/8`,
/// `172.16/12`, `192.168/16`), link-local/metadata (`169.254/16`), CGNAT
/// (`100.64/10`), IETF protocol assignments (`192.0.0/24`), TEST-NETs
/// (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`), deprecated 6to4 relay
/// (`192.88.99/24`), benchmarking (`198.18/15`), multicast (`224/4`), and
/// reserved/broadcast (`240/4`).
///
/// IPv6: unspecified, loopback, unique-local (`fc00::/7`), link-local
/// (`fe80::/10`), deprecated site-local (`fec0::/10`), multicast (`ff00::/8`),
/// discard (`100::/64`), local-use NAT64 (`64:ff9b:1::/48`), benchmarking
/// (`2001:2::/48`), ORCHID (`2001:10::/28`, `2001:20::/28`), and documentation
/// (`2001:db8::/32`, `3fff::/20`).
/// IPv4-mapped (`::ffff:a.b.c.d`) and IPv4-compatible forms are normalized to
/// IPv4 so a mapped non-global address cannot bypass the check.
pub fn is_private_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => is_private_egress_ipv4(ipv4),
        IpAddr::V6(ipv6) => {
            if ipv6.is_loopback() || ipv6.is_unspecified() {
                return true;
            }
            if let Some(ipv4) = ipv6.to_ipv4_mapped() {
                return is_private_egress_ipv4(ipv4);
            }
            let segments = ipv6.segments();
            if segments[..6] == [0u16; 6] {
                let embedded = Ipv4Addr::from(
                    ((u32::from(segments[6]) << 16) | u32::from(segments[7])).to_be_bytes(),
                );
                return is_private_egress_ipv4(embedded);
            }
            // Unique-local fc00::/7, link-local fe80::/10, deprecated site-local
            // fec0::/10, multicast ff00::/8, discard 100::/64, local-use
            // NAT64 64:ff9b:1::/48, benchmarking 2001:2::/48, ORCHID
            // 2001:10::/28 and 2001:20::/28, and documentation 2001:db8::/32
            // and 3fff::/20.
            (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] & 0xffc0) == 0xfec0
                || (segments[0] & 0xff00) == 0xff00
                || (segments[0] == 0x0100
                    && segments[1] == 0
                    && segments[2] == 0
                    && segments[3] == 0)
                || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001)
                || (segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0)
                || (segments[0] == 0x2001 && (segments[1] & 0xfff0) == 0x0010)
                || (segments[0] == 0x2001 && (segments[1] & 0xfff0) == 0x0020)
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
                || (segments[0] == 0x3fff && (segments[1] & 0xf000) == 0)
        }
    }
}

fn is_private_egress_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0 // 0.0.0.0/8 unspecified
        || a == 10 // 10.0.0.0/8 private
        || (a == 100 && (b & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local/metadata
        || (a == 172 && (b & 0xf0) == 16) // 172.16.0.0/12 private
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 TEST-NET-1
        || (a == 192 && b == 88 && c == 99) // 192.88.99.0/24 deprecated 6to4 relay
        || (a == 192 && b == 168) // 192.168.0.0/16 private
        || (a == 198 && (b & 0xfe) == 18) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 TEST-NET-3
        || a >= 224 // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved/broadcast
}

#[cfg(test)]
mod tests {
    use super::{Address, AddressError, NetLocation};
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_and_encodes_ipv4() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&443_u16.to_be_bytes());
        bytes.push(1);
        bytes.extend_from_slice(&[192, 0, 2, 1]);
        bytes.extend_from_slice(b"tail");

        let (location, rest) = NetLocation::parse_port_address(&bytes).unwrap();
        assert_eq!(
            location,
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
                port: 443,
            }
        );
        assert_eq!(rest, b"tail");

        let mut encoded = Vec::new();
        location.encode(&mut encoded).unwrap();
        assert_eq!(encoded, &bytes[..bytes.len() - 4]);
    }

    #[test]
    fn parses_and_encodes_ipv6() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&8443_u16.to_be_bytes());
        bytes.push(3);
        bytes.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());

        let (location, rest) = NetLocation::parse_port_address(&bytes).unwrap();
        assert!(rest.is_empty());
        assert_eq!(
            location,
            NetLocation {
                address: Address::Ipv6(Ipv6Addr::LOCALHOST),
                port: 8443,
            }
        );

        let mut encoded = Vec::new();
        location.encode(&mut encoded).unwrap();
        assert_eq!(encoded, bytes);
    }

    #[test]
    fn parses_and_encodes_domain() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&53_u16.to_be_bytes());
        bytes.push(2);
        bytes.push(11);
        bytes.extend_from_slice(b"example.com");

        let (location, rest) = NetLocation::parse_port_address(&bytes).unwrap();
        assert!(rest.is_empty());
        assert_eq!(
            location,
            NetLocation {
                address: Address::Domain("example.com".to_owned()),
                port: 53,
            }
        );

        let mut encoded = Vec::new();
        location.encode(&mut encoded).unwrap();
        assert_eq!(encoded, bytes);
    }

    #[test]
    fn rejects_oversized_domain_on_encode() {
        let address = Address::Domain("a".repeat(256));
        let mut encoded = Vec::new();
        assert_eq!(
            address.encode(&mut encoded),
            Err(AddressError::InvalidDomainLength(256))
        );
    }

    #[test]
    fn rejects_truncated_and_invalid_inputs() {
        assert_eq!(
            NetLocation::parse_port_address(&[0, 80]),
            Err(AddressError::Truncated)
        );
        assert_eq!(
            NetLocation::parse_port_address(&[0, 80, 4]),
            Err(AddressError::UnsupportedType(4))
        );
        assert_eq!(
            NetLocation::parse_port_address(&[0, 80, 1, 127, 0]),
            Err(AddressError::Truncated)
        );
        assert_eq!(
            NetLocation::parse_port_address(&[0, 80, 2, 0]),
            Err(AddressError::InvalidDomainLength(0))
        );
    }
}
