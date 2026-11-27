//! Sequential IP allocation inside the configured prefixes.
//! Defaults: `100.64.0.0/10` (v4) and `fd7a:115c:a1e0::/48` (v6),
//! matching upstream headscale. Network/broadcast addresses are skipped.
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone)]
pub struct IpAllocator {
    pub v4: Ipv4Net,
    pub v6: Ipv6Net,
    allocated_v4: HashSet<Ipv4Addr>,
    allocated_v6: HashSet<Ipv6Addr>,
    free_v4: Vec<Ipv4Addr>,
    free_v6: Vec<Ipv6Addr>,
    next_v4: u32,
    next_v6: u128,
}

impl IpAllocator {
    pub fn new(prefixes: &[IpNet]) -> anyhow::Result<Self> {
        let mut v4 = "100.64.0.0/10".parse::<Ipv4Net>()?;
        let mut v6 = "fd7a:115c:a1e0::/48".parse::<Ipv6Net>()?;
        for p in prefixes {
            match p {
                IpNet::V4(n) => v4 = *n,
                IpNet::V6(n) => v6 = *n,
            }
        }
        Ok(Self {
            v4,
            v6,
            allocated_v4: HashSet::new(),
            allocated_v6: HashSet::new(),
            free_v4: Vec::new(),
            free_v6: Vec::new(),
            next_v4: u32::from(v4.network()) + 1,
            next_v6: u128::from(v6.network()) + 1,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => self.v4.contains(&a),
            IpAddr::V6(a) => self.v6.contains(&a),
        }
    }

    pub fn is_allocated(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => self.allocated_v4.contains(&a),
            IpAddr::V6(a) => self.allocated_v6.contains(&a),
        }
    }

    /// Mark an address as taken (e.g. loaded from the DB at startup).
    pub fn mark_allocated(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(a) => {
                self.allocated_v4.insert(a);
            }
            IpAddr::V6(a) => {
                self.allocated_v6.insert(a);
            }
        }
    }

    /// Allocate the next free v4+v6 pair. Returns (v4, v6).
    pub fn allocate(&mut self) -> anyhow::Result<(Ipv4Addr, Ipv6Addr)> {
        let v4 = self.next_v4()?;
        let v6 = self.next_v6()?;
        self.allocated_v4.insert(v4);
        self.allocated_v6.insert(v6);
        Ok((v4, v6))
    }

    pub fn next_v4(&mut self) -> anyhow::Result<Ipv4Addr> {
        if let Some(ip) = self.free_v4.pop() {
            self.allocated_v4.insert(ip);
            return Ok(ip);
        }
        let broadcast = u32::from(self.v4.broadcast());
        while self.next_v4 < broadcast {
            let cand = Ipv4Addr::from(self.next_v4);
            self.next_v4 += 1;
            if !self.allocated_v4.contains(&cand) {
                self.allocated_v4.insert(cand);
                return Ok(cand);
            }
        }
        anyhow::bail!("no free IPv4 addresses in {}", self.v4)
    }

    pub fn next_v6(&mut self) -> anyhow::Result<Ipv6Addr> {
        if let Some(ip) = self.free_v6.pop() {
            self.allocated_v6.insert(ip);
            return Ok(ip);
        }
        let end = u128::from(self.v6.broadcast());
        while self.next_v6 < end {
            let cand = Ipv6Addr::from(self.next_v6);
            self.next_v6 += 1;
            if !self.allocated_v6.contains(&cand) {
                self.allocated_v6.insert(cand);
                return Ok(cand);
            }
        }
        anyhow::bail!("no free IPv6 addresses in {}", self.v6)
    }

    pub fn free(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(a) => {
                if self.allocated_v4.remove(&a) {
                    self.free_v4.push(a);
                }
            }
            IpAddr::V6(a) => {
                if self.allocated_v6.remove(&a) {
                    self.free_v6.push(a);
                }
            }
        }
    }

    pub fn allocated_count(&self) -> usize {
        self.allocated_v4.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::str::FromStr;

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse().unwrap())
    }
    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse().unwrap())
    }

    #[test]
    fn new_defaults_contain_cgnat_and_ula() {
        let a = IpAllocator::new(&[]).unwrap();
        assert!(a.contains(v4("100.64.0.1")));
        assert!(a.contains(v4("100.127.255.255")));
        assert!(!a.contains(v4("10.0.0.1")));
        assert!(a.contains(v6("fd7a:115c:a1e0::1")));
        assert!(!a.contains(v6("fd00::1")));
    }

    #[test]
    fn custom_prefixes_override_defaults() {
        let prefixes = vec![
            IpNet::from_str("10.0.0.0/24").unwrap(),
            IpNet::from_str("fd00::/120").unwrap(),
        ];
        let a = IpAllocator::new(&prefixes).unwrap();
        assert!(a.contains(v4("10.0.0.5")));
        assert!(!a.contains(v4("100.64.0.1")));
        assert!(a.contains(v6("fd00::5")));
    }

    #[test]
    fn sequential_allocation_starts_after_network() {
        let mut a = IpAllocator::new(&[]).unwrap();
        let (v4a, v6a) = a.allocate().unwrap();
        assert_eq!(v4a.to_string(), "100.64.0.1");
        assert_eq!(v6a.to_string(), "fd7a:115c:a1e0::1");
        let (v4b, v6b) = a.allocate().unwrap();
        assert_eq!(v4b.to_string(), "100.64.0.2");
        assert_eq!(v6b.to_string(), "fd7a:115c:a1e0::2");
        assert_eq!(a.allocated_count(), 2);
    }

    #[test]
    fn is_allocated_and_contains() {
        let mut a = IpAllocator::new(&[]).unwrap();
        let (ip4, ip6) = a.allocate().unwrap();
        assert!(a.is_allocated(IpAddr::V4(ip4)));
        assert!(a.is_allocated(IpAddr::V6(ip6)));
        assert!(!a.is_allocated(v4("100.64.0.99")));
        assert!(!a.is_allocated(v6("fd7a:115c:a1e0::99")));
    }

    #[test]
    fn mark_allocated_is_skipped_by_allocator() {
        let mut a = IpAllocator::new(&[]).unwrap();
        a.mark_allocated(v4("100.64.0.1"));
        a.mark_allocated(v4("100.64.0.2"));
        a.mark_allocated(v4("100.64.0.3"));
        let (first, _) = a.allocate().unwrap();
        assert_eq!(first.to_string(), "100.64.0.4");
        assert!(a.is_allocated(v4("100.64.0.1")));
    }

    #[test]
    fn mark_allocated_v6_is_skipped() {
        let mut a = IpAllocator::new(&[]).unwrap();
        a.mark_allocated(v6("fd7a:115c:a1e0::1"));
        let (_, first6) = a.allocate().unwrap();
        assert_eq!(first6.to_string(), "fd7a:115c:a1e0::2");
    }

    #[test]
    fn free_list_reuse_v4() {
        let mut a = IpAllocator::new(&[]).unwrap();
        let (one, _) = a.allocate().unwrap();
        let (two, _) = a.allocate().unwrap();
        assert_eq!(one.to_string(), "100.64.0.1");
        a.free(IpAddr::V4(one));
        assert!(!a.is_allocated(IpAddr::V4(one)));
        assert_eq!(a.next_v4().unwrap(), one);
        // `two` is still allocated, so the next fresh address is .3.
        assert_eq!(a.next_v4().unwrap().to_string(), "100.64.0.3");
        assert_eq!(two.to_string(), "100.64.0.2");
    }

    #[test]
    fn free_list_reuse_v6() {
        let mut a = IpAllocator::new(&[]).unwrap();
        let (_, one) = a.allocate().unwrap();
        a.free(IpAddr::V6(one));
        assert_eq!(a.next_v6().unwrap(), one);
    }

    #[test]
    fn free_unallocated_is_noop() {
        let mut a = IpAllocator::new(&[]).unwrap();
        a.free(v4("100.64.0.50"));
        // Nothing was freed, so the free list is empty and allocation
        // starts at the beginning.
        assert_eq!(a.next_v4().unwrap().to_string(), "100.64.0.1");
    }

    #[test]
    fn exhaustion_small_v4_prefix() {
        let prefixes = vec![IpNet::from_str("10.0.0.0/30").unwrap()];
        let mut a = IpAllocator::new(&prefixes).unwrap();
        assert_eq!(a.next_v4().unwrap().to_string(), "10.0.0.1");
        assert_eq!(a.next_v4().unwrap().to_string(), "10.0.0.2");
        assert!(a.next_v4().is_err());
    }

    #[test]
    fn exhaustion_small_v6_prefix() {
        let prefixes = vec![IpNet::from_str("fd00::/126").unwrap()];
        let mut a = IpAllocator::new(&prefixes).unwrap();
        assert_eq!(a.next_v6().unwrap().to_string(), "fd00::1");
        assert_eq!(a.next_v6().unwrap().to_string(), "fd00::2");
        assert!(a.next_v6().is_err());
    }

    #[test]
    fn allocate_skips_network_and_broadcast() {
        let prefixes = vec![
            IpNet::from_str("10.0.0.0/30").unwrap(),
            IpNet::from_str("fd00::/126").unwrap(),
        ];
        let mut a = IpAllocator::new(&prefixes).unwrap();
        let (v4a, v6a) = a.allocate().unwrap();
        assert_eq!(v4a.to_string(), "10.0.0.1");
        assert_eq!(v6a.to_string(), "fd00::1");
        let (v4b, v6b) = a.allocate().unwrap();
        assert_eq!(v4b.to_string(), "10.0.0.2");
        assert_eq!(v6b.to_string(), "fd00::2");
        assert!(a.allocate().is_err());
    }

    #[test]
    fn allocate_many_are_unique() {
        let mut a = IpAllocator::new(&[]).unwrap();
        let mut seen_v4 = std::collections::HashSet::new();
        let mut seen_v6 = std::collections::HashSet::new();
        for _ in 0..100 {
            let (v4a, v6a) = a.allocate().unwrap();
            assert!(seen_v4.insert(v4a));
            assert!(seen_v6.insert(v6a));
        }
        assert_eq!(a.allocated_count(), 100);
    }
}
