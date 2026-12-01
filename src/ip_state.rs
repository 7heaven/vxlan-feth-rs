//! Interpret `IPConfiguration` summaries without treating a missing lease as a
//! missing service. Keep DHCP deadlines independent of gateway probing.
use std::{
    collections::BTreeMap,
    io,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

#[derive(Debug, Default)]
struct Node {
    key: String,
    values: BTreeMap<String, String>,
    children: Vec<Self>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Missing,
    Inactive,
    Waiting,
    Ready,
}

impl ServiceState {
    pub fn needs_repair(self) -> bool {
        matches!(self, Self::Missing | Self::Inactive)
    }
}

pub struct Summary(Node);

impl Summary {
    /// getsummary uses `CFShow`'s nested dictionary/array text, not a plist.
    /// Reject truncated/unknown output rather than resetting healthy services.
    pub fn parse(text: &str) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid IPConfiguration summary",
            )
        };
        let mut stack: Vec<Node> = Vec::new();
        let mut root = None;
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            if line.ends_with('{') {
                if stack.is_empty() && (root.is_some() || line != "<dictionary> {") {
                    return Err(invalid());
                }
                let key = line.split_once(" : ").map_or("", |(key, _)| key);
                stack.push(Node {
                    key: key.to_ascii_lowercase(),
                    ..Node::default()
                });
            } else if line == "}" {
                let node = stack.pop().ok_or_else(invalid)?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else {
                    root = Some(node);
                }
            } else {
                let (key, value) = line.split_once(" : ").ok_or_else(invalid)?;
                stack
                    .last_mut()
                    .ok_or_else(invalid)?
                    .values
                    .insert(key.to_ascii_lowercase(), value.to_ascii_lowercase());
            }
        }
        if !stack.is_empty() {
            return Err(invalid());
        }
        Ok(Self(root.ok_or_else(invalid)?))
    }

    pub fn service(&self, family: &str, method: &str) -> ServiceState {
        let Some(service) = self
            .0
            .children
            .iter()
            .find(|node| node.key == family)
            .and_then(|array| {
                array.children.iter().find(|node| {
                    node.values
                        .get("configmethod")
                        .is_some_and(|value| value == method)
                })
            })
        else {
            return ServiceState::Missing;
        };
        // These are current failures, unlike "no server" (a valid DHCP wait).
        let disabled = service
            .values
            .get("lastfailurestatus")
            .is_some_and(|value| {
                matches!(
                    value.as_str(),
                    "media inactive" | "resource unavailable" | "interface disabled"
                )
            });
        let protocol = service.children.iter().find(|node| {
            if family == "ipv4" {
                node.key == "dhcp"
            } else {
                matches!(node.key.as_str(), "rtadv" | "routeradvertisement")
            }
        });
        let state = protocol
            .and_then(|node| node.values.get("state"))
            .or_else(|| service.values.get("state"));
        if state.is_some_and(|value| matches!(value.as_str(), "inactive" | "stopped" | "disabled"))
            || (disabled
                && service
                    .values
                    .get("ispublished")
                    .is_none_or(|value| value != "true"))
        {
            return ServiceState::Inactive;
        }
        let address = service
            .children
            .iter()
            .filter(|node| node.key == "addresses")
            .flat_map(|node| node.values.values())
            .any(|value| {
                value.parse::<Ipv4Addr>().is_ok_and(|ip| {
                    !ip.is_unspecified()
                        && !ip.is_link_local()
                        && !ip.is_loopback()
                        && !ip.is_multicast()
                })
            });
        if family == "ipv4" && address {
            ServiceState::Ready
        } else {
            ServiceState::Waiting
        }
    }
}

#[derive(Default)]
pub struct DhcpWait {
    deadline: Option<Instant>,
    retries: u32,
}

impl DhcpWait {
    pub fn configured(&mut self, now: Instant, timeout: u64, maximum: u64) {
        let seconds = timeout
            .saturating_mul(1_u64 << self.retries.min(63))
            .min(maximum);
        self.deadline = Some(now + Duration::from_secs(seconds));
    }
    pub fn observe(
        &mut self,
        now: Instant,
        state: ServiceState,
        timeout: u64,
        maximum: u64,
    ) -> bool {
        if state == ServiceState::Ready {
            self.deadline = None;
            self.retries = 0;
            return false;
        }
        if self.deadline.is_none() {
            self.configured(now, timeout, maximum);
        }
        self.deadline.is_some_and(|deadline| now >= deadline)
    }
    pub fn retry(&mut self) {
        self.retries = self.retries.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(state: &str, address: &str) -> Summary {
        Summary::parse(&format!("<dictionary> {{\n IPv4 : <array> {{\n 0 : <dictionary> {{\n ConfigMethod : DHCP\n DHCP : <dictionary> {{\n State : {state}\n }}\n Addresses : <array> {{\n 0 : {address}\n }}\n }}\n }}\n IPv6 : <array> {{\n 0 : <dictionary> {{\n ConfigMethod : Automatic\n LastFailureStatus : resource unavailable\n IsPublished : FALSE\n }}\n }}\n}}" )).unwrap()
    }

    #[test]
    fn separates_missing_disabled_waiting_and_ready_services() {
        assert_eq!(
            summary("BOUND", "192.0.2.2").service("ipv4", "dhcp"),
            ServiceState::Ready
        );
        assert_eq!(
            summary("INIT", "0.0.0.0").service("ipv4", "dhcp"),
            ServiceState::Waiting
        );
        assert_eq!(
            summary("INACTIVE", "192.0.2.2").service("ipv4", "dhcp"),
            ServiceState::Inactive
        );
        assert_eq!(
            summary("BOUND", "192.0.2.2").service("ipv6", "automatic"),
            ServiceState::Inactive
        );
        assert_eq!(
            summary("BOUND", "192.0.2.2").service("ipv6", "dhcp"),
            ServiceState::Missing
        );
        assert!(Summary::parse("").is_err());
        assert!(Summary::parse("<dictionary> {\nIPv4 : <array> {").is_err());
    }

    #[test]
    fn link_local_is_not_a_dhcp_lease() {
        assert_eq!(
            summary("INIT", "169.254.1.2").service("ipv4", "dhcp"),
            ServiceState::Waiting
        );
    }

    #[test]
    fn waiting_for_ra_and_unpublished_dhcp_do_not_imply_service_loss() {
        let source = "<dictionary> {\nIPv4 : <array> {\n0 : <dictionary> {\nConfigMethod : DHCP\nLastFailureStatus : no server\nIsPublished : FALSE\n}\n}\nIPv6 : <array> {\n0 : <dictionary> {\nConfigMethod : Automatic\nIsPublished : FALSE\n}\n}\n}";
        let parsed = Summary::parse(source).unwrap();
        assert_eq!(parsed.service("ipv4", "dhcp"), ServiceState::Waiting);
        assert_eq!(parsed.service("ipv6", "automatic"), ServiceState::Waiting);
        assert_eq!(parsed.service("ipv4", "automatic"), ServiceState::Missing);
    }

    #[test]
    fn lease_loss_starts_a_new_deadline_and_late_poll_still_expires() {
        let now = Instant::now();
        let mut wait = DhcpWait::default();
        assert!(!wait.observe(now, ServiceState::Ready, 10, 30));
        assert!(!wait.observe(
            now + Duration::from_secs(100),
            ServiceState::Waiting,
            10,
            30
        ));
        assert!(wait.observe(
            now + Duration::from_secs(150),
            ServiceState::Waiting,
            10,
            30
        ));
    }

    #[test]
    fn first_lease_timeout_backoff_and_success_reset() {
        let now = Instant::now();
        let mut wait = DhcpWait::default();
        wait.configured(now, 10, 30);
        assert!(!wait.observe(now + Duration::from_secs(9), ServiceState::Waiting, 10, 30));
        assert!(wait.observe(now + Duration::from_secs(10), ServiceState::Waiting, 10, 30));
        wait.retry();
        wait.configured(now, 10, 30);
        assert!(!wait.observe(now + Duration::from_secs(19), ServiceState::Waiting, 10, 30));
        assert!(wait.observe(now + Duration::from_secs(20), ServiceState::Waiting, 10, 30));
        wait.retry();
        wait.configured(now, 10, 30);
        assert_eq!(wait.deadline, Some(now + Duration::from_secs(30)));
        assert!(!wait.observe(now, ServiceState::Ready, 10, 30));
        assert!(!wait.observe(now, ServiceState::Waiting, 10, 30));
        assert_eq!(wait.deadline, Some(now + Duration::from_secs(10)));
    }
}
