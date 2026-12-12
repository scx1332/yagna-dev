//! VPN networks whose frames come from this node's own TCP/IP stack.
//!
//! The requestor's `Vpn` actor (core/vpn) runs a smoltcp stack that ignores
//! ICMP errors, so path MTU discovery cannot work for its frames. The `p2p`
//! backend, which sends VPN frames as QUIC datagrams when they fit, must then
//! never drop one of them with an ICMP "fragmentation needed": a frame that
//! is too big goes on the reliable stream instead. Frames of other networks
//! (those of ExeUnits, whose VMs run a full IP stack) may get the ICMP.
//!
//! Raw sockets of the requestor send on the same network as its stack, so
//! their frames are treated the same way.

use std::collections::BTreeMap;
use std::sync::Mutex;

/// Network ID -> number of live [`LocalStack`] marks.
static LOCAL_STACKS: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

/// Keeps a VPN network marked as one of this node's own stack until dropped.
#[must_use = "the mark goes away when this is dropped"]
pub struct LocalStack {
    net_id: String,
}

/// Marks the VPN network `net_id` as served by this node's own TCP/IP stack
/// (see the module docs), as long as the returned value lives.
pub fn local_stack(net_id: &str) -> LocalStack {
    let mut stacks = LOCAL_STACKS.lock().unwrap_or_else(|e| e.into_inner());
    *stacks.entry(net_id.to_string()).or_default() += 1;
    LocalStack {
        net_id: net_id.to_string(),
    }
}

impl Drop for LocalStack {
    fn drop(&mut self) {
        let mut stacks = LOCAL_STACKS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = stacks.get_mut(&self.net_id) {
            *n -= 1;
            if *n == 0 {
                stacks.remove(&self.net_id);
            }
        }
    }
}

/// Whether frames of the VPN network `net_id` come from this node's own
/// stack, which cannot use ICMP errors.
#[cfg_attr(not(feature = "p2p-net"), allow(dead_code))]
pub(crate) fn is_local_stack(net_id: &str) -> bool {
    LOCAL_STACKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(net_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_live_as_long_as_the_guard() {
        let net = "vpn-test-local-stack-marks";
        assert!(!is_local_stack(net));
        let a = local_stack(net);
        let b = local_stack(net);
        assert!(is_local_stack(net));
        assert!(!is_local_stack("vpn-test-local-stack-other"));
        drop(a);
        assert!(is_local_stack(net));
        drop(b);
        assert!(!is_local_stack(net));
    }
}
