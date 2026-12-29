/*
   Local DNS Forwarder with AdBlock, Cache, and DoH/DoT Protocols
*/

mod adblock;
mod cache;
mod doh;
mod dot;
mod server;

pub use adblock::{initialize_adblock, parse_hosts_file, update_adblock_list};
pub use cache::{clear_dns_cache, init_dns_cache};
pub(crate) use doh::{
    build_bootstrap_doh_client, current_doh_client, current_health_check_targets,
    read_bounded_dns_response, BoundedResponseError,
};
pub use doh::{
    normalize_socks5_proxy, read_dns_settings, update_dns_settings_cache, DnsSettings, DoHEndpoint,
};
pub(crate) use dot::probe_dot_upstream;
#[cfg(test)]
pub(crate) use server::{build_blocked_response, build_truncated_response};
pub use server::{
    spawn_doh_forwarder, ForwarderBindError, ForwarderBindRetryPolicy, ForwarderHandle,
    DOH_FORWARDER_DEFAULT_PORT,
};
