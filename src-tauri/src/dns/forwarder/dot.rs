use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::{Edns, Message};
use hickory_resolver::proto::rr::{Name, RecordType};
use hickory_resolver::TokioResolver;
use std::sync::{Arc, RwLock};

use super::doh::DoHEndpoint;

// ─── RESOLVERS POOL FOR DoT ───
static DOT_RESOLVER_CLOUDFLARE: RwLock<Option<TokioResolver>> = RwLock::new(None);
static DOT_RESOLVER_GOOGLE: RwLock<Option<TokioResolver>> = RwLock::new(None);

fn build_dot_resolver(endpoint: DoHEndpoint) -> Result<TokioResolver, String> {
    let (ips, name) = match endpoint {
        DoHEndpoint::Cloudflare => (
            [
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 1)),
            ],
            "cloudflare-dns.com",
        ),
        DoHEndpoint::Google => (
            [
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 4, 4)),
            ],
            "dns.google",
        ),
    };
    let nameservers = ips
        .into_iter()
        .map(|ip| NameServerConfig::tls(ip, Arc::<str>::from(name)))
        .collect();
    let config = ResolverConfig::from_parts(None, Vec::new(), nameservers);
    let mut opts = ResolverOpts::default();
    opts.cache_size = 0;
    opts.use_hosts_file = hickory_resolver::config::ResolveHosts::Never;
    opts.max_active_requests = 128;
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(opts)
        .build()
        .map_err(|error| error.to_string())
}

pub(crate) fn clear_dot_resolvers() {
    if let Ok(mut guard) = DOT_RESOLVER_CLOUDFLARE.write() {
        *guard = None;
    }
    if let Ok(mut guard) = DOT_RESOLVER_GOOGLE.write() {
        *guard = None;
    }
}

pub(super) fn get_or_create_dot_resolver(endpoint: DoHEndpoint) -> Option<TokioResolver> {
    let lock = match endpoint {
        DoHEndpoint::Cloudflare => &DOT_RESOLVER_CLOUDFLARE,
        DoHEndpoint::Google => &DOT_RESOLVER_GOOGLE,
    };

    if let Ok(guard) = lock.read() {
        if let Some(ref r) = *guard {
            return Some(r.clone());
        }
    }

    let resolver = build_dot_resolver(endpoint).ok()?;
    if let Ok(mut guard) = lock.write() {
        *guard = Some(resolver.clone());
    }
    Some(resolver)
}

pub(crate) async fn probe_dot_upstream(endpoint: DoHEndpoint, domain: &str) -> bool {
    let Some(resolver) = get_or_create_dot_resolver(endpoint) else {
        return false;
    };
    let fqdn = format!("{}.", domain.trim_end_matches('.'));
    let Ok(name) = Name::from_utf8(fqdn) else {
        return false;
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        resolver.lookup(name, RecordType::A),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .map(|response| response.answers().iter().next().is_some())
    .unwrap_or(false)
}

pub(super) fn attach_dot_edns_if_requested(request: &Message, response: &mut Message) {
    if let Some(req_edns) = request.edns.as_ref() {
        let mut resp_edns = Edns::new();
        resp_edns.set_max_payload(req_edns.max_payload().clamp(512, 1232));
        resp_edns.set_version(0);
        response.edns = Some(resp_edns);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::serialize::binary::{BinDecodable, BinEncodable};

    #[test]
    fn dot_response_preserves_edns_opt_record_when_requested() {
        let mut query = Message::query();
        query.metadata.id = 0x1234;
        let mut req_edns = Edns::new();
        req_edns.set_max_payload(4096);
        req_edns.set_version(0);
        query.edns = Some(req_edns);

        let mut response = Message::response(query.metadata.id, query.metadata.op_code);
        attach_dot_edns_if_requested(&query, &mut response);
        let wire = response.to_bytes().expect("serialize DoT response");
        let parsed = Message::from_bytes(&wire).expect("parse DoT response");
        let resp_edns = parsed.edns.expect("OPT/EDNS record should be preserved");
        assert_eq!(resp_edns.version(), 0);
        assert_eq!(resp_edns.max_payload(), 1232);

        let plain_query = Message::query();
        let mut plain_response =
            Message::response(plain_query.metadata.id, plain_query.metadata.op_code);
        attach_dot_edns_if_requested(&plain_query, &mut plain_response);
        let plain_wire = plain_response.to_bytes().expect("serialize plain response");
        let plain_parsed = Message::from_bytes(&plain_wire).expect("parse plain response");
        assert!(plain_parsed.edns.is_none());
    }
}
