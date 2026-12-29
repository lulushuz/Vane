#[cfg(test)]
mod tests {
    use crate::dns::doh::{DOH_CLOUDFLARE, DOH_GOOGLE};
    use crate::dns::forwarder::{build_blocked_response, build_truncated_response, DoHEndpoint};
    use crate::dns::{
        verify_dns_config, DnsConfigCandidate, DnsConfigRevision, DnsValidationError,
    };
    use hickory_resolver::proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{Name, RData, RecordType},
        serialize::binary::BinDecodable,
    };

    fn sample_query(id: u16, domain: &str, qtype: RecordType) -> (Message, Query) {
        let mut query = Query::new();
        query.set_name(Name::from_utf8(domain).unwrap());
        query.set_query_type(qtype);
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(query.clone());
        (msg, query)
    }

    #[test]
    fn j01_doh_endpoints_match_constants_and_bootstrap_addrs() {
        assert_eq!(DoHEndpoint::Cloudflare.url(), DOH_CLOUDFLARE);
        assert_eq!(DoHEndpoint::Cloudflare.hostname(), "cloudflare-dns.com");
        assert_eq!(DoHEndpoint::Cloudflare.bootstrap_socket_addrs().len(), 2);

        assert_eq!(DoHEndpoint::Google.url(), DOH_GOOGLE);
        assert_eq!(DoHEndpoint::Google.hostname(), "dns.google");
        assert_eq!(DoHEndpoint::Google.bootstrap_socket_addrs().len(), 2);
    }

    #[test]
    fn j02_verify_dns_config_rejects_doq_protocol() {
        let err = verify_dns_config(
            DnsConfigCandidate {
                enabled: true,
                protocol: "doq".into(),
                provider: Some("cloudflare".into()),
                adblock: false,
                cache_enabled: true,
                socks5: None,
                kill_switch: false,
                health_check_targets: vec!["example.com".into()],
            },
            DnsConfigRevision::new(1),
        )
        .unwrap_err();
        assert_eq!(err, DnsValidationError::UnsupportedProtocolDoQ);
    }

    #[test]
    fn j03_build_blocked_response_returns_zero_a_or_empty_aaaa() {
        let (a_msg, a_q) = sample_query(0x4141, "ads.example.com.", RecordType::A);
        let a_wire = build_blocked_response(&a_msg, &a_q);
        let a_resp = Message::from_bytes(&a_wire).unwrap();
        assert_eq!(a_resp.metadata.id, 0x4141);
        assert_eq!(a_resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(a_resp.queries.len(), 1);
        assert_eq!(a_resp.answers.len(), 1);
        assert!(matches!(
            a_resp.answers[0].data,
            RData::A(ip) if ip.0 == std::net::Ipv4Addr::UNSPECIFIED
        ));

        let (aaaa_msg, aaaa_q) = sample_query(0x4242, "ads.example.com.", RecordType::AAAA);
        let aaaa_wire = build_blocked_response(&aaaa_msg, &aaaa_q);
        let aaaa_resp = Message::from_bytes(&aaaa_wire).unwrap();
        assert_eq!(aaaa_resp.metadata.id, 0x4242);
        assert_eq!(aaaa_resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(aaaa_resp.queries.len(), 1);
        assert!(aaaa_resp.answers.is_empty());
    }

    #[test]
    fn j04_build_truncated_response_sets_tc_bit_and_preserves_question() {
        let (msg, _) = sample_query(0x55aa, "large.example.com.", RecordType::TXT);
        let wire = build_truncated_response(&msg).unwrap();
        let resp = Message::from_bytes(&wire).unwrap();
        assert_eq!(resp.metadata.id, 0x55aa);
        assert!(resp.metadata.truncation);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.queries.len(), 1);
        assert_eq!(resp.queries[0].query_type(), RecordType::TXT);
    }
}
