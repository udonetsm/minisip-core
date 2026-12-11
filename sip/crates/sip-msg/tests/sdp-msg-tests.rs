//! RFC conformance tests: RFC 3261, RFC 3420, RFC 3515, RFC 6665.
//! Any deviation from the RFC is a failure.

use sip_msg::*;

fn parse(s: &str) -> Msg {
    Msg::parse(s.as_bytes()).expect("message must parse")
}

fn req(headers: &[&str]) -> Msg {
    let mut s = String::from("OPTIONS sip:carol@chicago.com SIP/2.0\r\n");
    for h in headers {
        s.push_str(h);
        s.push_str("\r\n");
    }
    s.push_str("\r\n");
    parse(&s)
}

// ---------------------------------------------------------------------------
// RFC 3261 section 7 / 24.2: basic parsing
// ---------------------------------------------------------------------------

#[test]
fn rfc3261_24_2_f1_invite() {
    let m = parse(
        "INVITE sip:bob@biloxi.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKnashds8\r\n\
         Max-Forwards: 70\r\n\
         To: Bob <sip:bob@biloxi.com>\r\n\
         From: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n\
         Call-ID: a84b4c76e66710\r\n\
         CSeq: 314159 INVITE\r\n\
         Contact: <sip:alice@pc33.atlanta.com>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Length: 5\r\n\
         \r\n\
         v=0\r\n",
    );
    assert!(!m.is_response());
    assert_eq!(m.method(), "INVITE");
    assert_eq!(m.get("call-id"), Some("a84b4c76e66710"));
    assert_eq!(m.cseq(), 314159);
    assert_eq!(m.cseq_method(), "INVITE");
    assert_eq!(m.get("max-forwards"), Some("70"));
    assert_eq!(m.get("content-type"), Some("application/sdp"));
    assert_eq!(m.all("via").len(), 1);
    assert_eq!(
        param(m.get("from").unwrap(), "tag").as_deref(),
        Some("1928301774")
    );
    assert_eq!(m.key(), "a84b4c76e66710|314159|INVITE");
    assert_eq!(m.body, "v=0\r\n");
}

#[test]
fn rfc3261_7_2_status_line() {
    let m = parse("SIP/2.0 404 Not Found\r\nCall-ID: x\r\nCSeq: 1 INVITE\r\n\r\n");
    assert!(m.is_response());
    assert_eq!(m.status(), 404);
    assert_eq!(m.reason(), "Not Found");
}

#[test]
fn rfc3261_7_1_version_case_insensitive_response() {
    let m = Msg::parse(b"sip/2.0 200 OK\r\nCall-ID: x\r\n\r\n")
        .expect("SIP-Version is case-insensitive");
    assert!(m.is_response());
    assert_eq!(m.status(), 200);
}

#[test]
fn rfc3261_7_1_version_case_insensitive_request() {
    let m = Msg::parse(b"INVITE sip:bob@biloxi.com sip/2.0\r\nCall-ID: x\r\n\r\n")
        .expect("SIP-Version is case-insensitive");
    assert_eq!(m.method(), "INVITE");
}

#[test]
fn rfc3261_7_5_leading_crlf_ignored() {
    let m = Msg::parse(b"\r\n\r\nOPTIONS sip:carol@chicago.com SIP/2.0\r\nCall-ID: x\r\n\r\n")
        .expect("CRLF before start-line must be ignored");
    assert_eq!(m.method(), "OPTIONS");
    assert_eq!(m.get("call-id"), Some("x"));
}

#[test]
fn rfc3261_7_3_1_whitespace_around_colon() {
    let m = req(&["Subject            :lunch", "Call-ID:abc"]);
    assert_eq!(m.get("subject"), Some("lunch"));
    assert_eq!(m.get("call-id"), Some("abc"));
}

#[test]
fn rfc3261_7_3_1_header_names_case_insensitive() {
    let m = req(&["CALL-ID: abc", "cSeq: 7 OPTIONS"]);
    assert_eq!(m.get("call-id"), Some("abc"));
    assert_eq!(m.cseq(), 7);
}

#[test]
fn rfc3261_7_3_1_folding() {
    let m = req(&[
        "Subject: I know you're there,",
        "               pick up the phone",
        "               and talk to me!",
    ]);
    assert_eq!(
        m.get("subject"),
        Some("I know you're there, pick up the phone and talk to me!")
    );
}

#[test]
fn rfc3261_7_3_1_route_rows_equivalent() {
    let a = req(&[
        "Route: <sip:alice@atlanta.com>",
        "Subject: Lunch",
        "Route: <sip:bob@biloxi.com>",
        "Route: <sip:carol@chicago.com>",
    ]);
    let b = req(&[
        "Route: <sip:alice@atlanta.com>, <sip:bob@biloxi.com>",
        "Route: <sip:carol@chicago.com>",
        "Subject: Lunch",
    ]);
    let want = vec![
        "<sip:alice@atlanta.com>".to_string(),
        "<sip:bob@biloxi.com>".to_string(),
        "<sip:carol@chicago.com>".to_string(),
    ];
    assert_eq!(a.all("route"), want.as_slice());
    assert_eq!(b.all("route"), want.as_slice());
}

#[test]
fn rfc3261_7_3_1_route_folded() {
    let c = req(&[
        "Subject: Lunch",
        "Route: <sip:alice@atlanta.com>, <sip:bob@biloxi.com>,",
        "       <sip:carol@chicago.com>",
    ]);
    let want = vec![
        "<sip:alice@atlanta.com>".to_string(),
        "<sip:bob@biloxi.com>".to_string(),
        "<sip:carol@chicago.com>".to_string(),
    ];
    assert_eq!(c.all("route"), want.as_slice());
}

#[test]
fn rfc3261_20_10_contact_comma_list() {
    let m = req(&[
        "Contact: \"Mr. Watson\" <sip:watson@worcester.bell-telephone.com>;q=0.7; expires=3600, \"Mr. Watson\" <mailto:watson@bell-telephone.com> ;q=0.1",
    ]);
    assert_eq!(m.all("contact").len(), 2);
}

#[test]
fn rfc3261_20_5_allow_comma_list() {
    let m = req(&["Allow: INVITE, ACK, OPTIONS, CANCEL, BYE"]);
    assert_eq!(m.all("allow").len(), 5);
}

#[test]
fn rfc3261_7_3_1_authorization_not_combined() {
    let m = req(&[
        "Authorization: Digest username=\"Alice\", realm=\"atlanta.com\", nonce=\"84a4\", response=\"7587\"",
        "Authorization: Digest username=\"Alice\", realm=\"biloxi.com\", nonce=\"aaaa\", response=\"bbbb\"",
    ]);
    let v = m.all("authorization");
    assert_eq!(v.len(), 2);
    assert!(v[0].contains("realm=\"atlanta.com\"") && v[0].contains("response=\"7587\""));
    assert!(v[1].contains("realm=\"biloxi.com\""));
}

#[test]
fn rfc3261_25_1_comma_in_quoted_display_name() {
    let m = req(&["Route: \"Smith, J\" <sip:p1.example.com;lr>, <sip:p2.domain.com;lr>"]);
    assert_eq!(m.all("route").len(), 2);
}

#[test]
fn rfc3261_25_1_quoted_pair_in_display_name() {
    let m = req(&[r#"Route: "A \"x, y" <sip:p1.example.com;lr>, <sip:p2.domain.com;lr>"#]);
    let v = m.all("route");
    assert_eq!(v.len(), 2);
    assert_eq!(v[0], r#""A \"x, y" <sip:p1.example.com;lr>"#);
    assert_eq!(v[1], "<sip:p2.domain.com;lr>");
}

#[test]
fn rfc3261_20_42_multiple_via_on_one_line() {
    let m = req(&[
        "Via: SIP/2.0/UDP a.example.com;branch=z9hG4bK1, SIP/2.0/UDP b.example.com;branch=z9hG4bK2",
    ]);
    assert_eq!(m.all("via").len(), 2);
    assert!(m.all("via")[1].contains("b.example.com"));
}

#[test]
fn rfc3261_20_16_cseq_lws() {
    let m = req(&["CSeq:   4711    INVITE"]);
    assert_eq!(m.cseq(), 4711);
    assert_eq!(m.cseq_method(), "INVITE");
}

#[test]
fn rfc3261_18_3_extra_bytes_after_content_length_discarded() {
    let m = parse(
        "MESSAGE sip:alice@atlanta.com SIP/2.0\r\n\
         Call-ID: x\r\n\
         Content-Length: 3\r\n\
         \r\n\
         abcEXTRA",
    );
    assert_eq!(m.body, "abc");
}

#[test]
fn rfc3515_4_1_notify_f3() {
    let m = parse(
        "NOTIFY sip:a@atlanta.example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP agentb.atlanta.example.com;branch=z9hG4bK9922ef992-25\r\n\
         To: <sip:a@atlanta.example.com>;tag=193402342\r\n\
         From: <sip:b@atlanta.example.com>;tag=4992881234\r\n\
         Call-ID: 898234234@agenta.atlanta.example.com\r\n\
         CSeq: 1993402 NOTIFY\r\n\
         Max-Forwards: 70\r\n\
         Event: refer\r\n\
         Subscription-State: active;expires=60\r\n\
         Contact: sip:b@atlanta.example.com\r\n\
         Content-Type: message/sipfrag;version=2.0\r\n\
         Content-Length: 20\r\n\
         \r\n\
         SIP/2.0 100 Trying\r\n",
    );
    assert_eq!(m.method(), "NOTIFY");
    assert_eq!(event_name(m.get("event").unwrap()), "refer");
    assert_eq!(
        param(m.get("subscription-state").unwrap(), "expires").as_deref(),
        Some("60")
    );
    assert_eq!(sipfrag_code(&m.body), 100);
    assert_eq!(sipfrag_reason(&m.body), "Trying");
}

// ---------------------------------------------------------------------------
// RFC 3261 section 7.3.3 / 20, RFC 3515 section 7, RFC 6665 section 7.3:
// compact header forms
// ---------------------------------------------------------------------------

fn compact(short: &str, long: &str, value: &str) {
    let line = format!("{}: {}", short, value);
    let m = req(&[line.as_str()]);
    assert_eq!(
        m.get(long),
        Some(value),
        "compact form '{}' must map to '{}'",
        short,
        long
    );
}

#[test]
fn compact_i_call_id() {
    compact(
        "i",
        "call-id",
        "f81d4fae-7dec-11d0-a765-00a0c91e6bf6@192.0.2.4",
    );
}
#[test]
fn compact_uppercase_i_call_id() {
    compact("I", "call-id", "abc");
}
#[test]
fn compact_f_from() {
    compact(
        "f",
        "from",
        "Anonymous <sip:c8oqz84zk7z@privacy.org>;tag=hyh8",
    );
}
#[test]
fn compact_t_to() {
    compact("t", "to", "sip:+12125551212@server.phone2net.com");
}
#[test]
fn compact_v_via() {
    compact("v", "via", "SIP/2.0/UDP a.example.com;branch=z9hG4bK1");
}
#[test]
fn compact_m_contact() {
    compact("m", "contact", "<sips:bob@192.0.2.4>;expires=60");
}
#[test]
fn compact_c_content_type() {
    compact("c", "content-type", "text/html; charset=ISO-8859-4");
}
#[test]
fn compact_l_content_length() {
    compact("l", "content-length", "0");
}
#[test]
fn compact_e_content_encoding() {
    compact("e", "content-encoding", "tar");
}
#[test]
fn compact_k_supported() {
    compact("k", "supported", "100rel");
}
#[test]
fn compact_s_subject() {
    compact("s", "subject", "Tech Support");
}
#[test]
fn compact_r_refer_to() {
    compact(
        "r",
        "refer-to",
        "<sip:carol@cleveland.example.org;method=SUBSCRIBE>",
    );
}
#[test]
fn compact_o_event() {
    compact("o", "event", "refer");
}
#[test]
fn compact_u_allow_events() {
    compact("u", "allow-events", "refer");
}

// ---------------------------------------------------------------------------
// header::param (RFC 3261 section 25.1, generic-param)
// ---------------------------------------------------------------------------

#[test]
fn param_tag_basic() {
    assert_eq!(
        param(
            "\"A. G. Bell\" <sip:agb@bell-telephone.com> ;tag=a48s",
            "tag"
        )
        .as_deref(),
        Some("a48s")
    );
    assert_eq!(
        param("sip:+12125551212@server.phone2net.com;tag=887s", "tag").as_deref(),
        Some("887s")
    );
}

#[test]
fn param_name_case_insensitive() {
    assert_eq!(param("<sip:a@b>;TAG=xyz", "tag").as_deref(), Some("xyz"));
}

#[test]
fn param_name_prefix_not_matched() {
    assert_eq!(param("<sip:a@b>;tagx=1;tag=2", "tag").as_deref(), Some("2"));
}

#[test]
fn param_via_received() {
    assert_eq!(
        param(
            "SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKnashds8;received=192.0.2.1",
            "received"
        )
        .as_deref(),
        Some("192.0.2.1")
    );
}

#[test]
fn param_missing() {
    assert_eq!(param("<sip:a@b>;tag=1", "branch"), None);
}

#[test]
fn param_lws_around_equal() {
    // EQUAL = SWS "=" SWS
    assert_eq!(
        param("<sip:a@b> ; tag = xyz", "tag").as_deref(),
        Some("xyz")
    );
}

#[test]
fn param_quoted_gen_value() {
    // gen-value = token / host / quoted-string
    assert_eq!(
        param("<sip:a@b>;foo=\"a b\"", "foo").as_deref(),
        Some("\"a b\"")
    );
}

#[test]
fn param_uri_param_is_not_header_param() {
    // RFC 3261 section 20: parameters inside <> are URI parameters.
    assert_eq!(
        param("<sip:a@b;tag=inner>;tag=outer", "tag").as_deref(),
        Some("outer")
    );
}

#[test]
fn param_not_taken_from_display_name() {
    assert_eq!(
        param("\"a;tag=evil\" <sip:x@y>;tag=good", "tag").as_deref(),
        Some("good")
    );
}

// ---------------------------------------------------------------------------
// header::uri / header::user (RFC 3261 sections 19.1.1, 20.10)
// ---------------------------------------------------------------------------

#[test]
fn uri_name_addr() {
    assert_eq!(
        uri("Anonymous <sip:c8oqz84zk7z@privacy.org>;tag=hyh8"),
        "sip:c8oqz84zk7z@privacy.org"
    );
}

#[test]
fn uri_name_addr_keeps_uri_params() {
    assert_eq!(
        uri("<sip:carol@chicago.com;transport=tcp>;tag=1"),
        "sip:carol@chicago.com;transport=tcp"
    );
}

#[test]
fn uri_addr_spec_header_params_stripped() {
    assert_eq!(
        uri("sip:+12125551212@server.phone2net.com;tag=887s"),
        "sip:+12125551212@server.phone2net.com"
    );
}

#[test]
fn uri_angle_in_quoted_display_name() {
    assert_eq!(uri("\"a<b\" <sip:x@y>"), "sip:x@y");
}

#[test]
fn user_basic() {
    assert_eq!(user("Bob <sip:bob@biloxi.com>"), "bob");
    assert_eq!(user("<sips:alice@atlanta.com>"), "alice");
    assert_eq!(
        user("sip:+12125551212@server.phone2net.com;tag=887s"),
        "+12125551212"
    );
}

#[test]
fn user_excludes_password() {
    // userinfo = user [":" password] "@"
    assert_eq!(
        user("<sip:alice:secretword@atlanta.com;transport=tcp>"),
        "alice"
    );
}

#[test]
fn user_absent_when_no_userinfo() {
    assert_eq!(user("<sip:atlanta.com>"), "");
}

// ---------------------------------------------------------------------------
// header::event_name (RFC 6665 section 8.2.1)
// ---------------------------------------------------------------------------

#[test]
fn event_name_strips_params() {
    assert_eq!(event_name("refer;id=93809824"), "refer");
    assert_eq!(event_name("presence.winfo ; id=1"), "presence.winfo");
}

#[test]
fn event_name_byte_exact() {
    // "Event: Foo; id=1234" does not match "Event: foo; id=1234".
    assert_eq!(event_name("Foo; id=1234"), "Foo");
}

// ---------------------------------------------------------------------------
// uri::split_host_port (RFC 3261 section 19.1.1, 19.1.2 table notes)
// ---------------------------------------------------------------------------

#[test]
fn split_basic() {
    assert_eq!(
        split_host_port("sip:alice@atlanta.com"),
        ("atlanta.com".to_string(), 5060)
    );
    assert_eq!(
        split_host_port("sip:alice@192.0.2.4:5070"),
        ("192.0.2.4".to_string(), 5070)
    );
    assert_eq!(
        split_host_port("SIP:bob@biloxi.com:5080"),
        ("biloxi.com".to_string(), 5080)
    );
}

#[test]
fn split_with_password_and_params() {
    assert_eq!(
        split_host_port("sip:alice:secretword@atlanta.com;transport=tcp"),
        ("atlanta.com".to_string(), 5060)
    );
    assert_eq!(
        split_host_port("sip:+1-212-555-1212:1234@gateway.com;user=phone"),
        ("gateway.com".to_string(), 5060)
    );
}

#[test]
fn split_no_userinfo() {
    assert_eq!(
        split_host_port("sip:atlanta.com;method=REGISTER?to=alice%40atlanta.com"),
        ("atlanta.com".to_string(), 5060)
    );
}

#[test]
fn split_ipv6() {
    assert_eq!(
        split_host_port("sip:[2001:db8::1]:5070"),
        ("2001:db8::1".to_string(), 5070)
    );
    assert_eq!(
        split_host_port("sip:bob@[2001:db8::1]"),
        ("2001:db8::1".to_string(), 5060)
    );
}

#[test]
fn split_headers_component() {
    assert_eq!(
        split_host_port("sip:alice@atlanta.com?subject=project%20x&priority=urgent"),
        ("atlanta.com".to_string(), 5060)
    );
}

#[test]
fn split_sips_default_port_5061() {
    assert_eq!(
        split_host_port("sips:alice@atlanta.com"),
        ("atlanta.com".to_string(), 5061)
    );
}

#[test]
fn split_sip_tls_default_port_5061() {
    assert_eq!(
        split_host_port("sip:alice@atlanta.com;transport=tls"),
        ("atlanta.com".to_string(), 5061)
    );
}

// ---------------------------------------------------------------------------
// uri::has_lr (RFC 3261 sections 16.12, 19.1.1, 25.1 lr-param)
// ---------------------------------------------------------------------------

#[test]
fn lr_present() {
    assert!(has_lr("<sip:p1.example.com;lr>"));
    assert!(has_lr("<SIP:P1.EXAMPLE.COM;LR>"));
    assert!(has_lr(
        "<sip:p1.example.com;transport=udp;lr;maddr=192.0.2.1>"
    ));
}

#[test]
fn lr_absent() {
    assert!(!has_lr("<sip:p3.middle.com>"));
    assert!(!has_lr("<sip:p1.example.com;lrx>"));
}

#[test]
fn lr_header_param_is_not_uri_param() {
    // rr-param outside <> is not the lr URI parameter.
    assert!(!has_lr("<sip:p1.example.com>;lr"));
}

#[test]
fn lr_in_user_part_is_not_uri_param() {
    assert!(!has_lr("<sip:x;lr@p1.example.com>"));
}

// ---------------------------------------------------------------------------
// via::via_key / via_key_from_data (RFC 3261 sections 17.1.3, 17.2.3,
// 18.1.1, 20.42)
// ---------------------------------------------------------------------------

#[test]
fn via_key_basic() {
    assert_eq!(
        via_key("SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKnashds8").as_deref(),
        Some("z9hg4bknashds8|pc33.atlanta.com:5060")
    );
    assert_eq!(
        via_key("SIP/2.0/UDP pc33.atlanta.com:5060;branch=z9hG4bKnashds8;received=192.0.2.1")
            .as_deref(),
        Some("z9hg4bknashds8|pc33.atlanta.com:5060")
    );
}

#[test]
fn via_key_ipv6() {
    assert_eq!(
        via_key("SIP/2.0/UDP [2001:db8::1];branch=z9hG4bK1").as_deref(),
        Some("z9hg4bk1|[2001:db8::1]:5060")
    );
    assert_eq!(
        via_key("SIP/2.0/UDP [2001:db8::1]:5070;branch=z9hG4bK1").as_deref(),
        Some("z9hg4bk1|[2001:db8::1]:5070")
    );
}

#[test]
fn via_key_missing_branch() {
    assert_eq!(
        via_key("SIP/2.0/UDP 192.0.2.1:5060;received=192.0.2.207"),
        None
    );
}

#[test]
fn via_key_lws_rfc3261_20_42_example() {
    assert_eq!(
        via_key("SIP / 2.0 / UDP first.example.com: 4000;ttl=16 ;maddr=224.2.0.1 ;branch=z9hG4bKa7c6a8dlze.1")
            .as_deref(),
        Some("z9hg4bka7c6a8dlze.1|first.example.com:4000")
    );
}

#[test]
fn via_key_tls_default_port_5061() {
    assert_eq!(
        via_key("SIP/2.0/TLS client.atlanta.com;branch=z9hG4bKx").as_deref(),
        Some("z9hg4bkx|client.atlanta.com:5061")
    );
}

#[test]
fn via_key_from_data_top_via() {
    let data = b"INVITE sip:bob@biloxi.com SIP/2.0\r\n\
Via: SIP/2.0/UDP bigbox3.site3.atlanta.com;branch=z9hG4bK77ef4c2312983.1\r\n\
Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKnashds8;received=192.0.2.1\r\n\
Call-ID: a84b4c76e66710\r\n\r\n";
    assert_eq!(
        via_key_from_data(data).as_deref(),
        Some("z9hg4bk77ef4c2312983.1|bigbox3.site3.atlanta.com:5060")
    );
}

#[test]
fn via_key_from_data_compact() {
    let data = b"SIP/2.0 200 OK\r\nv: SIP/2.0/UDP a.example.com:5070;branch=z9hG4bKq\r\n\r\n";
    assert_eq!(
        via_key_from_data(data).as_deref(),
        Some("z9hg4bkq|a.example.com:5070")
    );
}

#[test]
fn via_key_from_data_whitespace_before_colon() {
    // HCOLON = *( SP / HTAB ) ":" SWS
    let data = b"SIP/2.0 200 OK\r\nVia : SIP/2.0/UDP a.example.com;branch=z9hG4bKq\r\n\r\n";
    assert_eq!(
        via_key_from_data(data).as_deref(),
        Some("z9hg4bkq|a.example.com:5060")
    );
}

// ---------------------------------------------------------------------------
// sipfrag (RFC 3420, RFC 3515 section 2.4.5)
// ---------------------------------------------------------------------------

#[test]
fn sipfrag_rfc3515_minimal_bodies() {
    assert_eq!(sipfrag_code("SIP/2.0 100 Trying"), 100);
    assert_eq!(sipfrag_code("SIP/2.0 200 OK\r\n"), 200);
    assert_eq!(sipfrag_code("SIP/2.0 503 Service Unavailable"), 503);
    assert_eq!(sipfrag_code("SIP/2.0 603 Declined"), 603);
    assert_eq!(
        sipfrag_reason("SIP/2.0 503 Service Unavailable\r\n"),
        "Service Unavailable"
    );
    assert_eq!(sipfrag_reason("SIP/2.0 603 Declined"), "Declined");
}

#[test]
fn sipfrag_status_with_headers() {
    let b = "SIP/2.0 400 Bad Request\r\nWarning: 399 atlanta.com Your Event header field was malformed\r\n";
    assert_eq!(sipfrag_code(b), 400);
    assert_eq!(sipfrag_reason(b), "Bad Request");
}

#[test]
fn sipfrag_request_line_has_no_status() {
    assert_eq!(sipfrag_code("INVITE sip:alice@atlanta.com SIP/2.0"), 0);
    assert_eq!(sipfrag_reason("INVITE sip:alice@atlanta.com SIP/2.0"), "");
}

#[test]
fn sipfrag_without_start_line() {
    let b = "From: Alice <sip:alice@atlanta.com>\r\nTo: Bob <sip:bob@biloxi.com>\r\n";
    assert_eq!(sipfrag_code(b), 0);
    assert_eq!(sipfrag_reason(b), "");
    assert_eq!(
        sipfrag_reason("Content-Type: text/plain\r\nContent-Length: 11\r\n\r\nHi There!"),
        ""
    );
}

#[test]
fn sipfrag_invalid_status_lines() {
    assert_eq!(sipfrag_code("SIP/2.0"), 0);
    assert_eq!(sipfrag_code("404 Not Found"), 0);
}

#[test]
fn sipfrag_status_code_is_3digit() {
    assert_eq!(sipfrag_code("SIP/2.0 2000 OK"), 0);
    assert_eq!(sipfrag_code("SIP/2.0 +20 OK"), 0);
    assert_eq!(sipfrag_code("SIP/2.0 -50 OK"), 0);
}

#[test]
fn sipfrag_version_case_insensitive() {
    assert_eq!(sipfrag_code("sip/2.0 200 OK"), 200);
}

// ---------------------------------------------------------------------------
// build_message (RFC 3261 sections 7, 20.14)
// ---------------------------------------------------------------------------

#[test]
fn build_empty_body() {
    let s = build_message("SIP/2.0 200 OK", "", &["Call-ID: x".to_string()]);
    assert_eq!(
        s,
        "SIP/2.0 200 OK\r\nCall-ID: x\r\nContent-Length: 0\r\n\r\n"
    );
}

#[test]
fn build_content_length_in_octets() {
    let s = build_message("MESSAGE sip:a@b SIP/2.0", "привет", &[]);
    assert!(s.contains("\r\nContent-Length: 12\r\n\r\nпривет"));
}

#[test]
fn build_roundtrip() {
    let s = build_message(
        "MESSAGE sip:alice@atlanta.com SIP/2.0",
        "Hi There!",
        &[
            "Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKnashds8".to_string(),
            "Call-ID: abc".to_string(),
            "CSeq: 1 MESSAGE".to_string(),
            "Content-Type: text/plain".to_string(),
        ],
    );
    let m = parse(&s);
    assert_eq!(m.method(), "MESSAGE");
    assert_eq!(m.body, "Hi There!");
    assert_eq!(m.get("content-length"), Some("9"));
    assert_eq!(m.key(), "abc|1|MESSAGE");
}

#[test]
fn via_key_from_data_ignores_via_in_body() {
    let data = b"INVITE sip:bob@biloxi.com SIP/2.0\r\n\
                 Call-ID: 12345@atlanta.com\r\n\
                 \r\n\
                 Via: SIP/2.0/UDP fake.example.com;branch=z9hG4bKfake\r\n";
    assert_eq!(via_key_from_data(data), None);
}
