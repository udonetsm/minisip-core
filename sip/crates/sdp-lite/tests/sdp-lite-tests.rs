//! Integration tests for `sdp_lite` written strictly against the RFC text.
//!
//! * RFC 4566 — SDP: Session Description Protocol
//! * RFC 3551 — RTP Profile for Audio and Video Conferences (RTP/AVP)
//! * RFC 3264 — An Offer/Answer Model with SDP
//! * RFC 3555 — MIME Type Registration of RTP Payload Types
//! * RFC 2045 — MIME Part One
//!
//! No `#[ignore]`. No lenient checks like "if the line is present, verify
//! it" — every test asserts the RFC-mandated outcome. If `sdp_lite`
//! deviates from the RFC in either direction (too strict OR too lenient),
//! the corresponding test fails.

use sdp_lite::{make, parse, Codec};

// Minimal valid SDP (§5 of RFC 4566: v=, o=, s=, c=, t=, m=) with a
// session-level c= so that a media description may omit its own c=.
fn sdp(media: &str) -> String {
    format!(
        "v=0\r\n\
         o=- 1 1 IN IP4 192.0.2.1\r\n\
         s=-\r\n\
         c=IN IP4 192.0.2.1\r\n\
         t=0 0\r\n\
         {}",
        media
    )
}

// =====================================================================
// RFC 3551 — RTP Profile for Audio and Video Conferences
// =====================================================================

/// RFC 3551 §6, Table 4: static payload type 0 is PCMU, 8000 Hz, 1 ch.
#[test]
fn rfc3551_6_table4_parse_pt0_is_pcmu() {
    let ep = parse(&sdp("m=audio 5004 RTP/AVP 0\r\n"))
        .expect("PT 0 is statically PCMU (RFC 3551 Table 4)");
    assert_eq!(ep.payload_type, 0u8);
    assert_eq!(ep.codec, Codec::Pcmu);
    assert_eq!(ep.port, 5004u16);
    assert_eq!(ep.ip, "192.0.2.1");
}

/// RFC 3551 §6, Table 4: static payload type 8 is PCMA, 8000 Hz, 1 ch.
#[test]
fn rfc3551_6_table4_parse_pt8_is_pcma() {
    let ep = parse(&sdp("m=audio 5004 RTP/AVP 8\r\n"))
        .expect("PT 8 is statically PCMA (RFC 3551 Table 4)");
    assert_eq!(ep.payload_type, 8u8);
    assert_eq!(ep.codec, Codec::Pcma);
}

/// RFC 3551 §6, Table 4: PT 3 is GSM — not G.711. A stream offering only
/// PT 3 cannot be used as a G.711 stream.
#[test]
fn rfc3551_6_table4_parse_pt3_gsm_rejected() {
    assert!(
        parse(&sdp("m=audio 5004 RTP/AVP 3\r\n")).is_none(),
        "PT 3 is GSM, not G.711 (RFC 3551 Table 4)"
    );
}

/// RFC 3551 §6, Table 4: PT 9 is G722 — not G.711.
#[test]
fn rfc3551_6_table4_parse_pt9_g722_rejected() {
    assert!(
        parse(&sdp("m=audio 5004 RTP/AVP 9\r\n")).is_none(),
        "PT 9 is G722, not G.711 (RFC 3551 Table 4)"
    );
}

/// RFC 3551 §6, Table 4: PT 13 is Comfort Noise — not G.711.
#[test]
fn rfc3551_6_table4_parse_pt13_cn_rejected() {
    assert!(
        parse(&sdp("m=audio 5004 RTP/AVP 13\r\n")).is_none(),
        "PT 13 is CN, not G.711 (RFC 3551 Table 4)"
    );
}

/// RFC 3551 §3: static payload types are default bindings and MAY be
/// rebound via a=rtpmap. A rebind of PT 0 to PCMA must be honoured.
#[test]
fn rfc3551_3_parse_rtpmap_rebinds_static_pt() {
    let ep = parse(&sdp("m=audio 5004 RTP/AVP 0\r\n\
         a=rtpmap:0 PCMA/8000\r\n"))
    .expect("static PT may be rebound via rtpmap (RFC 3551 §3)");
    assert_eq!(ep.payload_type, 0u8);
    assert_eq!(ep.codec, Codec::Pcma);
}

/// RFC 3551 §3: payload types 96..=127 are reserved for dynamic assignment
/// and must be bound via a=rtpmap.
#[test]
fn rfc3551_3_parse_dynamic_pt_96_pcmu() {
    let ep = parse(&sdp("m=audio 5004 RTP/AVP 96\r\n\
         a=rtpmap:96 PCMU/8000\r\n"))
    .expect("dynamic PT 96 bound to PCMU (RFC 3551 §3)");
    assert_eq!(ep.payload_type, 96u8);
    assert_eq!(ep.codec, Codec::Pcmu);
}

/// RFC 3551 §4.5.2 / §6: G722 is not G.711 and must not be selected as the
/// endpoint codec even at RTP clock 8000 Hz.
#[test]
fn rfc3551_6_parse_rtpmap_g722_not_g711() {
    assert!(
        parse(&sdp("m=audio 5004 RTP/AVP 96\r\n\
             a=rtpmap:96 G722/8000\r\n",))
        .is_none(),
        "G722 is not G.711 (RFC 3551 §4.5.2 / Table 4)"
    );
}

/// RFC 3551 §4.5.14: PCMA and PCMU are defined at 8000 samples/s; an
/// a=rtpmap with a different clock rate does not describe G.711.
#[test]
fn rfc3551_4_5_14_parse_rtpmap_wrong_clock_rejected() {
    assert!(
        parse(&sdp("m=audio 5004 RTP/AVP 96\r\n\
             a=rtpmap:96 PCMU/16000\r\n",))
        .is_none(),
        "PCMU at a non-8000 Hz clock is not G.711 (RFC 3551 §4.5.14)"
    );
}

/// RFC 3551 §6, Table 4: PCMA and PCMU are single-channel; an a=rtpmap
/// requesting 2 channels does not describe G.711.
#[test]
fn rfc3551_6_table4_parse_rtpmap_stereo_rejected() {
    assert!(
        parse(&sdp("m=audio 5004 RTP/AVP 96\r\n\
             a=rtpmap:96 PCMU/8000/2\r\n",))
        .is_none(),
        "G.711 is mono (RFC 3551 Table 4)"
    );
}

/// RFC 3551 §3: "Dynamic payload types SHOULD NOT be used without a
/// well-defined mechanism to indicate the mapping." When `make` offers a
/// dynamic PT (96..=127), the binding MUST be emitted as a=rtpmap.
#[test]
fn rfc3551_3_make_dynamic_pt_96_has_rtpmap() {
    let offer = make(1, "192.0.2.1", 5004, &[96]);
    assert!(
        offer.contains("m=audio 5004 RTP/AVP 96\r\n"),
        "m= must list PT 96 (RFC 4566 §5.14)"
    );
    assert!(
        offer.contains("a=rtpmap:96 "),
        "dynamic PT 96 MUST carry a=rtpmap (RFC 3551 §3)"
    );
}

/// RFC 3551 §6: the PT field of the RTP header is 7 bits, so payload type
/// values are in 0..=127. `make` MUST NOT emit a payload type > 127 into
/// either the `m=` fmt list or `a=rtpmap`.
#[test]
fn rfc3551_6_make_pt_above_127_rejected() {
    let offer = make(1, "192.0.2.1", 5004, &[200]);
    let m_line = offer
        .split("\r\n")
        .find(|l| l.starts_with("m="))
        .expect("m= must be present (RFC 4566 §5.14)");
    let fields: Vec<&str> = m_line[2..].split_whitespace().collect();
    for f in &fields[3..] {
        let pt: u32 = f
            .parse()
            .expect("fmt must be a payload type number for RTP/AVP (RFC 4566 §5.14)");
        assert!(pt <= 127, "PT field is 7 bits per RFC 3551 §6: got {}", pt);
    }
}

// =====================================================================
// RFC 4566 — SDP
// =====================================================================

/// RFC 4566 §5.1: `v=` is the protocol version and has only one valid
/// value, 0.
#[test]
fn rfc4566_5_1_make_starts_with_v0() {
    let offer = make(1, "192.0.2.1", 5004, &[0]);
    assert!(
        offer.starts_with("v=0\r\n"),
        "SDP MUST begin with v=0 (RFC 4566 §5.1)"
    );
}

/// RFC 4566 §5.2: the `o=` line is
/// `o=<username> <sess-id> <sess-version> <nettype> <addrtype> <addr>`.
/// All six fields are mandatory; sess-id and sess-version are numeric
/// strings, nettype is `IN`, addrtype is `IP4`/`IP6`.
#[test]
fn rfc4566_5_2_make_origin_well_formed() {
    let offer = make(42, "192.0.2.1", 5004, &[0]);
    let o = offer
        .split("\r\n")
        .find(|l| l.starts_with("o="))
        .expect("SDP MUST contain an o= line (RFC 4566 §5)");
    let fields: Vec<&str> = o.strip_prefix("o=").unwrap().split(' ').collect();
    assert_eq!(
        fields.len(),
        6,
        "o= has 6 space-separated fields (RFC 4566 §5.2)"
    );
    assert_eq!(fields[3], "IN", "nettype must be IN (RFC 4566 §5.2)");
    assert_eq!(
        fields[4], "IP4",
        "addrtype must be IP4 for an IPv4 address (RFC 4566 §5.2/§5.7)"
    );
    assert_eq!(fields[5], "192.0.2.1", "unicast-address (RFC 4566 §5.2)");
    assert!(
        fields[1].parse::<u64>().is_ok(),
        "sess-id must be a numeric string (RFC 4566 §5.2)"
    );
    assert!(
        fields[2].parse::<u64>().is_ok(),
        "sess-version must be a numeric string (RFC 4566 §5.2)"
    );
}

/// RFC 4566 §5.3: `s=` is the session name; `-` is a valid value for a
/// session with no meaningful name. The field MUST be present.
#[test]
fn rfc4566_5_3_make_has_session_name() {
    let offer = make(1, "192.0.2.1", 5004, &[0]);
    assert!(
        offer.split("\r\n").any(|l| l.starts_with("s=")),
        "SDP MUST contain an s= line (RFC 4566 §5.3)"
    );
}

/// RFC 4566 §5.7: `c=` is `c=<nettype> <addrtype> <connection-address>`.
/// For IPv4 this is `c=IN IP4 <addr>`.
#[test]
fn rfc4566_5_7_make_has_connection() {
    let offer = make(1, "192.0.2.1", 5004, &[0]);
    assert!(
        offer.contains("c=IN IP4 192.0.2.1\r\n"),
        "c= line format (RFC 4566 §5.7)"
    );
}

/// RFC 4566 §5.7: addrtype is `IP6` for an IPv6 connection address. The
/// same addrtype applies to `o=` per §5.2.
#[test]
fn rfc4566_5_7_make_ipv6_uses_ip6() {
    let offer = make(1, "2001:db8::1", 5004, &[0]);
    assert!(
        offer.contains("c=IN IP6 2001:db8::1\r\n"),
        "c= must use IP6 for an IPv6 address (RFC 4566 §5.7)"
    );
    let o = offer
        .split("\r\n")
        .find(|l| l.starts_with("o="))
        .expect("o= line (RFC 4566 §5.2)");
    assert!(
        o.contains(" IN IP6 2001:db8::1"),
        "o= must use IP6 for an IPv6 address (RFC 4566 §5.2/§5.7)"
    );
}

/// RFC 4566 §5.9: `t=` is `t=<start-time> <stop-time>`; `t=0 0` denotes
/// an unbounded session.
#[test]
fn rfc4566_5_9_make_has_timing() {
    let offer = make(1, "192.0.2.1", 5004, &[0]);
    assert!(
        offer.contains("t=0 0\r\n"),
        "SDP MUST contain a t= line (RFC 4566 §5.9)"
    );
}

/// RFC 4566 §5.14: `m=` is `m=<media> <port> <proto> <fmt> ...`. For an
/// audio stream over RTP/AVP offering PTs 0 and 8 this is
/// `m=audio <port> RTP/AVP 0 8`.
#[test]
fn rfc4566_5_14_make_has_media_line() {
    let offer = make(1, "192.0.2.1", 5004, &[0, 8]);
    assert!(
        offer.contains("m=audio 5004 RTP/AVP 0 8\r\n"),
        "m= line format (RFC 4566 §5.14)"
    );
}

/// RFC 4566 §5.14 grammar (see §9): `1*(SP fmt)` requires at least one
/// fmt in the `m=` line. `make` with an empty pts slice therefore must
/// not produce an m= line with zero fmt fields.
#[test]
fn rfc4566_5_14_make_empty_pts_invalid_m_line() {
    let offer = make(1, "192.0.2.1", 5004, &[]);
    let m_line = offer
        .split("\r\n")
        .find(|l| l.starts_with("m="))
        .expect("m= must be present (RFC 4566 §5.14)");
    let fields: Vec<&str> = m_line[2..].split_whitespace().collect();
    assert!(
        fields.len() >= 4,
        "m= MUST contain at least one fmt per the 1*(SP fmt) rule (RFC 4566 §5.14 grammar, §9): {:?}",
        m_line
    );
}

/// RFC 4566 §5.7 + §5.14: a media-level `c=` overrides the session-level
/// `c=` for that media description.
#[test]
fn rfc4566_5_7_parse_media_conn_overrides_session() {
    let sdp_text = "v=0\r\n\
                    o=- 1 1 IN IP4 10.0.0.1\r\n\
                    s=-\r\n\
                    c=IN IP4 10.0.0.1\r\n\
                    t=0 0\r\n\
                    m=audio 5004 RTP/AVP 0\r\n\
                    c=IN IP4 10.0.0.2\r\n";
    let ep = parse(sdp_text).expect("media-level c= overrides session-level (RFC 4566 §5.7)");
    assert_eq!(ep.ip, "10.0.0.2");
}

/// RFC 4566 §5.7: if a media description has no `c=`, the session-level
/// `c=` applies to it.
#[test]
fn rfc4566_5_7_parse_session_conn_used_if_no_media_conn() {
    let ep = parse(&sdp("m=audio 5004 RTP/AVP 0\r\n"))
        .expect("session-level c= applies when media has no c= (RFC 4566 §5.7)");
    assert_eq!(ep.ip, "192.0.2.1");
}

/// RFC 4566 §5.7: "The c= field is OPTIONAL, but when it is not present
/// at the session level, it MUST be present in each media description."
/// An SDP with no `c=` anywhere is therefore invalid.
#[test]
fn rfc4566_5_7_parse_no_connection_anywhere_rejected() {
    let sdp_text = "v=0\r\n\
                    o=- 1 1 IN IP4 192.0.2.1\r\n\
                    s=-\r\n\
                    t=0 0\r\n\
                    m=audio 5004 RTP/AVP 0\r\n";
    assert!(
        parse(sdp_text).is_none(),
        "SDP without any c= is invalid (RFC 4566 §5.7)"
    );
}

/// RFC 4566 §5.7: "Only one c= line is permitted at either the session or
/// media level." The grammar in §9 confirms this: `[connection-field]`
/// appears at most once at each level. Two session-level c= lines make
/// the SDP malformed and it MUST NOT be accepted.
#[test]
fn rfc4566_5_7_parse_rejects_duplicate_session_conn() {
    let sdp_text = "v=0\r\n\
                    o=- 1 1 IN IP4 10.0.0.1\r\n\
                    s=-\r\n\
                    c=IN IP4 10.0.0.1\r\n\
                    c=IN IP4 10.0.0.2\r\n\
                    t=0 0\r\n\
                    m=audio 5004 RTP/AVP 0\r\n";
    assert!(
        parse(sdp_text).is_none(),
        "only one c= is permitted at session level (RFC 4566 §5.7, §9 grammar)"
    );
}

/// RFC 4566 §5.7: "Only one c= line is permitted at either the session or
/// media level." Duplicate media-level c= in a single media description
/// makes the SDP malformed.
#[test]
fn rfc4566_5_7_parse_rejects_duplicate_media_conn() {
    let sdp_text = "v=0\r\n\
                    o=- 1 1 IN IP4 10.0.0.1\r\n\
                    s=-\r\n\
                    c=IN IP4 10.0.0.1\r\n\
                    t=0 0\r\n\
                    m=audio 5004 RTP/AVP 0\r\n\
                    c=IN IP4 10.0.0.2\r\n\
                    c=IN IP4 10.0.0.3\r\n";
    assert!(
        parse(sdp_text).is_none(),
        "only one c= is permitted at media level (RFC 4566 §5.7, §9 grammar)"
    );
}

/// RFC 4566 §5.14 + §9 grammar: the fmt list is `1*(SP fmt)` — zero fmt
/// values are not allowed. `m=audio 5004 RTP/AVP` with no fmt is malformed.
#[test]
fn rfc4566_5_14_parse_rejects_media_without_fmt() {
    assert!(
        parse(&sdp("m=audio 5004 RTP/AVP\r\n")).is_none(),
        "m= line without a fmt is malformed (RFC 4566 §5.14, §9 grammar)"
    );
}

/// RFC 4566 §5.14: "For RTP/AVP the format is the payload type number."
/// A non-numeric fmt in an RTP/AVP m= line is not a valid payload type
/// reference; the m= line is malformed and MUST NOT be accepted, even if
/// other fmt fields in the same line are numeric.
#[test]
fn rfc4566_5_14_parse_rejects_non_numeric_fmt() {
    assert!(
        parse(&sdp("m=audio 5004 RTP/AVP abc 0\r\n")).is_none(),
        "for RTP/AVP the fmt must be a payload type number (RFC 4566 §5.14); 'abc' is invalid"
    );
}

/// RFC 4566 §5.7: for a multicast connection the connection-address has
/// the form `addr/ttl[/count]`; the address itself is the part before the
/// first `/`.
#[test]
fn rfc4566_5_7_parse_multicast_conn_uses_addr_only() {
    let sdp_text = "v=0\r\n\
                    o=- 1 1 IN IP4 224.2.1.1\r\n\
                    s=-\r\n\
                    c=IN IP4 224.2.1.1/127\r\n\
                    t=0 0\r\n\
                    m=audio 5004 RTP/AVP 0\r\n";
    let ep = parse(sdp_text).expect("multicast c= form addr/ttl (RFC 4566 §5.7)");
    assert_eq!(ep.ip, "224.2.1.1");
}

/// RFC 4566 §6 + RFC 3555 + RFC 2045 §5.1: encoding names in a=rtpmap
/// are MIME subtypes and are case-insensitive; `pcmu` MUST be recognised.
#[test]
fn rfc4566_6_parse_rtpmap_name_case_insensitive() {
    let ep = parse(&sdp("m=audio 5004 RTP/AVP 96\r\n\
         a=rtpmap:96 pcmu/8000\r\n"))
    .expect("encoding names are MIME subtypes, case-insensitive (RFC 3555 / RFC 2045 §5.1)");
    assert_eq!(ep.codec, Codec::Pcmu);
}

// =====================================================================
// RFC 3264 — Offer/Answer Model
// =====================================================================

/// RFC 3264 §6 / §8.2: a stream with port 0 in the answer is rejected. A
/// single m=audio with port 0 yields no usable endpoint.
#[test]
fn rfc3264_6_8_2_parse_port_zero_rejected() {
    assert!(
        parse(&sdp("m=audio 0 RTP/AVP 0\r\n")).is_none(),
        "port 0 rejects the stream (RFC 3264 §6 / §8.2)"
    );
}

/// RFC 3264 §8.4: old-style hold is signalled by a c= address of
/// 0.0.0.0; the stream MUST NOT be used.
#[test]
fn rfc3264_8_4_parse_hold_zero_address_rejected() {
    let sdp_text = "v=0\r\n\
                    o=- 1 1 IN IP4 0.0.0.0\r\n\
                    s=-\r\n\
                    c=IN IP4 0.0.0.0\r\n\
                    t=0 0\r\n\
                    m=audio 5004 RTP/AVP 0\r\n";
    assert!(
        parse(sdp_text).is_none(),
        "0.0.0.0 connection address = old-style hold (RFC 3264 §8.4)"
    );
}

/// RFC 3264 §8.4 + RFC 4566 §5.7: a media-level `c=IN IP4 0.0.0.0`
/// overrides a usable session-level address, so the stream is on hold.
#[test]
fn rfc3264_8_4_parse_media_hold_overrides_session() {
    let sdp_text = "v=0\r\n\
                    o=- 1 1 IN IP4 192.0.2.1\r\n\
                    s=-\r\n\
                    c=IN IP4 192.0.2.1\r\n\
                    t=0 0\r\n\
                    m=audio 5004 RTP/AVP 0\r\n\
                    c=IN IP4 0.0.0.0\r\n";
    assert!(
        parse(sdp_text).is_none(),
        "media-level 0.0.0.0 means hold (RFC 3264 §8.4 / RFC 4566 §5.7)"
    );
}

/// RFC 4566 §5.7: a usable media-level c= overrides a held session-level
/// address, so the endpoint remains usable.
#[test]
fn rfc4566_5_7_parse_media_conn_overrides_session_hold() {
    let sdp_text = "v=0\r\n\
                    o=- 1 1 IN IP4 0.0.0.0\r\n\
                    s=-\r\n\
                    c=IN IP4 0.0.0.0\r\n\
                    t=0 0\r\n\
                    m=audio 5004 RTP/AVP 0\r\n\
                    c=IN IP4 192.0.2.1\r\n";
    let ep = parse(sdp_text).expect("media-level c= overrides session-level hold (RFC 4566 §5.7)");
    assert_eq!(ep.ip, "192.0.2.1");
}

/// RFC 3264 §6: "The answer MUST use the same transport as the offer."
/// Our offer (`make`) uses the RTP/AVP transport (RFC 4566 §5.14), so an
/// answer switching to RTP/SAVP (SRTP) is not a valid answer to our offer.
#[test]
fn rfc3264_6_parse_rejects_transport_change() {
    assert!(
        parse(&sdp("m=audio 5004 RTP/SAVP 0\r\n")).is_none(),
        "answer transport must match the offer's RTP/AVP (RFC 3264 §6)"
    );
}

/// RFC 3264 §6: "The answer MUST contain the same number of m= lines as
/// the offer, in the same order, with the same media types." Our offer
/// has a single `m=audio`, so a `m=video` answer is not a valid answer.
#[test]
fn rfc3264_6_parse_rejects_media_type_change() {
    assert!(
        parse(&sdp("m=video 5004 RTP/AVP 0\r\n")).is_none(),
        "answer media type must match the offer (RFC 3264 §6)"
    );
}

/// RFC 3264 §6.1: the answerer lists the payload types it supports in
/// preference order; the first fmt is the answerer's preferred one. When
/// the answer is `m=audio 5004 RTP/AVP 8 0`, the endpoint must be PT 8
/// (PCMA), not PT 0.
#[test]
fn rfc3264_6_1_parse_uses_first_preferred_pt() {
    let ep = parse(&sdp("m=audio 5004 RTP/AVP 8 0\r\n"))
        .expect("first fmt in the answer is the answerer's preference (RFC 3264 §6.1)");
    assert_eq!(ep.payload_type, 8u8);
    assert_eq!(ep.codec, Codec::Pcma);
}
