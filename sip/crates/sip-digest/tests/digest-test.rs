//! Conformance tests for `answer()` (Digest access authentication).
//!
//! Expected values come from the specifications, not from the implementation:
//!   - RFC 2617 (HTTP Digest), RFC 7616 (its successor), RFC 2069 (legacy form)
//!   - RFC 3261 section 22.4 / section 25.1 (SIP usage and grammar)
//!   - draft-smith-sipping-auth-examples-01 (worked SIP vectors, "auth-examples")
//!
//! Every test must pass for a conforming implementation; nothing is ignored.

use sip_digest::answer;
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Common SIP vector inputs (auth-examples section 3: user bob, password zanzibar).
const BOB: &str = "bob";
const ZANZIBAR: &str = "zanzibar";
const INVITE: &str = "INVITE";
const BOB_URI: &str = "sip:bob@biloxi.com";
const CNONCE: &str = "0a4f113b";
const NONCE: &str = "dcd98b7102dd2f0e8b11d0f600bfb0c093";
const OPAQUE: &str = "5ccc069c403ebaf9f0171e9517f40e41";

/// A parsed credentials value: each parameter with its raw form, so tests can
/// check both the (unescaped) value and whether it was quoted.
#[derive(Debug)]
struct Param {
    value: String,
    quoted: bool,
}

/// Independent parser for the credentials produced by `answer()`, following
/// RFC 3261 section 25.1: `credentials = "Digest" LWS digest-response`,
/// `EQUAL = SWS "=" SWS`, quoted-string with quoted-pair (`\x`).
/// Panics on malformed output or duplicate parameters
/// (RFC 3261 section 7.3.1: a parameter-name MUST NOT appear more than once).
fn parse_credentials(s: &str) -> HashMap<String, Param> {
    let rest = s
        .strip_prefix("Digest")
        .unwrap_or_else(|| panic!("credentials must start with the Digest scheme: {s:?}"));
    assert!(
        rest.starts_with(|c: char| c == ' ' || c == '\t'),
        "scheme must be followed by LWS (RFC 3261 section 25.1): {s:?}"
    );
    let c: Vec<char> = rest.chars().collect();
    let mut i = 0;
    let mut out = HashMap::new();
    let skip_ws = |i: &mut usize| {
        while *i < c.len() && c[*i].is_whitespace() {
            *i += 1;
        }
    };
    loop {
        skip_ws(&mut i);
        if i >= c.len() {
            break;
        }
        let ns = i;
        while i < c.len() && !c[i].is_whitespace() && c[i] != '=' && c[i] != ',' {
            i += 1;
        }
        let name: String = c[ns..i].iter().collect::<String>().to_ascii_lowercase();
        assert!(!name.is_empty(), "empty parameter name in {s:?}");
        skip_ws(&mut i);
        assert!(
            i < c.len() && c[i] == '=',
            "parameter {name:?} has no value in {s:?}"
        );
        i += 1;
        skip_ws(&mut i);
        let (value, quoted) = if i < c.len() && c[i] == '"' {
            i += 1;
            let mut v = String::new();
            loop {
                assert!(i < c.len(), "unterminated quoted-string in {s:?}");
                match c[i] {
                    '\\' => {
                        assert!(i + 1 < c.len(), "dangling quoted-pair in {s:?}");
                        v.push(c[i + 1]);
                        i += 2;
                    }
                    '"' => {
                        i += 1;
                        break;
                    }
                    ch => {
                        v.push(ch);
                        i += 1;
                    }
                }
            }
            (v, true)
        } else {
            let vs = i;
            while i < c.len() && c[i] != ',' && !c[i].is_whitespace() {
                i += 1;
            }
            (c[vs..i].iter().collect(), false)
        };
        assert!(
            out.insert(name.clone(), Param { value, quoted }).is_none(),
            "duplicate parameter {name:?} in {s:?}"
        );
        skip_ws(&mut i);
        if i < c.len() {
            assert_eq!(c[i], ',', "parameters must be comma separated in {s:?}");
            i += 1;
        }
    }
    out
}

fn get<'a>(p: &'a HashMap<String, Param>, k: &str) -> &'a Param {
    p.get(k)
        .unwrap_or_else(|| panic!("missing parameter {k:?} in {p:?}"))
}

/// Asserts a quoted parameter with the given unescaped value.
fn assert_quoted(p: &HashMap<String, Param>, k: &str, v: &str) {
    let x = get(p, k);
    assert_eq!(x.value, v, "value of {k}");
    assert!(x.quoted, "{k} must be a quoted-string");
}

/// Asserts an unquoted (token) parameter with the given value.
fn assert_token(p: &HashMap<String, Param>, k: &str, v: &str) {
    let x = get(p, k);
    assert_eq!(x.value, v, "value of {k}");
    assert!(!x.quoted, "{k} must not be quoted");
}

/// Runs `answer()` for bob/zanzibar INVITE sip:bob@biloxi.com and parses it.
fn bob(challenge: &str) -> Option<HashMap<String, Param>> {
    answer(challenge, BOB, ZANZIBAR, INVITE, BOB_URI, CNONCE).map(|s| parse_credentials(&s))
}

fn bob_some(challenge: &str) -> HashMap<String, Param> {
    bob(challenge).unwrap_or_else(|| panic!("expected credentials for {challenge:?}"))
}

/// Expected response for the auth-examples qop=auth vector (sections 3.2/3.3).
const BOB_AUTH_RESPONSE: &str = "89eb0059246c02b2f6ee02c7961d5ea3";
/// Expected response for the auth-examples no-qop vector (section 3.1).
const BOB_NOQOP_RESPONSE: &str = "bf57e4e0d0bffc0fbaedce64d59add5e";

// ---------------------------------------------------------------------------
// Published test vectors
// ---------------------------------------------------------------------------

/// RFC 2617 section 3.5 example: qop="auth,auth-int" challenge, client picks
/// auth; the full Authorization header from the RFC must be reproduced.
#[test]
fn rfc2617_section_3_5_example() {
    let ch = "Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", \
              nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", \
              opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"";
    let s = answer(
        ch,
        "Mufasa",
        "Circle Of Life",
        "GET",
        "/dir/index.html",
        "0a4f113b",
    )
    .expect("valid challenge");
    let p = parse_credentials(&s);
    assert_quoted(&p, "username", "Mufasa");
    assert_quoted(&p, "realm", "testrealm@host.com");
    assert_quoted(&p, "nonce", "dcd98b7102dd2f0e8b11d0f600bfb0c093");
    assert_quoted(&p, "uri", "/dir/index.html");
    assert_token(&p, "qop", "auth");
    assert_token(&p, "nc", "00000001");
    assert_quoted(&p, "cnonce", "0a4f113b");
    assert_quoted(&p, "response", "6629fae49393a05397450978507c4ef1");
    assert_quoted(&p, "opaque", "5ccc069c403ebaf9f0171e9517f40e41");
}

/// RFC 7616 section 3.9.1 example (MD5 variant): qop="auth, auth-int" with a
/// space after the comma, base64-like nonce/cnonce containing '/'.
#[test]
fn rfc7616_section_3_9_1_md5_example() {
    let ch = "Digest\n    realm=\"http-auth@example.org\",\n    qop=\"auth, auth-int\",\n    \
              algorithm=MD5,\n    nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\",\n    \
              opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"";
    let s = answer(
        ch,
        "Mufasa",
        "Circle of Life",
        "GET",
        "/dir/index.html",
        "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
    )
    .expect("valid challenge");
    let p = parse_credentials(&s);
    assert_quoted(&p, "username", "Mufasa");
    assert_quoted(&p, "realm", "http-auth@example.org");
    assert_quoted(&p, "uri", "/dir/index.html");
    assert_token(&p, "algorithm", "MD5");
    assert_quoted(&p, "nonce", "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v");
    assert_token(&p, "nc", "00000001");
    assert_quoted(&p, "cnonce", "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ");
    assert_token(&p, "qop", "auth");
    assert_quoted(&p, "response", "8ca523f5e9506fed4657c9700eebdbec");
    assert_quoted(&p, "opaque", "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS");
}

/// auth-examples section 3.1: no qop, no algorithm -> RFC 2069 compatible
/// digest KD(H(A1), nonce:H(A2)) (RFC 2617 section 3.2.2.1).
#[test]
fn sip_examples_3_1_no_qop_no_algorithm() {
    let p = bob_some(
        "Digest\r\n        realm=\"biloxi.com\",\r\n        \
         nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\",\r\n        \
         opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"",
    );
    assert_quoted(&p, "username", BOB);
    assert_quoted(&p, "realm", "biloxi.com");
    assert_quoted(&p, "nonce", NONCE);
    assert_quoted(&p, "uri", BOB_URI);
    assert_quoted(&p, "response", BOB_NOQOP_RESPONSE);
    assert_quoted(&p, "opaque", OPAQUE);
}

/// RFC 2617 section 3.2.2: cnonce and nc "MUST NOT be specified if the server
/// did not send a qop directive"; message-qop likewise must be absent.
#[test]
fn rfc2617_3_2_2_no_qop_means_no_cnonce_nc_qop() {
    let p = bob_some(&format!("Digest realm=\"biloxi.com\", nonce=\"{NONCE}\""));
    assert!(!p.contains_key("cnonce"), "cnonce must be absent: {p:?}");
    assert!(!p.contains_key("nc"), "nc must be absent: {p:?}");
    assert!(!p.contains_key("qop"), "qop must be absent: {p:?}");
    assert_quoted(&p, "response", BOB_NOQOP_RESPONSE);
}

/// auth-examples section 3.2: qop="auth,auth-int", algorithm unspecified
/// (MD5 assumed, RFC 2617 section 3.2.1 "algorithm").
#[test]
fn sip_examples_3_2_auth_algorithm_unspecified() {
    let p = bob_some(&format!(
        "Digest realm=\"biloxi.com\", qop=\"auth,auth-int\", nonce=\"{NONCE}\", opaque=\"{OPAQUE}\""
    ));
    assert_quoted(&p, "username", BOB);
    assert_quoted(&p, "realm", "biloxi.com");
    assert_quoted(&p, "nonce", NONCE);
    assert_quoted(&p, "uri", BOB_URI);
    assert_token(&p, "qop", "auth");
    assert_token(&p, "nc", "00000001");
    assert_quoted(&p, "cnonce", CNONCE);
    assert_quoted(&p, "response", BOB_AUTH_RESPONSE);
    assert_quoted(&p, "opaque", OPAQUE);
}

/// auth-examples section 3.3: algorithm=MD5 is exactly equivalent to an
/// absent algorithm, so the digest equals the section 3.2 one.
#[test]
fn sip_examples_3_3_auth_md5() {
    let p = bob_some(&format!(
        "Digest realm=\"biloxi.com\", qop=\"auth,auth-int\", algorithm=MD5, \
         nonce=\"{NONCE}\", opaque=\"{OPAQUE}\""
    ));
    assert_token(&p, "qop", "auth");
    assert_quoted(&p, "response", BOB_AUTH_RESPONSE);
    // RFC 7616 section 3.4: algorithm MUST NOT be sent as a quoted-string.
    assert_token(&p, "algorithm", "MD5");
}

/// auth-examples section 3.4 / RFC 2617 section 3.2.2.2: MD5-sess uses
/// A1 = H(user:realm:pass):nonce:cnonce. An implementation may ignore an
/// algorithm it does not understand (RFC 2617 section 3.2.1), but it must
/// never answer an MD5-sess challenge with a plain-MD5 digest.
#[test]
fn sip_examples_3_4_md5_sess_correct_or_ignored() {
    let r = bob(&format!(
        "Digest realm=\"biloxi.com\", qop=\"auth,auth-int\", algorithm=MD5-sess, \
         nonce=\"{NONCE}\", opaque=\"{OPAQUE}\""
    ));
    if let Some(p) = r {
        assert_token(&p, "algorithm", "MD5-sess");
        assert_token(&p, "qop", "auth");
        assert_quoted(&p, "response", "e4e4ea61d186d07a92c9e1f6919902e9");
    }
}

// ---------------------------------------------------------------------------
// Challenge acceptance / rejection
// ---------------------------------------------------------------------------

/// RFC 2617 section 1.2: the auth-scheme is a case-insensitive token.
#[test]
fn rfc2617_1_2_scheme_is_case_insensitive() {
    for scheme in ["digest", "DIGEST", "DiGeSt"] {
        let p = bob(&format!("{scheme} realm=\"biloxi.com\", nonce=\"{NONCE}\""))
            .unwrap_or_else(|| panic!("scheme {scheme:?} must be accepted"));
        assert_quoted(&p, "response", BOB_NOQOP_RESPONSE);
    }
}

/// RFC 3261 section 22.4: SIP MUST NOT use Basic; a non-Digest challenge
/// yields no Digest credentials.
#[test]
fn rfc3261_22_4_basic_challenge_rejected() {
    assert!(answer(
        "Basic realm=\"biloxi.com\"",
        BOB,
        ZANZIBAR,
        INVITE,
        BOB_URI,
        CNONCE
    )
    .is_none());
}

/// RFC 2617 section 1.2: challenge = auth-scheme 1*SP 1#auth-param. A
/// different token that merely starts with "Digest" is another scheme.
#[test]
fn rfc2617_1_2_scheme_token_must_match_exactly() {
    for ch in [
        format!("DigestX realm=\"biloxi.com\", nonce=\"{NONCE}\""),
        format!("Digest-AKA realm=\"biloxi.com\", nonce=\"{NONCE}\""),
        format!("Digestrealm=\"biloxi.com\", nonce=\"{NONCE}\""),
    ] {
        assert!(bob(&ch).is_none(), "{ch:?} is not a Digest challenge");
    }
}

/// Degenerate input must be rejected without panicking (RFC 2617 section
/// 3.2.1: realm and nonce are required directives).
#[test]
fn degenerate_challenges_rejected() {
    for ch in [
        "",
        "D",
        "Diges",
        "Digest",
        "Digest ",
        "Дайджест realm=\"x\", nonce=\"y\"",
    ] {
        assert!(bob(ch).is_none(), "{ch:?} must be rejected");
    }
}

/// RFC 2617 section 3.2.1: realm is required ("The realm directive ... is
/// required for all authentication schemes", section 1.2).
#[test]
fn rfc2617_3_2_1_missing_realm_rejected() {
    assert!(bob(&format!("Digest nonce=\"{NONCE}\", qop=\"auth\"")).is_none());
}

/// RFC 2617 section 3.2.1: nonce is a mandatory part of digest-challenge.
#[test]
fn rfc2617_3_2_1_missing_nonce_rejected() {
    assert!(bob("Digest realm=\"biloxi.com\", qop=\"auth\"").is_none());
}

/// RFC 7616 section 3.3: "If the algorithm is not understood, the challenge
/// SHOULD be ignored". An MD5-only client must not answer SHA-256 or an
/// unknown algorithm with an MD5 digest.
#[test]
fn rfc7616_3_3_unknown_algorithm_ignored() {
    for alg in ["SHA-256", "SHA-512-256", "SHA-256-sess", "XYZ", "MD5X"] {
        let ch = format!(
            "Digest realm=\"biloxi.com\", qop=\"auth\", algorithm={alg}, nonce=\"{NONCE}\""
        );
        assert!(bob(&ch).is_none(), "algorithm {alg:?} must be ignored");
    }
}

/// RFC 3261 section 7.3.1: tokens are always case-insensitive, so
/// algorithm=md5 is the MD5 algorithm.
#[test]
fn rfc3261_7_3_1_algorithm_token_case_insensitive() {
    let p = bob_some(&format!(
        "Digest realm=\"biloxi.com\", qop=\"auth\", algorithm=md5, nonce=\"{NONCE}\""
    ));
    assert_quoted(&p, "response", BOB_AUTH_RESPONSE);
}

// ---------------------------------------------------------------------------
// Challenge parsing
// ---------------------------------------------------------------------------

/// RFC 2617 section 1.2 (realm directive is case-insensitive) and RFC 3261
/// section 7.3.1 (parameter names are case-insensitive).
#[test]
fn rfc3261_7_3_1_parameter_names_case_insensitive() {
    let p = bob_some(&format!(
        "Digest REALM=\"biloxi.com\", Qop=\"auth\", NONCE=\"{NONCE}\", Opaque=\"{OPAQUE}\""
    ));
    assert_quoted(&p, "realm", "biloxi.com");
    assert_quoted(&p, "response", BOB_AUTH_RESPONSE);
    assert_quoted(&p, "opaque", OPAQUE);
}

/// RFC 2617 section 3.2.1: digest-challenge is a 1#( ... ) list, so the
/// order of directives must not change the result.
#[test]
fn rfc2617_3_2_1_directive_order_irrelevant() {
    let p = bob_some(&format!(
        "Digest opaque=\"{OPAQUE}\", nonce=\"{NONCE}\", qop=\"auth\", realm=\"biloxi.com\""
    ));
    assert_quoted(&p, "response", BOB_AUTH_RESPONSE);
    assert_quoted(&p, "opaque", OPAQUE);
}

/// RFC 3261 section 25.1: EQUAL = SWS "=" SWS and COMMA = SWS "," SWS, so
/// whitespace around '=' and ',' is legal.
#[test]
fn rfc3261_25_1_whitespace_around_equal_and_comma() {
    let p = bob_some(&format!(
        "Digest realm = \"biloxi.com\" ,qop =\t\"auth\" , nonce= \"{NONCE}\"\t, opaque =\"{OPAQUE}\""
    ));
    assert_quoted(&p, "realm", "biloxi.com");
    assert_quoted(&p, "response", BOB_AUTH_RESPONSE);
    assert_quoted(&p, "opaque", OPAQUE);
}

/// RFC 2617 section 3.2.1 auth-param: "Any unrecognized directive MUST be
/// ignored" -- including extension names that end in a known name.
#[test]
fn rfc2617_3_2_1_unknown_directives_ignored() {
    let p = bob_some(&format!(
        "Digest x-realm=\"evil.com\", my_nonce=\"bad\", foo=bar, realm=\"biloxi.com\", \
         stale=FALSE, domain=\"sip:biloxi.com sip:atlanta.com\", qop=\"auth\", \
         nonce=\"{NONCE}\", opaque=\"{OPAQUE}\", charset=UTF-8"
    ));
    assert_quoted(&p, "realm", "biloxi.com");
    assert_quoted(&p, "nonce", NONCE);
    assert_quoted(&p, "response", BOB_AUTH_RESPONSE);
}

/// RFC 3261 section 25.1 quoted-string: commas, '=' and spaces inside a
/// quoted value belong to the value; opaque is echoed unchanged
/// (RFC 2617 section 3.2.1 "opaque ... returned by the client unchanged").
#[test]
fn rfc2617_3_2_1_quoted_value_with_separators_echoed_unchanged() {
    let opaque = "a, b=c realm=\"x\"";
    let opaque_wire = "a, b=c realm=\\\"x\\\"";
    let p = bob_some(&format!(
        "Digest realm=\"biloxi.com\", opaque=\"{opaque_wire}\", qop=\"auth\", nonce=\"{NONCE}\""
    ));
    assert_quoted(&p, "realm", "biloxi.com");
    assert_quoted(&p, "opaque", opaque);
    assert_quoted(&p, "response", BOB_AUTH_RESPONSE);
}

/// RFC 7616 section 3.3: unq(X) is the quoted-string "without the
/// surrounding quotes and with quoting slashes removed"; RFC 3261
/// section 25.1 quoted-pair. The digest uses the unescaped realm and the
/// echoed realm must be re-escaped.
#[test]
fn rfc7616_3_3_quoted_pair_in_realm() {
    let p = bob_some(&format!(
        "Digest realm=\"bi\\\"loxi.com\", nonce=\"{NONCE}\""
    ));
    assert_quoted(&p, "realm", "bi\"loxi.com");
    // MD5(MD5("bob:bi\"loxi.com:zanzibar") ":" nonce ":" MD5("INVITE:sip:bob@biloxi.com"))
    assert_quoted(&p, "response", "347753e6c891d2de11119747288fc8f7");
}

/// RFC 2617 section 3.2.1: realm is opaque text; UTF-8 bytes go into A1
/// as-is (RFC 7616 section 3.4.4 / 4 for the charset=UTF-8 interpretation).
#[test]
fn rfc2617_3_2_1_utf8_realm() {
    let p = bob_some(&format!("Digest realm=\"тест\", nonce=\"{NONCE}\""));
    assert_quoted(&p, "realm", "тест");
    // MD5(MD5("bob:тест:zanzibar") ":" nonce ":" MD5("INVITE:sip:bob@biloxi.com"))
    assert_quoted(&p, "response", "bd2f5d0d53c71e9f6c280334bb407a3b");
}

// ---------------------------------------------------------------------------
// qop negotiation
// ---------------------------------------------------------------------------

/// RFC 2617 section 3.2.2 message-qop: MUST be one of the alternatives the
/// server offered; with "auth-int,auth" the client can still choose auth.
#[test]
fn rfc2617_3_2_2_qop_auth_chosen_from_any_position() {
    for qop in ["auth-int,auth", "auth-int, auth", "auth , auth-int", "auth"] {
        let p = bob_some(&format!(
            "Digest realm=\"biloxi.com\", qop=\"{qop}\", nonce=\"{NONCE}\""
        ));
        assert_token(&p, "qop", "auth");
        assert_quoted(&p, "response", BOB_AUTH_RESPONSE);
    }
}

/// RFC 2617 section 3.2.1 qop-options: "Unrecognized options MUST be ignored".
#[test]
fn rfc2617_3_2_1_unrecognized_qop_options_ignored() {
    let p = bob_some(&format!(
        "Digest realm=\"biloxi.com\", qop=\"auth-conf,authx,auth\", nonce=\"{NONCE}\""
    ));
    assert_token(&p, "qop", "auth");
    assert_quoted(&p, "response", BOB_AUTH_RESPONSE);
}

/// RFC 3261 section 22.4 item 8: "If a client receives a qop parameter in a
/// challenge header field, it MUST send the qop parameter in any resulting
/// authorization header field." When only auth-int (or only unknown
/// options) is offered, falling back to the RFC 2069 form is forbidden:
/// either answer with an offered qop or give no credentials.
#[test]
fn rfc3261_22_4_qop_offered_must_be_answered_with_qop() {
    for qop in ["auth-int", "authx", "auth-conf"] {
        let r = bob(&format!(
            "Digest realm=\"biloxi.com\", qop=\"{qop}\", nonce=\"{NONCE}\""
        ));
        if let Some(p) = r {
            let q = get(&p, "qop");
            assert!(
                qop.split(',').any(|o| o.trim() == q.value),
                "qop {:?} was not offered in {qop:?}",
                q.value
            );
            assert!(p.contains_key("cnonce") && p.contains_key("nc"));
        }
    }
}

/// RFC 2617 section 3.2.2: with qop, cnonce and nc MUST be present; nc is
/// 8LHEX and the first request with a nonce uses 00000001.
#[test]
fn rfc2617_3_2_2_qop_requires_cnonce_and_nc() {
    let p = bob_some(&format!(
        "Digest realm=\"biloxi.com\", qop=\"auth\", nonce=\"{NONCE}\""
    ));
    assert_quoted(&p, "cnonce", CNONCE);
    assert_token(&p, "nc", "00000001");
}

/// RFC 2617 section 3.2.2: the cnonce is supplied by the client and must be
/// used verbatim both on the wire and in the digest.
#[test]
fn rfc2617_3_2_2_cnonce_is_used_verbatim() {
    let ch = format!("Digest realm=\"biloxi.com\", qop=\"auth\", nonce=\"{NONCE}\"");
    let a = parse_credentials(&answer(&ch, BOB, ZANZIBAR, INVITE, BOB_URI, "0a4f113b").unwrap());
    let b = parse_credentials(&answer(&ch, BOB, ZANZIBAR, INVITE, BOB_URI, "deadbeef").unwrap());
    assert_quoted(&a, "cnonce", "0a4f113b");
    assert_quoted(&b, "cnonce", "deadbeef");
    assert_quoted(&a, "response", BOB_AUTH_RESPONSE);
    assert_ne!(get(&a, "response").value, get(&b, "response").value);
}

// ---------------------------------------------------------------------------
// Credentials format
// ---------------------------------------------------------------------------

/// RFC 3261 section 25.1: credentials = "Digest" LWS digest-response;
/// request-digest = LDQUOT 32LHEX RDQUOT (lower-case hex, RFC 2617 section
/// 3.1.3); nc-value = 8LHEX; uri MUST be quoted in SIP (section 22.4 item 2).
#[test]
fn rfc3261_25_1_credentials_grammar() {
    for ch in [
        format!("Digest realm=\"biloxi.com\", nonce=\"{NONCE}\""),
        format!("Digest realm=\"biloxi.com\", qop=\"auth\", nonce=\"{NONCE}\""),
    ] {
        let s = answer(&ch, BOB, ZANZIBAR, INVITE, BOB_URI, CNONCE).unwrap();
        assert!(s.starts_with("Digest "), "{s:?}");
        let p = parse_credentials(&s);
        let r = get(&p, "response");
        assert!(r.quoted);
        assert_eq!(r.value.len(), 32);
        assert!(r
            .value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_quoted(&p, "uri", BOB_URI);
        assert_quoted(&p, "username", BOB);
        if let Some(nc) = p.get("nc") {
            assert!(!nc.quoted);
            assert_eq!(nc.value.len(), 8);
            assert!(nc.value.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        if let Some(alg) = p.get("algorithm") {
            assert!(
                !alg.quoted,
                "algorithm must be a token (RFC 7616 section 3.4)"
            );
        }
    }
}

/// RFC 2617 section 3.2.2: opaque must be returned only if the server sent
/// it; with no opaque in the challenge none is sent back.
#[test]
fn rfc2617_3_2_2_opaque_only_when_challenged_with_it() {
    let p = bob_some(&format!(
        "Digest realm=\"biloxi.com\", qop=\"auth\", nonce=\"{NONCE}\""
    ));
    assert!(!p.contains_key("opaque"), "{p:?}");
}

/// RFC 3261 section 25.1 quoted-string / quoted-pair: a username containing
/// '"' or '\' must be escaped on the wire, while A1 uses the raw username
/// (RFC 2617 section 3.2.2.2 unq(username-value)).
#[test]
fn rfc3261_25_1_username_is_escaped_on_the_wire() {
    let user = "b\"o\\b";
    let s = answer(
        &format!("Digest realm=\"biloxi.com\", nonce=\"{NONCE}\""),
        user,
        ZANZIBAR,
        INVITE,
        BOB_URI,
        CNONCE,
    )
    .unwrap();
    let p = parse_credentials(&s);
    assert_quoted(&p, "username", user);
    // MD5(MD5("b\"o\\b:biloxi.com:zanzibar") ":" nonce ":" MD5("INVITE:sip:bob@biloxi.com"))
    assert_quoted(&p, "response", "b235efaf0162760b7bf30c0de4084485");
}

/// RFC 2617 section 3.2.2.2: A2 = Method ":" digest-uri-value; the method
/// and uri are taken verbatim (REGISTER with a host-only Request-URI).
#[test]
fn rfc2617_3_2_2_2_a2_uses_method_and_uri() {
    // MD5(MD5("alice:atlanta.com:secret") ":" nonce ":00000001:deadbeef:auth:"
    //     MD5("REGISTER:sip:atlanta.com"))
    let s = answer(
        "Digest realm=\"atlanta.com\", qop=\"auth\", nonce=\"f84f1cec41e6cbe5aea9c8e88d359\"",
        "alice",
        "secret",
        "REGISTER",
        "sip:atlanta.com",
        "deadbeef",
    )
    .unwrap();
    let p = parse_credentials(&s);
    assert_quoted(&p, "uri", "sip:atlanta.com");
    assert_quoted(&p, "response", "d7327ccf595a63224ac44ab362598d80");
}

/// RFC 3261 section 25.1 quoted-string / quoted-pair: a cnonce containing
/// '"' or '\' must be escaped on the wire, while HA1 calculation uses the raw cnonce.
#[test]
fn rfc3261_25_1_cnonce_is_escaped_on_the_wire() {
    let cnonce = "c\"n\\o";
    let s = answer(
        &format!("Digest realm=\"biloxi.com\", qop=\"auth\", nonce=\"{NONCE}\""),
        BOB,
        ZANZIBAR,
        INVITE,
        BOB_URI,
        cnonce,
    )
    .unwrap();
    let p = parse_credentials(&s);
    assert_quoted(&p, "cnonce", cnonce);
}
