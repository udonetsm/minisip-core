# minisip (Rust core)

Cross-platform SIP UDP user-agent core. No JNI / Java here.

| Crate | Responsibility | Deps |
|---|---|---|
| `sip-msg` | SIP parse/build, header/URI/Via helpers | none |
| `sip-digest` | Digest MD5 auth (own MD5, RFC 1321) | none |
| `sdp-lite` | SDP offer/answer for one G.711 stream | none |
| `sip-tx` | Retransmission timers (RFC 3261 17.1), pure state machine | none |
| `sip-registration` | Account/registration status state machine | none |
| `sip-core` | REGISTER, INVITE/CANCEL/BYE, REFER/NOTIFY over abstract ports | the four crates above |

Each crate builds and works alone. `sip-core` holds no socket, thread or clock:
implement `Transport`, `MediaPort`, `Rng` (and optional `Listener`, `LogSink`)
per OS, then drive it:

    core.on_packet(now_ms, bytes, host, port);   // datagram received
    core.poll(now_ms);                           // when now_ms >= core.next_deadline()
    core.register / call / transfer / hangup / unregister (now_ms, ...)

`now_ms` is any monotonic millisecond clock. Calls must be serialised by the host.
`sip-registration` returns an `Action` (Register/Unregister) which the host maps
to `SipCore::register` / `unregister`.

Build: `cargo build --release`
