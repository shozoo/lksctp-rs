//! Loopback integration tests for the synchronous, thread-based API
//! (`SctpSocket` used without tokio; the crate builds identically with
//! `default-features = false`). These exercise the real kernel SCTP stack,
//! so they only run on Linux with the `sctp` module available; otherwise
//! each test skips itself with a note.
//!
//! The async counterpart lives in `loopback_tokio.rs`; shared helpers and
//! protocol encoders in `common/`.

#![cfg(target_os = "linux")]

mod common;

use std::net::{Shutdown, SocketAddr};
use std::thread;
use std::time::{Duration, Instant};

use common::{diameter, localhost, m3ua, recv_data_blocking, sctp_available, sctp_ipv6_available};
use lksctp::{
    AssocChangeState, AssocId, AssocInfo, AssocState, EventType, Family, InitParams, Notification,
    Ppid, RecvEntry, RecvMsg, RtoInfo, SackInfo, SctpSocket, SendInfo, SendMsg, Style,
};

#[test]
fn association_options_inherit_and_update() {
    if !sctp_available() {
        return;
    }
    let listener = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    listener
        .set_assoc_info(
            AssocId::FUTURE,
            &AssocInfo {
                asocmaxrxt: 7,
                cookie_life: 50_000,
                ..Default::default()
            },
        )
        .unwrap();
    listener
        .set_delayed_sack(
            AssocId::FUTURE,
            &SackInfo {
                delay_ms: 100,
                freq: 2,
            },
        )
        .unwrap();
    assert_eq!(listener.assoc_info(AssocId::FUTURE).unwrap().asocmaxrxt, 7);
    assert_eq!(listener.delayed_sack(AssocId::FUTURE).unwrap().freq, 2);
    listener
        .set_delayed_sack(
            AssocId::FUTURE,
            &SackInfo {
                delay_ms: 0,
                freq: 1,
            },
        )
        .unwrap();
    assert_eq!(
        listener.delayed_sack(AssocId::FUTURE).unwrap(),
        SackInfo {
            delay_ms: 0,
            freq: 1
        }
    );
    listener
        .set_delayed_sack(
            AssocId::FUTURE,
            &SackInfo {
                delay_ms: 100,
                freq: 2,
            },
        )
        .unwrap();
    listener.bind(&localhost(0)).unwrap();
    listener.listen(8).unwrap();
    let client = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    client.connectx(&[listener.local_addr().unwrap()]).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    assert!(
        client
            .assoc_stats(AssocId::FUTURE)
            .unwrap()
            .control_chunks_sent
            > 0
    );
    assert_eq!(accepted.assoc_info(AssocId::FUTURE).unwrap().asocmaxrxt, 7);
    assert_eq!(
        accepted.assoc_info(AssocId::FUTURE).unwrap().cookie_life,
        50_000
    );
    assert_eq!(accepted.delayed_sack(AssocId::FUTURE).unwrap().freq, 2);
    accepted
        .set_assoc_info(
            AssocId::FUTURE,
            &AssocInfo {
                asocmaxrxt: 5,
                cookie_life: 30_000,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(accepted.assoc_info(AssocId::FUTURE).unwrap().asocmaxrxt, 5);
    assert_eq!(
        accepted.assoc_info(AssocId::FUTURE).unwrap().cookie_life,
        30_000
    );
    accepted
        .set_delayed_sack(
            AssocId::FUTURE,
            &SackInfo {
                delay_ms: 120,
                freq: 3,
            },
        )
        .unwrap();
    assert_eq!(
        accepted.delayed_sack(AssocId::FUTURE).unwrap(),
        SackInfo {
            delay_ms: 120,
            freq: 3
        }
    );
    assert_eq!(
        client
            .assoc_info(AssocId::FUTURE)
            .unwrap()
            .number_peer_destinations,
        1
    );
}

#[test]
fn bindx_zero_ports_share_ephemeral_port() {
    if !sctp_available() {
        return;
    }
    let sock = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    let second: SocketAddr = "127.0.0.2:0".parse().unwrap();
    sock.bindx_add(&[localhost(0), second]).unwrap();
    let port = sock.local_addr().unwrap().port();
    assert_ne!(port, 0);
    let addrs = sock.local_addrs(AssocId::FUTURE).unwrap();
    assert_eq!(addrs.len(), 2);
    assert!(addrs.contains(&localhost(port)));
    assert!(addrs.contains(&SocketAddr::new(second.ip(), port)));
}

#[test]
fn existing_association_event_subscription_and_endpoint_shutdown() {
    if !sctp_available() {
        return;
    }
    let server = guarded(SctpSocket::new(Family::Ipv4, Style::OneToMany).unwrap());
    server
        .subscribe_event(EventType::AssocChange, true)
        .unwrap();
    server.bind(&localhost(0)).unwrap();
    server.listen(8).unwrap();
    let client = guarded(SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap());
    client.connectx(&[server.local_addr().unwrap()]).unwrap();
    assert_eq!(
        server.shutdown(Shutdown::Both).unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
    let mut buf = [0u8; 64];
    let assoc_id = loop {
        if let RecvMsg::Notification(Notification::AssocChange(change)) =
            server.recv_msg(&mut buf).unwrap()
        {
            assert_eq!(change.state, AssocChangeState::CommUp);
            break change.assoc_id;
        }
    };
    server
        .subscribe_event_for(assoc_id, EventType::SenderDry, true)
        .unwrap();
    server
        .send_msg(
            b"ack",
            &SendInfo {
                assoc_id,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(matches!(
        client.recv_msg(&mut buf).unwrap(),
        RecvMsg::Data { .. }
    ));
    loop {
        if let RecvMsg::Notification(Notification::SenderDry(event)) =
            server.recv_msg(&mut buf).unwrap()
        {
            assert_eq!(event.assoc_id, assoc_id);
            break;
        }
    }
    server
        .subscribe_event_for(AssocId::ALL, EventType::SenderDry, false)
        .unwrap();
    server
        .subscribe_event_for(AssocId::ALL, EventType::SenderDry, true)
        .unwrap();
    server
        .send_msg(
            b"again",
            &SendInfo {
                assoc_id,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(matches!(
        client.recv_msg(&mut buf).unwrap(),
        RecvMsg::Data { .. }
    ));
    loop {
        if let RecvMsg::Notification(Notification::SenderDry(event)) =
            server.recv_msg(&mut buf).unwrap()
        {
            assert_eq!(event.assoc_id, assoc_id);
            break;
        }
    }
}

#[test]
fn reuse_address_allows_rebinding() {
    if !sctp_available() {
        return;
    }
    let first = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    first.set_reuse_address(true).unwrap();
    assert!(first.reuse_address().unwrap());
    first.bind(&localhost(0)).unwrap();
    let addr = first.local_addr().unwrap();
    let without_reuse = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    assert!(!without_reuse.reuse_address().unwrap());
    assert_eq!(
        without_reuse.bind(&addr).unwrap_err().raw_os_error(),
        Some(98)
    );
    let second = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    second.set_reuse_address(true).unwrap();
    second.bind(&addr).unwrap();
}

#[test]
fn reuse_port_roundtrip() {
    if !sctp_available() {
        return;
    }
    let socket = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    socket.set_reuse_port(true).unwrap();
    assert!(socket.reuse_port().unwrap());
    socket.set_reuse_port(false).unwrap();
    assert!(!socket.reuse_port().unwrap());
    socket.bind(&localhost(0)).unwrap();
    assert_eq!(
        socket.set_reuse_port(true).unwrap_err().raw_os_error(),
        Some(14)
    );
    let endpoint = SctpSocket::new(Family::Ipv4, Style::OneToMany).unwrap();
    assert!(endpoint.set_reuse_port(true).is_err());
}

/// Guards a blocking socket against protocol-level stalls: a stuck recv
/// fails with `WouldBlock` after 10 s instead of hanging the suite.
fn guarded(sock: SctpSocket) -> SctpSocket {
    sock.set_recv_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    sock
}

/// A full Diameter capabilities exchange over blocking sockets, with the
/// client on its own OS thread — the classic thread-per-connection shape.
#[test]
fn blocking_echo_with_metadata() {
    if !sctp_available() {
        return;
    }

    let listener = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    listener
        .set_init_params(&InitParams {
            num_ostreams: 8,
            max_instreams: 8,
            ..Default::default()
        })
        .unwrap();
    listener.bind(&localhost(0)).unwrap();
    listener.listen(8).unwrap();
    let server_addr = listener.local_addr().unwrap();

    let client_thread = thread::spawn(move || {
        let client = guarded(SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap());
        // connectx blocks until the association is established.
        client.connectx(&[server_addr]).unwrap();
        assert_eq!(
            client.status(AssocId::FUTURE).unwrap().state,
            AssocState::Established
        );

        let info = SendInfo {
            sid: 1,
            ppid: Ppid::DIAMETER,
            ..Default::default()
        };
        client
            .send_msg(&diameter::cer("client.example.com", 5, 0x50), &info)
            .unwrap();

        let mut buf = vec![0u8; 4096];
        let (len, rcv) = recv_data_blocking(&client, &mut buf);
        assert_eq!(rcv.sid, 1);
        assert_eq!(rcv.ppid, Ppid::DIAMETER);
        let cea = diameter::parse_header(&buf[..len]);
        assert!(!cea.request);
        assert_eq!(cea.code, diameter::CAPABILITIES_EXCHANGE);
        assert_eq!((cea.hbh, cea.e2e), (5, 0x50));
        assert_eq!(
            diameter::result_code(&buf[..len]),
            Some(diameter::DIAMETER_SUCCESS)
        );
    });

    let (server, peer) = listener.accept().unwrap();
    let server = guarded(server);
    assert_eq!(peer.ip(), server_addr.ip());

    let mut buf = vec![0u8; 4096];
    let (len, rcv) = recv_data_blocking(&server, &mut buf);
    assert_eq!(rcv.sid, 1);
    assert_eq!(rcv.ppid, Ppid::DIAMETER);
    let cer = diameter::parse_header(&buf[..len]);
    assert!(cer.request);
    assert_eq!(
        diameter::find_avp(&buf[..len], diameter::ORIGIN_HOST).unwrap(),
        b"client.example.com"
    );

    server
        .send_msg(
            &diameter::cea(cer.hbh, cer.e2e),
            &SendInfo {
                sid: 1,
                ppid: Ppid::DIAMETER,
                ..Default::default()
            },
        )
        .unwrap();

    client_thread.join().unwrap();
}

/// `set_recv_timeout` turns a blocking recv into a bounded wait that fails
/// with `WouldBlock`, and the socket keeps working afterwards.
#[test]
fn recv_timeout_semantics() {
    if !sctp_available() {
        return;
    }

    let listener = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    listener.bind(&localhost(0)).unwrap();
    listener.listen(8).unwrap();

    let client = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    // The handshake is completed by the listening socket's kernel side, so
    // a single thread can connect first and accept afterwards.
    client.connect(&listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();

    // Zero durations are rejected, matching std::net.
    assert!(server.set_recv_timeout(Some(Duration::ZERO)).is_err());

    // Getter roundtrip.
    server
        .set_recv_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert_eq!(
        server.recv_timeout().unwrap(),
        Some(Duration::from_millis(100))
    );
    server
        .set_send_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    assert_eq!(server.send_timeout().unwrap(), Some(Duration::from_secs(3)));

    // No data pending: recv must give up with WouldBlock after ~100 ms.
    let mut buf = vec![0u8; 4096];
    let start = Instant::now();
    let err = server.recv_msg(&mut buf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(90) && elapsed < Duration::from_secs(5),
        "timeout fired after {elapsed:?}"
    );

    // Clearing restores block-forever semantics (observed via the getter).
    server.set_recv_timeout(None).unwrap();
    assert_eq!(server.recv_timeout().unwrap(), None);
    server
        .set_recv_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    // The socket still moves data after a timeout.
    client
        .send_msg(
            &diameter::dwr("client.example.com", 1, 2),
            &SendInfo {
                ppid: Ppid::DIAMETER,
                ..Default::default()
            },
        )
        .unwrap();
    let (len, _) = recv_data_blocking(&server, &mut buf);
    assert_eq!(
        diameter::parse_header(&buf[..len]).code,
        diameter::DEVICE_WATCHDOG
    );
}

/// One-to-many endpoints driven entirely from one thread: implicit
/// association setup by an M3UA ASP Up, COMM_UP notifications on both
/// sides, and a reply addressed by association id.
#[test]
fn blocking_one_to_many() {
    if !sctp_available() {
        return;
    }

    let server = guarded(SctpSocket::new(Family::Ipv4, Style::OneToMany).unwrap());
    server.subscribe_events(&[EventType::AssocChange]).unwrap();
    server.bind(&localhost(0)).unwrap();
    server.listen(8).unwrap();
    let server_addr = server.local_addr().unwrap();

    let client = guarded(SctpSocket::new(Family::Ipv4, Style::OneToMany).unwrap());
    client.subscribe_events(&[EventType::AssocChange]).unwrap();

    let info = SendInfo {
        sid: 0,
        ppid: Ppid::M3UA,
        ..Default::default()
    };
    client
        .send_msg_to(&m3ua::ASPUP, &server_addr, &info)
        .unwrap();

    // Client observes COMM_UP for the association it implicitly created.
    let mut buf = vec![0u8; 4096];
    let client_assoc = loop {
        if let RecvMsg::Notification(Notification::AssocChange(ac)) =
            client.recv_msg(&mut buf).unwrap()
        {
            assert_eq!(ac.state, AssocChangeState::CommUp);
            break ac.assoc_id;
        }
    };

    // Server: COMM_UP first, then the ASP Up, with matching assoc ids.
    let mut server_assoc = None;
    let (len, rcv) = loop {
        match server.recv_msg_from(&mut buf).unwrap() {
            (RecvMsg::Notification(Notification::AssocChange(ac)), _) => {
                assert_eq!(ac.state, AssocChangeState::CommUp);
                server_assoc = Some(ac.assoc_id);
            }
            (RecvMsg::Data { len, info, .. }, from) => {
                assert!(from.is_some());
                break (len, info.unwrap());
            }
            (RecvMsg::Notification(_), _) => {}
        }
    };
    assert_eq!(&buf[..len], m3ua::ASPUP);
    assert_eq!(rcv.ppid, Ppid::M3UA);
    let server_assoc = server_assoc.expect("COMM_UP must precede data");
    assert_eq!(rcv.assoc_id, server_assoc);

    server
        .send_msg(
            &m3ua::ASPUP_ACK,
            &SendInfo {
                ppid: Ppid::M3UA,
                assoc_id: server_assoc,
                ..Default::default()
            },
        )
        .unwrap();
    loop {
        if let RecvMsg::Data { len, info, .. } = client.recv_msg(&mut buf).unwrap() {
            assert_eq!(&buf[..len], m3ua::ASPUP_ACK);
            assert_eq!(info.unwrap().assoc_id, client_assoc);
            break;
        }
    }
}

/// Thread-per-connection server: one listening socket, several client
/// threads connecting concurrently, one handler thread per accepted
/// association.
#[test]
fn thread_per_connection_server() {
    if !sctp_available() {
        return;
    }
    const N: u32 = 4;

    let listener = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    listener.bind(&localhost(0)).unwrap();
    listener.listen(8).unwrap();
    let server_addr = listener.local_addr().unwrap();

    let clients: Vec<_> = (0..N)
        .map(|i| {
            thread::spawn(move || {
                let client = guarded(SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap());
                client.connectx(&[server_addr]).unwrap();
                let host = format!("client{i}.example.com");
                let info = SendInfo {
                    ppid: Ppid::DIAMETER,
                    ..Default::default()
                };
                client
                    .send_msg(&diameter::cer(&host, i, 0x7000 + i), &info)
                    .unwrap();

                let mut buf = vec![0u8; 4096];
                let (len, _) = recv_data_blocking(&client, &mut buf);
                let cea = diameter::parse_header(&buf[..len]);
                assert!(!cea.request);
                // Identifier echo doubles as the isolation check.
                assert_eq!((cea.hbh, cea.e2e), (i, 0x7000 + i));
                assert_eq!(
                    diameter::result_code(&buf[..len]),
                    Some(diameter::DIAMETER_SUCCESS)
                );
            })
        })
        .collect();

    let mut handlers = Vec::new();
    for _ in 0..N {
        let (stream, _) = listener.accept().unwrap();
        let stream = guarded(stream);
        handlers.push(thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            let (len, _) = recv_data_blocking(&stream, &mut buf);
            let cer = diameter::parse_header(&buf[..len]);
            assert!(cer.request);
            assert_eq!(cer.code, diameter::CAPABILITIES_EXCHANGE);
            assert_eq!(
                diameter::find_avp(&buf[..len], diameter::ORIGIN_HOST).unwrap(),
                format!("client{}.example.com", cer.hbh).into_bytes()
            );
            stream
                .send_msg(
                    &diameter::cea(cer.hbh, cer.e2e),
                    &SendInfo {
                        ppid: Ppid::DIAMETER,
                        ..Default::default()
                    },
                )
                .unwrap();
            cer.hbh
        }));
    }

    let mut ids: Vec<u32> = handlers.into_iter().map(|h| h.join().unwrap()).collect();
    ids.sort_unstable();
    assert_eq!(ids, (0..N).collect::<Vec<_>>());
    for c in clients {
        c.join().unwrap();
    }
}

/// Socket option get/set roundtrips (no association involved).
#[test]
fn socket_options_roundtrip() {
    if !sctp_available() {
        return;
    }

    let sock = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    sock.set_nodelay(true).unwrap();
    assert!(sock.nodelay().unwrap());

    // Stay under net.core.{r,w}mem_max (208 KiB by default) so the request
    // is not silently capped; the kernel stores (at least) double the value.
    sock.set_recv_buffer_size(64 * 1024).unwrap();
    assert!(sock.recv_buffer_size().unwrap() >= 64 * 1024);
    sock.set_send_buffer_size(64 * 1024).unwrap();
    assert!(sock.send_buffer_size().unwrap() >= 64 * 1024);

    let send_size = sock.send_buffer_size().unwrap();
    let recv_size = sock.recv_buffer_size().unwrap();
    let too_large = usize::try_from(i32::MAX).unwrap() + 1;
    assert_eq!(
        sock.set_send_buffer_size(too_large).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        sock.set_recv_buffer_size(usize::MAX).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(sock.send_buffer_size().unwrap(), send_size);
    assert_eq!(sock.recv_buffer_size().unwrap(), recv_size);

    sock.set_recv_timeout(Some(Duration::from_nanos(1)))
        .unwrap();
    sock.set_send_timeout(Some(Duration::from_nanos(1)))
        .unwrap();
    assert!(sock.recv_timeout().unwrap().unwrap() >= Duration::from_micros(1));
    assert!(sock.send_timeout().unwrap().unwrap() >= Duration::from_micros(1));

    let init = InitParams {
        num_ostreams: 17,
        max_instreams: 33,
        ..Default::default()
    };
    sock.set_init_params(&init).unwrap();
    let got = sock.init_params().unwrap();
    assert_eq!(got.num_ostreams, 17);
    assert_eq!(got.max_instreams, 33);

    // RTO bounds roundtrip (endpoint defaults; milliseconds).
    let rto = RtoInfo {
        initial: 500,
        max: 2000,
        min: 200,
    };
    sock.set_rto_info(AssocId::FUTURE, &rto).unwrap();
    assert_eq!(sock.rto_info(AssocId::FUTURE).unwrap(), rto);

    // Event subscription toggles both ways.
    sock.subscribe_event(EventType::PeerAddrChange, true)
        .unwrap();
    sock.subscribe_event(EventType::PeerAddrChange, false)
        .unwrap();

    // Autoclose is a one-to-many-only option.
    let ep = SctpSocket::new(Family::Ipv4, Style::OneToMany).unwrap();
    ep.set_autoclose(30).unwrap();
    assert!(
        sock.set_autoclose(30).is_err(),
        "autoclose must be rejected on one-to-one"
    );
}

/// bindx add/remove drives the endpoint's local address list, observable
/// via local_addrs(). Uses two loopback addresses (127.0.0.1 / 127.0.0.2).
#[test]
fn bindx_multihoming() {
    if !sctp_available() {
        return;
    }

    let sock = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    // First bindx picks an ephemeral port; further addresses must reuse it.
    sock.bindx_add(&[localhost(0)]).unwrap();
    let port = sock.local_addr().unwrap().port();
    let second: SocketAddr = format!("127.0.0.2:{port}").parse().unwrap();

    sock.bindx_add(&[second]).unwrap();
    let addrs = sock.local_addrs(AssocId::FUTURE).unwrap();
    assert_eq!(addrs.len(), 2, "expected two bound addresses: {addrs:?}");
    assert!(addrs.contains(&localhost(port)));
    assert!(addrs.contains(&second));

    sock.bindx_remove(&[second]).unwrap();
    let addrs = sock.local_addrs(AssocId::FUTURE).unwrap();
    assert_eq!(addrs, vec![localhost(port)]);
}

/// A notification larger than the receive buffer must be reassembled
/// internally and returned whole — not error out and desynchronize the
/// stream (the shutdown notification is 12 bytes; the buffer holds 8).
#[test]
fn notification_reassembled_with_tiny_buffer() {
    if !sctp_available() {
        return;
    }

    let listener = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    listener.bind(&localhost(0)).unwrap();
    listener.listen(8).unwrap();

    let client = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    client.connect(&listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let server = guarded(server);
    server
        .subscribe_events(&[EventType::Shutdown, EventType::AssocChange])
        .unwrap();

    client.shutdown(std::net::Shutdown::Write).unwrap();

    let mut tiny = [0u8; 8];
    let mut saw_shutdown = false;
    loop {
        match server.recv_msg(&mut tiny).unwrap() {
            RecvMsg::Notification(Notification::Shutdown(_)) => saw_shutdown = true,
            RecvMsg::Notification(Notification::AssocChange(ac))
                if ac.state == AssocChangeState::ShutdownComplete =>
            {
                break;
            }
            RecvMsg::Data { len: 0, .. } => break,
            _ => {}
        }
    }
    assert!(
        saw_shutdown,
        "shutdown notification must survive reassembly"
    );
}

/// Blocking connect to a closed port fails with ECONNREFUSED.
#[test]
fn connect_refused_blocking() {
    if !sctp_available() {
        return;
    }

    let probe = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    probe.bind(&localhost(0)).unwrap();
    let dead_addr = probe.local_addr().unwrap();
    drop(probe);

    let client = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    let err = client
        .connectx(&[dead_addr])
        .expect_err("connect to a closed port must fail");
    assert_eq!(
        err.raw_os_error(),
        Some(111),
        "expected ECONNREFUSED: {err:?}"
    );
}

/// A genuinely multi-homed association (two loopback paths on both sides):
/// address enumeration, per-path state, and per-path parameter tuning.
#[test]
fn multihomed_two_paths() {
    if !sctp_available() {
        return;
    }

    // Server bound to 127.0.0.1 and 127.0.0.2 on one port.
    let listener = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    listener.bindx_add(&[localhost(0)]).unwrap();
    let s_port = listener.local_addr().unwrap().port();
    let s_addr2: SocketAddr = format!("127.0.0.2:{s_port}").parse().unwrap();
    listener.bindx_add(&[s_addr2]).unwrap();
    listener.listen(8).unwrap();

    // Client likewise; both its addresses are announced in the INIT.
    let client = guarded(SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap());
    client.bindx_add(&[localhost(0)]).unwrap();
    let c_port = client.local_addr().unwrap().port();
    let c_addr2: SocketAddr = format!("127.0.0.2:{c_port}").parse().unwrap();
    client.bindx_add(&[c_addr2]).unwrap();

    client.connectx(&[localhost(s_port), s_addr2]).unwrap();
    let (server, _) = listener.accept().unwrap();
    let server = guarded(server);

    // Both sides must see both paths of the peer.
    let client_view = client.peer_addrs(AssocId::FUTURE).unwrap();
    assert_eq!(
        client
            .assoc_info(AssocId::FUTURE)
            .unwrap()
            .number_peer_destinations,
        2
    );
    assert_eq!(
        client_view.len(),
        2,
        "client should see two peer paths: {client_view:?}"
    );
    assert!(client_view.contains(&localhost(s_port)));
    assert!(client_view.contains(&s_addr2));

    let server_view = server.peer_addrs(AssocId::FUTURE).unwrap();
    assert_eq!(
        server_view.len(),
        2,
        "server should see two peer paths: {server_view:?}"
    );
    assert!(server_view.contains(&localhost(c_port)));
    assert!(server_view.contains(&c_addr2));

    let id = client.status(AssocId::FUTURE).unwrap().assoc_id;
    assert_eq!(client.peer_addrs(id).unwrap(), client_view);
    assert_eq!(client.local_addrs(id).unwrap().len(), 2);
    assert_eq!(client.status(id).unwrap().state, AssocState::Established);
    for path in &client_view {
        assert_eq!(
            client.peer_addr_info(id, path).unwrap().address,
            Some(*path)
        );
    }

    // Per-path state: the primary is active; the alternate path may still
    // be unconfirmed until a heartbeat completes.
    use lksctp::PeerAddrState;
    let primary = client.status(AssocId::FUTURE).unwrap().primary;
    assert_eq!(primary.state, PeerAddrState::Active);
    for path in &client_view {
        let info = client.peer_addr_info(AssocId::FUTURE, path).unwrap();
        assert!(
            matches!(
                info.state,
                PeerAddrState::Active | PeerAddrState::Unconfirmed
            ),
            "unexpected path state for {path}: {info:?}"
        );
        assert!(info.mtu > 0);
    }

    // Tune per-path parameters on the alternate path and read them back.
    let params = lksctp::PeerAddrParams {
        hb_interval: 5_000,
        path_max_rxt: 3,
        flags: lksctp::SppFlags::HB_ENABLE,
        ..Default::default()
    };
    client
        .set_peer_addr_params(AssocId::FUTURE, Some(&s_addr2), &params)
        .unwrap();
    let got = client
        .peer_addr_params(AssocId::FUTURE, Some(&s_addr2))
        .unwrap();
    assert_eq!(got.hb_interval, 5_000);
    assert_eq!(got.path_max_rxt, 3);
    assert!(got.flags.contains(lksctp::SppFlags::HB_ENABLE));

    let path_limit: u16 = client_view
        .iter()
        .map(|addr| {
            client
                .peer_addr_params(AssocId::FUTURE, Some(addr))
                .unwrap()
                .path_max_rxt
        })
        .sum();
    assert!(
        client
            .set_assoc_info(
                AssocId::FUTURE,
                &AssocInfo {
                    asocmaxrxt: path_limit + 1,
                    ..Default::default()
                }
            )
            .is_err()
    );
    client
        .set_assoc_info(
            AssocId::FUTURE,
            &AssocInfo {
                asocmaxrxt: path_limit,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        client.assoc_info(AssocId::FUTURE).unwrap().asocmaxrxt,
        path_limit
    );

    // Data still flows over the multi-homed association.
    client
        .send_msg(
            &m3ua::ASPUP,
            &SendInfo {
                ppid: Ppid::M3UA,
                ..Default::default()
            },
        )
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let (len, _) = recv_data_blocking(&server, &mut buf);
    assert_eq!(&buf[..len], m3ua::ASPUP);
}

/// A connected one-to-one pair with `streams` streams in each direction;
/// returns `(client, server)`.
fn connected_pair(streams: u16) -> (SctpSocket, SctpSocket) {
    let params = InitParams {
        num_ostreams: streams,
        max_instreams: streams,
        ..Default::default()
    };
    let listener = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    listener.set_init_params(&params).unwrap();
    listener.bind(&localhost(0)).unwrap();
    listener.listen(8).unwrap();
    let client = guarded(SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap());
    client.set_init_params(&params).unwrap();
    client.connectx(&[listener.local_addr().unwrap()]).unwrap();
    let (server, _) = listener.accept().unwrap();
    (client, guarded(server))
}

/// `send_mmsg` delivers each message with its own `SendInfo`, and
/// `recv_mmsg` returns them in order with their metadata and buffer index.
#[test]
fn batch_send_and_receive() {
    if !sctp_available() {
        return;
    }
    let (client, server) = connected_pair(8);

    let payloads: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i; 100 + i as usize]).collect();
    let msgs: Vec<SendMsg<'_>> = payloads
        .iter()
        .enumerate()
        .map(|(i, p)| {
            SendMsg::new(
                p,
                SendInfo {
                    sid: (i % 8) as u16,
                    ppid: Ppid(1000 + i as u32),
                    ..Default::default()
                },
            )
        })
        .collect();
    let mut sent = 0;
    while sent < msgs.len() {
        let n = client.send_mmsg(&msgs[sent..]).unwrap();
        assert!(n > 0);
        sent += n;
    }
    assert_eq!(client.send_mmsg(&[]).unwrap(), 0);

    let mut bufs = vec![vec![0u8; 4096]; 6];
    let mut entries: Vec<RecvEntry> = Vec::new();
    let mut received = Vec::new();
    while received.len() < payloads.len() {
        let n = server.recv_mmsg(&mut bufs, &mut entries).unwrap();
        assert!(n >= 1 && n <= bufs.len());
        assert_eq!(n, entries.len());
        let mut last_index = None;
        for entry in &entries {
            assert!(last_index.is_none_or(|l| entry.buf_index > l));
            last_index = Some(entry.buf_index);
            assert!(entry.from.is_some());
            match &entry.msg {
                RecvMsg::Data { len, info, eor } => {
                    assert!(*eor);
                    let info = info.expect("rcvinfo enabled by default");
                    received.push((bufs[entry.buf_index][..*len].to_vec(), info));
                }
                RecvMsg::Notification(n) => panic!("unexpected notification {n:?}"),
            }
        }
    }

    // Per-stream order is guaranteed; check each stream's subsequence.
    for sid in 0..8u16 {
        let expected: Vec<usize> = (0..payloads.len())
            .filter(|i| i % 8 == sid as usize)
            .collect();
        let got: Vec<&(Vec<u8>, lksctp::RcvInfo)> = received
            .iter()
            .filter(|(_, info)| info.sid == sid)
            .collect();
        assert_eq!(got.len(), expected.len());
        for (i, (data, info)) in expected.iter().zip(got) {
            assert_eq!(data, &payloads[*i]);
            assert_eq!(info.ppid, Ppid(1000 + *i as u32));
        }
    }

    // An empty buffer list receives nothing and does not block.
    let mut none: [Vec<u8>; 0] = [];
    assert_eq!(server.recv_mmsg(&mut none, &mut entries).unwrap(), 0);
    assert!(entries.is_empty());
}

/// What [`drain_split`] observed.
struct SplitOutcome {
    data: Vec<u8>,
    saw_shutdown: bool,
    /// Some entry skipped buffer indices (a notification joined in-batch).
    saw_merged: bool,
}

/// Sends a 20-byte message and shuts the client down, then batch-receives
/// everything on the server with 8-byte buffers: the message spans three
/// buffers, and the shutdown (12 bytes) and association-change (20 bytes)
/// notifications span several each. With `settle`, waits for the whole
/// sequence to be queued before the first receive.
fn drain_split<const N: usize>(settle: bool) -> Option<SplitOutcome> {
    if !sctp_available() {
        return None;
    }
    let (client, server) = connected_pair(1);
    server
        .subscribe_events(&[EventType::Shutdown, EventType::AssocChange])
        .unwrap();
    let payload: Vec<u8> = (0..20u8).collect();
    client.send_msg(&payload, &SendInfo::default()).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    if settle {
        thread::sleep(Duration::from_millis(200));
    }

    let mut bufs = [[0u8; 8]; N];
    let mut entries = Vec::new();
    let mut out = SplitOutcome {
        data: Vec::new(),
        saw_shutdown: false,
        saw_merged: false,
    };
    'outer: loop {
        server.recv_mmsg(&mut bufs, &mut entries).unwrap();
        for (k, entry) in entries.iter().enumerate() {
            if let Some(next) = entries.get(k + 1) {
                // Only a reassembled notification spans several buffers.
                if next.buf_index > entry.buf_index + 1 {
                    assert!(matches!(entry.msg, RecvMsg::Notification(_)));
                    out.saw_merged = true;
                }
            }
            match &entry.msg {
                RecvMsg::Data {
                    len: 0, info: None, ..
                } => {
                    assert_eq!(k + 1, entries.len(), "EOF must end the batch");
                    break 'outer;
                }
                RecvMsg::Data { len, eor, .. } => {
                    out.data.extend_from_slice(&bufs[entry.buf_index][..*len]);
                    assert_eq!(*eor, out.data.len() == payload.len());
                }
                RecvMsg::Notification(Notification::Shutdown(_)) => out.saw_shutdown = true,
                RecvMsg::Notification(Notification::AssocChange(ac))
                    if ac.state == AssocChangeState::ShutdownComplete =>
                {
                    break 'outer;
                }
                RecvMsg::Notification(_) => {}
            }
        }
    }
    assert_eq!(out.data, payload);
    assert!(
        out.saw_shutdown,
        "shutdown notification must survive reassembly"
    );
    Some(out)
}

/// With everything queued, a notification larger than one buffer is joined
/// from the following buffers of the same batch, a data message larger
/// than its buffer continues in the next one, and EOF ends the batch.
#[test]
fn batch_receive_joins_split_notification_in_batch() {
    if let Some(out) = drain_split::<16>(true) {
        assert!(out.saw_merged, "the shutdown event must span two buffers");
    }
}

/// With a single buffer per batch, a split notification is completed from
/// the socket after the batch ends.
#[test]
fn batch_receive_completes_split_notification_after_batch() {
    if let Some(out) = drain_split::<1>(false) {
        assert!(!out.saw_merged);
    }
}

/// On one-to-many sockets each batched message can carry its own peer
/// address, and received entries report the sender and association.
#[test]
fn batch_one_to_many_addresses() {
    if !sctp_available() {
        return;
    }
    let server = guarded(SctpSocket::new(Family::Ipv4, Style::OneToMany).unwrap());
    server.bind(&localhost(0)).unwrap();
    server.listen(8).unwrap();
    let server_addr = server.local_addr().unwrap();

    let clients: Vec<SctpSocket> = (0..3)
        .map(|_| guarded(SctpSocket::new(Family::Ipv4, Style::OneToMany).unwrap()))
        .collect();
    for (i, c) in clients.iter().enumerate() {
        let body = [i as u8; 4];
        let info = SendInfo {
            ppid: Ppid(i as u32),
            ..Default::default()
        };
        let msgs = [
            SendMsg::to(&body, server_addr, info),
            SendMsg::to(&body, server_addr, info),
        ];
        assert_eq!(msgs[0].addr(), Some(server_addr));
        let mut sent = 0;
        while sent < msgs.len() {
            sent += c.send_mmsg(&msgs[sent..]).unwrap();
        }
    }

    let client_ports: Vec<u16> = clients
        .iter()
        .map(|c| c.local_addr().unwrap().port())
        .collect();
    let mut bufs = vec![vec![0u8; 1024]; 8];
    let mut entries = Vec::new();
    let mut per_client = [0usize; 3];
    let mut assoc_of = [None; 3];
    while per_client.iter().sum::<usize>() < 6 {
        server.recv_mmsg(&mut bufs, &mut entries).unwrap();
        for entry in &entries {
            let RecvMsg::Data { len, info, .. } = &entry.msg else {
                continue;
            };
            let info = info.unwrap();
            let i = info.ppid.0 as usize;
            assert_eq!(&bufs[entry.buf_index][..*len], &[i as u8; 4]);
            let from = entry.from.expect("one-to-many reports the sender");
            assert_eq!(from.port(), client_ports[i]);
            assert_eq!(*assoc_of[i].get_or_insert(info.assoc_id), info.assoc_id);
            per_client[i] += 1;
        }
    }
    assert_eq!(per_client, [2, 2, 2]);
    let ids: std::collections::HashSet<_> = assoc_of.iter().map(|a| a.unwrap()).collect();
    assert_eq!(ids.len(), 3);
}

/// With nothing queued, a batch receive honors the receive timeout like
/// `recv_msg`, and a non-blocking batch send/receive on an empty queue
/// reports `WouldBlock`.
#[test]
fn batch_receive_timeout_and_nonblocking() {
    if !sctp_available() {
        return;
    }
    let (client, server) = connected_pair(1);
    server
        .set_recv_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut bufs = vec![vec![0u8; 64]; 4];
    let mut entries = Vec::new();
    let start = Instant::now();
    let err = server.recv_mmsg(&mut bufs, &mut entries).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    assert!(start.elapsed() >= Duration::from_millis(90));

    server.set_nonblocking(true).unwrap();
    let err = server.recv_mmsg(&mut bufs, &mut entries).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

    // Fill the client's send buffer: a non-blocking batch send stops early.
    client.set_nonblocking(true).unwrap();
    client.set_send_buffer_size(4096).unwrap();
    let big = vec![0u8; 1024];
    let msgs = vec![SendMsg::new(&big, SendInfo::default()); 256];
    let mut total = 0;
    loop {
        match client.send_mmsg(&msgs) {
            Ok(n) => {
                assert!(n > 0);
                total += n;
                if n < msgs.len() {
                    break;
                }
            }
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
                break;
            }
        }
        assert!(total < 100_000, "send buffer never filled");
    }
}

/// Receives `count` data messages with `recv_mmsg`, returning
/// `(payload, from)` pairs in arrival order.
fn recv_batch_data(sock: &SctpSocket, count: usize) -> Vec<(Vec<u8>, Option<SocketAddr>)> {
    let mut bufs = vec![vec![0u8; 256]; 16];
    let mut entries = Vec::new();
    let mut got = Vec::new();
    while got.len() < count {
        sock.recv_mmsg(&mut bufs, &mut entries).unwrap();
        for e in &entries {
            if let RecvMsg::Data { len, .. } = e.msg {
                got.push((bufs[e.buf_index][..len].to_vec(), e.from));
            }
        }
    }
    got
}

/// As documented: a failure after the first message ends the batch with
/// the count sent so far, and resending the rest reports the error.
#[test]
fn batch_send_partial_failure() {
    if !sctp_available() {
        return;
    }
    let (client, server) = connected_pair(2);
    let bad = SendInfo {
        sid: 100, // beyond the two negotiated streams
        ..Default::default()
    };
    let msgs = [
        SendMsg::new(b"ok", SendInfo::default()),
        SendMsg::new(b"bad", bad),
        SendMsg::new(b"never", SendInfo::default()),
    ];
    assert_eq!(client.send_mmsg(&msgs).unwrap(), 1);
    let err = client.send_mmsg(&msgs[1..]).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc_einval()));
    assert_eq!(recv_batch_data(&server, 1)[0].0, b"ok");
}

fn libc_einval() -> i32 {
    22 // EINVAL on Linux
}

/// One batch may carry a different destination per message, and a reused
/// slot never keeps the previous call's address.
#[test]
fn batch_send_mixed_destinations() {
    if !sctp_available() {
        return;
    }
    let servers: Vec<SctpSocket> = (0..2)
        .map(|_| {
            let s = guarded(SctpSocket::new(Family::Ipv4, Style::OneToMany).unwrap());
            s.bind(&localhost(0)).unwrap();
            s.listen(8).unwrap();
            s
        })
        .collect();
    let [a, b] = [0, 1].map(|i| servers[i].local_addr().unwrap());
    let client = guarded(SctpSocket::new(Family::Ipv4, Style::OneToMany).unwrap());
    let info = SendInfo::default();

    let batches: [&[SendMsg<'_>]; 2] = [
        &[
            SendMsg::to(b"a1", a, info),
            SendMsg::to(b"b1", b, info),
            SendMsg::to(b"a2", a, info),
            SendMsg::to(b"b2", b, info),
        ],
        // Fewer entries, destinations swapped against the slots above.
        &[SendMsg::to(b"b3", b, info), SendMsg::to(b"a3", a, info)],
    ];
    for msgs in batches {
        let mut sent = 0;
        while sent < msgs.len() {
            sent += client.send_mmsg(&msgs[sent..]).unwrap();
        }
    }

    let port = client.local_addr().unwrap().port();
    for (server, expected) in servers.iter().zip([["a1", "a2", "a3"], ["b1", "b2", "b3"]]) {
        let got = recv_batch_data(server, 3);
        let payloads: Vec<&[u8]> = got.iter().map(|(p, _)| p.as_slice()).collect();
        assert_eq!(payloads, expected.map(str::as_bytes));
        assert!(got.iter().all(|(_, from)| from.unwrap().port() == port));
    }
}

/// A batch larger than the kernel limit submits exactly 1024 messages on a
/// blocking socket; the rest go in the next call.
#[test]
fn batch_send_caps_at_kernel_limit() {
    if !sctp_available() {
        return;
    }
    const TOTAL: usize = 1100;
    let (client, server) = connected_pair(1);
    client.set_nodelay(true).unwrap();
    let receiver = thread::spawn(move || {
        let got = recv_batch_data(&server, TOTAL);
        for (i, (payload, _)) in got.iter().enumerate() {
            assert_eq!(payload[..], (i as u32).to_be_bytes());
        }
    });
    let payloads: Vec<[u8; 4]> = (0..TOTAL as u32).map(u32::to_be_bytes).collect();
    let msgs: Vec<SendMsg<'_>> = payloads
        .iter()
        .map(|p| SendMsg::new(p, SendInfo::default()))
        .collect();
    assert_eq!(client.send_mmsg(&msgs).unwrap(), 1024);
    assert_eq!(client.send_mmsg(&msgs[1024..]).unwrap(), TOTAL - 1024);
    receiver.join().unwrap();
}

/// Batch I/O over IPv6, including the `sockaddr_in6` sender address.
#[test]
fn batch_ipv6_addresses() {
    if !sctp_ipv6_available() {
        return;
    }
    let loopback: SocketAddr = "[::1]:0".parse().unwrap();
    let server = guarded(SctpSocket::new(Family::Ipv6, Style::OneToMany).unwrap());
    server.bind(&loopback).unwrap();
    server.listen(8).unwrap();
    let dest = server.local_addr().unwrap();
    let client = guarded(SctpSocket::new(Family::Ipv6, Style::OneToMany).unwrap());
    let info = SendInfo::default();
    let msgs = [
        SendMsg::to(b"v6-1", dest, info),
        SendMsg::to(b"v6-2", dest, info),
    ];
    let mut sent = 0;
    while sent < msgs.len() {
        sent += client.send_mmsg(&msgs[sent..]).unwrap();
    }
    let got = recv_batch_data(&server, 2);
    let port = client.local_addr().unwrap().port();
    for ((payload, from), expected) in got.iter().zip([b"v6-1", b"v6-2"]) {
        assert_eq!(payload, expected);
        let from = from.unwrap();
        assert!(from.is_ipv6(), "{from}");
        assert_eq!(from.port(), port);
    }
}
