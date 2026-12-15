//! Guards the data path against heap allocation: once warmed up, sending
//! and receiving data messages (single or batched) must not allocate.
//! A counting global allocator tallies allocations per thread, so other
//! test threads do not disturb the count. Linux with kernel SCTP only.

#![cfg(target_os = "linux")]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::thread;

use common::{localhost, sctp_available};
use lksctp::{Family, RecvEntry, RecvMsg, SctpSocket, SendInfo, SendMsg, Style};

struct Counting;

thread_local! {
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

fn count() {
    // `try_with`: allocations during thread teardown are not counted.
    let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn allocs() -> usize {
    ALLOCS.with(Cell::get)
}

/// `(client, server)` of a connected one-to-one pair with `SCTP_NODELAY`.
fn pair() -> (SctpSocket, SctpSocket) {
    let listener = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    listener.bind(&localhost(0)).unwrap();
    listener.listen(1).unwrap();
    let client = SctpSocket::new(Family::Ipv4, Style::OneToOne).unwrap();
    client.connectx(&[listener.local_addr().unwrap()]).unwrap();
    let (server, _) = listener.accept().unwrap();
    for s in [&client, &server] {
        // Small request/response rounds would otherwise wait on Nagle
        // bundling and delayed SACKs.
        s.set_nodelay(true).unwrap();
        s.set_recv_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        s.set_send_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
    }
    (client, server)
}

/// Sends `msgs` with `send_mmsg` and receives them all with `recv_mmsg`,
/// returning how many data messages arrived.
fn batch_round(
    client: &SctpSocket,
    server: &SctpSocket,
    msgs: &[SendMsg<'_>],
    bufs: &mut [Vec<u8>],
    out: &mut Vec<RecvEntry>,
) -> usize {
    let mut sent = 0;
    while sent < msgs.len() {
        sent += client.send_mmsg(&msgs[sent..]).unwrap();
    }
    let mut got = 0;
    while got < msgs.len() {
        server.recv_mmsg(bufs, out).unwrap();
        for e in out.iter() {
            assert!(matches!(e.msg, RecvMsg::Data { eor: true, .. }), "{e:?}");
            got += 1;
        }
    }
    got
}

#[test]
fn data_path_does_not_allocate_once_warm() {
    if !sctp_available() {
        return;
    }
    let (client, server) = pair();
    let payload = [7u8; 200];
    let info = SendInfo::default();
    let msgs: Vec<SendMsg<'_>> = (0..16).map(|_| SendMsg::new(&payload, info)).collect();
    let mut bufs = vec![vec![0u8; 512]; 16];
    let mut out: Vec<RecvEntry> = Vec::with_capacity(bufs.len());
    let mut buf = [0u8; 512];

    // Warm-up grows this thread's batch scratch to the largest size used;
    // that it registers proves the counter works.
    let start = allocs();
    batch_round(&client, &server, &msgs, &mut bufs, &mut out);
    assert!(allocs() > start, "allocation counter is not counting");

    let before = allocs();
    for round in 0..50 {
        // Vary the batch size to cover reuse of a larger scratch.
        let n = 1 + round % msgs.len();
        assert_eq!(
            batch_round(&client, &server, &msgs[..n], &mut bufs, &mut out),
            n
        );
        assert_eq!(client.send_msg(&payload, &info).unwrap(), payload.len());
        assert!(matches!(
            server.recv_msg(&mut buf).unwrap(),
            RecvMsg::Data { len: 200, .. }
        ));
    }
    assert_eq!(allocs() - before, 0, "data path allocated");
}

/// Many threads batch at once, each through its own scratch, with batch
/// sizes changing every round; every payload must arrive intact and in
/// order.
#[test]
fn concurrent_batches_keep_their_data() {
    if !sctp_available() {
        return;
    }
    let workers: Vec<_> = (0..8u8)
        .map(|w| {
            thread::spawn(move || {
                let (client, server) = pair();
                let payloads: Vec<Vec<u8>> =
                    (0..32u8).map(|i| vec![w ^ i; 64 + i as usize]).collect();
                let info = SendInfo::default();
                let msgs: Vec<SendMsg<'_>> =
                    payloads.iter().map(|p| SendMsg::new(p, info)).collect();
                let mut out = Vec::new();
                for round in 0..20 {
                    let n = 1 + (round * 7 + w as usize) % msgs.len();
                    let mut bufs = vec![vec![0u8; 128]; 1 + round % 9];
                    let mut sent = 0;
                    while sent < n {
                        sent += client.send_mmsg(&msgs[sent..n]).unwrap();
                    }
                    let mut next = 0;
                    while next < n {
                        server.recv_mmsg(&mut bufs, &mut out).unwrap();
                        for e in &out {
                            let RecvMsg::Data { len, .. } = e.msg else {
                                panic!("unexpected {e:?}");
                            };
                            assert_eq!(bufs[e.buf_index][..len], payloads[next][..]);
                            next += 1;
                        }
                    }
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
}
