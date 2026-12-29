use crate::{transfer_client::*, transfer_source::*};
use moondrop_core::protocol::*;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Cursor, Read},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

#[derive(Default)]
struct Source {
    caps: SourceCapabilities,
    size: Option<u64>,
    opens: AtomicUsize,
    changes: bool,
}
impl TransferSource for Source {
    fn capabilities(&self) -> SourceCapabilities {
        self.caps
    }
    fn size(&self) -> Option<u64> {
        self.size
    }
    fn open(&self) -> io::Result<SourceReader> {
        let i = self.opens.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Cursor::new(if i > 0 && self.changes {
            b"abd"
        } else {
            b"abc"
        })))
    }
}
fn limits(n: u64) -> ScanLimits {
    ScanLimits {
        max_bytes: n,
        deadline: Instant::now() + Duration::from_secs(5),
        cancel: Default::default(),
    }
}
#[test]
fn known_seek_resume_requires_verified_offset_and_identity() {
    use TransferResumeDecision::*;
    let mut s = Source {
        size: Some(3),
        ..Default::default()
    };
    s.caps.seekable = true;
    assert_eq!(
        TransferResumeDecision::decide(&s, 2, true, None),
        Chunked { offset: 2 }
    );
    assert_eq!(
        TransferResumeDecision::decide(&s, 2, false, None),
        RestartRequired
    );
    assert_eq!(TransferResumeDecision::decide(&s, 4, true, None), Reject);
}
#[test]
fn sequential_requires_verified_reopen() {
    use TransferResumeDecision::*;
    let mut s = Source {
        size: Some(3),
        ..Default::default()
    };
    assert_eq!(
        s.read_at(0, &mut [0]).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(
        TransferResumeDecision::decide(&s, 0, false, None),
        Sequential
    );
    assert_eq!(
        TransferResumeDecision::decide(&s, 2, true, None),
        RestartRequired
    );
    s.caps.reopenable = true;
    assert_eq!(
        TransferResumeDecision::decide(&s, 2, true, None),
        ReopenAndVerifyPrefix { offset: 2 }
    );
    assert!(verified_prefix(&s, 2, [0; 32], &limits(3)).is_err());
    let (mut r, mut h) = verified_prefix(&s, 2, Sha256::digest(b"ab").into(), &limits(3)).unwrap();
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, b"c");
    h.update(tail);
    assert_eq!(h.finalize(), Sha256::digest(b"abc"));
}
#[test]
fn unknown_bounded_reopen_detects_same_size_change() {
    let mut s = Source::default();
    s.caps.reopenable = true;
    assert_eq!(
        TransferResumeDecision::decide(&s, 0, false, None),
        TransferResumeDecision::CountAndVerifyReopen
    );
    assert_eq!(count_and_verify(&s, &limits(3)).unwrap().size, 3);
    assert!(count_and_verify(&s, &limits(2)).is_err());
    s.changes = true;
    s.opens.store(0, Ordering::SeqCst);
    assert!(count_and_verify(&s, &limits(5)).is_err());
}
#[test]
fn cancelled_and_expired_scan_never_opens() {
    let mut s = Source::default();
    s.caps.reopenable = true;
    let l = limits(10);
    l.cancel.cancel();
    assert!(count_and_verify(&s, &l).is_err());
    let mut l = limits(10);
    l.deadline = Instant::now();
    assert!(count_and_verify(&s, &l).is_err());
    assert_eq!(s.opens.load(Ordering::SeqCst), 0);
}
#[test]
fn unknown_single_pass_opt_in_staging_is_bounded() {
    let s = Source::default();
    let mut b = StagingBudget {
        permitted: false,
        free_bytes: 3,
        max_bytes: 3,
    };
    assert_eq!(
        TransferResumeDecision::decide(&s, 0, true, None),
        TransferResumeDecision::Reject
    );
    assert!(stage(&s, io::sink(), b, &limits(3)).is_err());
    b.permitted = true;
    b.free_bytes = 2;
    assert!(stage(&s, io::sink(), b, &limits(3)).is_err());
    assert_eq!(s.opens.load(Ordering::SeqCst), 0);
    b.free_bytes = 3;
    let mut data = vec![];
    assert_eq!(stage(&s, &mut data, b, &limits(3)).unwrap().size, 3);
    assert_eq!(data, b"abc");
    let mut out = vec![];
    assert!(stage(&Source::default(), &mut out, b, &limits(2)).is_err());
    assert!(out.len() <= 2);
}
fn entry(path: &str) -> ManifestEntry {
    ManifestEntry {
        path: path.into(),
        size: 2,
        version: "v".into(),
        sha256: [9; 32],
    }
}
fn freeze(paths: &[&str]) -> anyhow::Result<FrozenDirectoryManifest> {
    FrozenDirectoryManifest::freeze(paths.iter().map(|p| entry(p)), 3, 3, &limits(6))
}
#[test]
fn manifest_stable_sort_and_invalidation() {
    let a = freeze(&["z", "b/a"]).unwrap();
    assert_eq!(a.entries()[0].path, "b/a");
    assert_eq!(a.id(), freeze(&["b\\a", "z"]).unwrap().id());
    for i in 0..4 {
        let mut v = a.entries().to_owned();
        match i {
            0 => v[0].size += 1,
            1 => v[1].version += "2",
            2 => v[0].sha256 = [2; 32],
            _ => v[0].path = "y".into(),
        }
        let b = FrozenDirectoryManifest::freeze(v, 2, 2, &limits(5)).unwrap();
        assert_eq!(
            TransferResumeDecision::directory(&b, Some(a.id())),
            TransferResumeDecision::RestartRequired
        );
    }
}
#[test]
fn manifest_rejects_unsafe_paths_and_limits() {
    for p in [
        "",
        "a/",
        "/abs",
        "../x",
        "a/../b",
        "C:\\abc",
        "\\\\host\\x",
        "LPT1.txt",
        "a/CON",
        "nul",
        "a.",
        "x ",
        "AUX",
        "x:y",
        "x//y",
        "a/b/c/d",
    ] {
        assert!(freeze(&[p]).is_err(), "{p}");
    }
    assert!(freeze(&["a", "b", "c", "d"]).is_err());
    assert!(FrozenDirectoryManifest::freeze([entry("a")], 1, 1, &limits(1)).is_err());
}
#[test]
fn manifest_rejects_unicode_aliases_and_file_as_directory() {
    for (a, b) in [
        ("Dir/a", "dir/b"),
        ("a", "a/b"),
        ("a/b", "a"),
        ("x", "X"),
        ("x", "x"),
        ("é", "e\u{301}"),
        ("Straße", "STRASSE"),
        ("한", "한"),
        ("a\u{300}\u{323}", "a\u{323}\u{300}"),
        ("É/x", "e\u{301}/x"),
    ] {
        assert!(freeze(&[a, b]).is_err(), "{a} {b}");
    }
}
fn key() -> ResumeKey {
    ResumeKey {
        peer: "a".into(),
        protocol: ResumeProtocol::DropH2,
        object: "obj".into(),
        version: "1".into(),
        session: "s".into(),
    }
}
fn check() -> Checkpoint {
    Checkpoint {
        offset: 2,
        total: 3,
        prefix_sha256: Sha256::digest(b"ab").into(),
    }
}
#[test]
fn all_resume_dimensions_isolated() {
    let mut store = ResumeStore::default();
    store.record(key(), check()).unwrap();
    for i in 0..6 {
        let mut k = key();
        match i {
            0 => k.peer += "2",
            1 => k.object += "2",
            2 => k.session += "2",
            3 => k.version += "2",
            4 => k.protocol = ResumeProtocol::SharedH2,
            _ => k.protocol = ResumeProtocol::SharedQuic,
        }
        assert!(store.get(&k).is_none());
    }
    for n in [0, 1, 4] {
        assert!(store
            .record(
                key(),
                Checkpoint {
                    offset: n,
                    ..check()
                }
            )
            .is_err())
    }
}
#[test]
fn drop_session_validates_negotiation_and_prefix() {
    let mut store = ResumeStore::default();
    store.record(key(), check()).unwrap();
    let req = CreateSessionRequest {
        transfer_id: "obj".into(),
        kind: TransferKind::File,
        display_name: "a".into(),
        total_size: 3,
        chunk_size: 2,
        expected_sha256: None,
        conflict_policy: None,
    };
    let open = |sid: &str, resumed, received_offset, chunk_size, bytes: &[u8]| {
        DropSession::from_response(
            "a",
            &req,
            CreateSessionResponse {
                session_id: sid.into(),
                resumed,
                received_offset,
                chunk_size,
            },
            "1",
            &store,
            Sha256::new_with_prefix(bytes),
        )
    };
    assert!(open("s", true, 2, 2, b"ab").is_ok());
    assert!(open("s", false, 0, 1, b"").is_ok());
    assert!(open("s", false, 2, 2, b"ab").is_err());
    assert!(open("s", true, 2, 2, b"ac").is_err());
    assert!(open("s", true, 4, 2, b"ab").is_err());
    assert!(open("s", true, 2, 3, b"ab").is_err());
    assert!(open("s", true, 2, 0, b"ab").is_err());
    assert!(open("new", true, 2, 2, b"ab").is_err());
    assert!(open("../x", false, 0, 1, b"").is_err());
}

#[test]
fn seekable_without_reopen_verifies_and_reads_at_confirmed_offset() {
    struct Positioned;
    impl TransferSource for Positioned {
        fn capabilities(&self) -> SourceCapabilities {
            SourceCapabilities {
                seekable: true,
                reopenable: false,
                stable_version: true,
            }
        }
        fn size(&self) -> Option<u64> {
            Some(3)
        }
        fn version(&self) -> Option<String> {
            Some("stable".into())
        }
        fn open(&self) -> io::Result<SourceReader> {
            panic!("must use read_at")
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            (&b"abc"[offset as usize..]).read(buf)
        }
    }
    let (mut reader, _) =
        verified_prefix(&Positioned, 2, Sha256::digest(b"ab").into(), &limits(3)).unwrap();
    let mut rest = vec![];
    reader.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"c");
}
