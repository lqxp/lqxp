#![no_main]
//! The log view of a client or of the Poste, fed runs of entries and heads
//! chosen by a hostile operator (who also holds the log key, so heads are
//! taken as signed). Invariants: nothing changes on a refusal; an honest
//! extension is never called a fork or a rollback; token key generations of
//! each `(context, day)` stay `0..n` without duplicates; one manifest per
//! release version and one digest per configuration sequence; backup
//! versions change nothing but the tree.
use libfuzzer_sys::fuzz_target;
use qxp_core::merkle::leaf_hash;
use qxp_core::translog::{LogEntry, LogFault, LogHead, LogView, MAX_GENERATIONS};

struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
}

fn entry(input: &mut Bytes<'_>) -> Option<Vec<u8>> {
    let kind = input.u8()?;
    let b = input.u8()?;
    let day = 20_000 + u32::from(b % 8);
    Some(match kind % 6 {
        0 => LogEntry::TokenKey { context: b >> 6, day, generation: 0, spki: vec![b; 4] }.encode(),
        1 => LogEntry::TokenKey { context: b >> 6, day, generation: 1 + (input.u8()? % 9), spki: vec![b; 4] }.encode(),
        2 => LogEntry::SignedConfig { seq: u64::from(b % 4), digest: [input.u8()? % 3; 32] }.encode(),
        3 => LogEntry::WebRelease {
            version: format!("1.0.{}", b % 4),
            manifest_sha256: [input.u8()? % 3; 32],
            slh_key_id: [1; 32],
        }
        .encode(),
        4 => LogEntry::BackupVersion {
            log_id: [b % 3; 32],
            version: u64::from(input.u8()? % 4) + 1,
            blob_sha256: [b; 32],
            signature_sha256: [2; 32],
        }
        .encode(),
        _ => {
            let n = usize::from(input.u8()? % 48);
            let (raw, rest) = input.0.split_at_checked(n)?;
            input.0 = rest;
            raw.to_vec()
        }
    })
}

fn check(view: &LogView) {
    for k in &view.keys {
        assert!(k.generation < MAX_GENERATIONS);
        let same: Vec<u8> = view
            .keys
            .iter()
            .filter(|o| o.context == k.context && o.day == k.day)
            .map(|o| o.generation)
            .collect();
        let mut sorted = same.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..same.len() as u8).collect::<Vec<_>>(), "generations of one day");
    }
    for c in &view.configs {
        assert_eq!(view.configs.iter().filter(|o| o.seq == c.seq).count(), 1);
    }
    for r in &view.releases {
        assert_eq!(view.releases.iter().filter(|o| o.version == r.version).count(), 1);
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Bytes(data);
    let mut view = LogView::default();
    let mut time = 0u64;
    while let Some(op) = input.u8() {
        let n = usize::from(op & 0x0f);
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            match entry(&mut input) {
                Some(e) => entries.push(e),
                None => break,
            }
        }
        let mut range = view.range.clone();
        for e in &entries {
            range.append(leaf_hash(e)).unwrap();
        }
        let honest = op & 0x30 == 0;
        let mut head = LogHead { tree_size: range.size(), root: range.root(), time_ms: time, signature: Vec::new() };
        match (op >> 4) & 3 {
            1 => head.root[0] ^= 1,
            2 => head.tree_size = head.tree_size.wrapping_add(1),
            3 => head.tree_size = head.tree_size.wrapping_sub(entries.len() as u64 + 1),
            _ => {}
        }
        time += u64::from(op >> 7);
        let today = 20_000 + u32::from(input.u8().unwrap_or(0) % 12);
        let before = view.clone();
        match view.apply(&head, &entries, today, None) {
            Ok(()) => {
                assert_eq!(view.size(), head.tree_size);
                assert_eq!(view.range.root(), head.root);
            }
            Err(fault) => {
                assert!(view == before, "a refused update changed the view");
                if honest {
                    assert!(!matches!(fault, LogFault::Fork | LogFault::Rollback), "honest extension refused: {fault:?}");
                }
            }
        }
        check(&view);
    }
});
