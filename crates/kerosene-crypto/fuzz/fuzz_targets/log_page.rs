//! Any bytes as activity log entries, a log page body, or a sealed log page
//! (FORMAT.md 16.4): decoding must never panic, whatever decodes must
//! re-encode to the same bytes, forged records never open, and a page built
//! from decoded entries seals and opens unchanged.
#![no_main]
use kerosene_crypto::{
    MAX_LOG_PAGE_ENTRIES, NodeId, NodeKind, Record, decode_log_entries, encode_log_entries, testing,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let keys = testing::vault_keys([3; 16], &[4; 32]).unwrap();
    let node = NodeId::from_bytes([5; 16]);
    assert!(keys.open_record(&node, data).is_err(), "forged log page accepted");

    let entries = decode_log_entries(data);
    if let Ok(list) = &entries {
        assert_eq!(encode_log_entries(list).unwrap(), data, "entries must round-trip");
    }

    let mut body = data.to_vec();
    body.resize(body.len().div_ceil(256).max(1) * 256, 0);
    if let Ok(r) = Record::decode(&body) {
        assert_eq!(r.encode().unwrap().as_slice(), &body[..], "body must round-trip");
    }

    if let Ok(list) = entries {
        if (1..=MAX_LOG_PAGE_ENTRIES).contains(&list.len()) {
            let mut page = Record::new(NodeKind::LogPage, 1, 2);
            page.log_first = Some(u64::from(data[0]));
            page.log_entries = Some(list);
            let sealed = testing::seal_record(&keys, &node, &page, [6; 24]).unwrap();
            assert!(keys.open_record(&node, sealed.as_bytes()).unwrap() == page);
            assert!(Record::decode(page.encode().unwrap().as_slice()).unwrap() == page);
        }
    }
});
