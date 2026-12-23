//! REQ-r20: the mandate's version 2 — no `unlisted` class, `return` and `voucher` instead, and a required
//! per-window fee cap. This file covers the FORMAT: encoding, validation, and the tightening classifier.
//! The rules that use these fields are tested where they are enforced.

mod common;

use common::*;
use signer_core::mandate::*;

fn v2() -> Mandate {
    let mut m = base_mandate(&wallet(0x01), &wallet(0x02));
    m.version = MANDATE_VERSION_2;
    m.destinations.unlisted = ClassCaps { max_per_tx: 0, max_per_window: 0 };
    m.destinations.payouts = Some(Payouts {
        ret: ClassCaps { max_per_tx: 1_000_000, max_per_window: 5_000_000 },
        voucher_max_per_window: 2_000_000,
        voucher_pk: None,
    });
    m.limits.max_fee_per_window = Some(500_000);
    m
}

fn payouts(m: &mut Mandate) -> &mut Payouts {
    m.destinations.payouts.as_mut().unwrap()
}

#[test]
fn version_2_round_trips_with_and_without_a_voucher_key() {
    let mut m = v2();
    assert_eq!(m.validate(), Ok(()));
    assert_eq!(Mandate::decode(&m.encode()).unwrap(), m);
    payouts(&mut m).voucher_pk = Some(p256_key(0x33).pk);
    assert_eq!(m.validate(), Ok(()));
    assert_eq!(Mandate::decode(&m.encode()).unwrap(), m);
}

#[test]
fn version_1_bytes_and_hash_are_what_they_were() {
    // the cross-version guarantee: a version 1 mandate has no new byte in it. The length is pinned: the encoding
    // before this change and after it must agree on it, and a v2 field leaking into v1 would move it.
    let m = base_mandate(&wallet(0x01), &wallet(0x02));
    let bytes = m.encode();
    assert_eq!(&bytes[..2], &1u16.to_le_bytes());
    let back = Mandate::decode(&bytes).unwrap();
    assert_eq!(back, m);
    assert_eq!(back.destinations.payouts, None);
    // the same mandate as version 2 differs from it by exactly the payouts fields: 8+8 (return) + 8 (voucher cap)
    // + 1 (no voucher key) in place of 8+8 (unlisted), and 8 more for the fee cap that version 2 requires
    let v2_len = v2().encode().len();
    assert_eq!(v2_len, bytes.len().checked_add(17).unwrap());
}

#[test]
fn version_2_has_no_unlisted_class() {
    // the decoder has nowhere to read unlisted caps from, and a structure that carries them is refused
    let m = v2();
    assert_eq!(
        Mandate::decode(&m.encode()).unwrap().destinations.unlisted,
        ClassCaps { max_per_tx: 0, max_per_window: 0 }
    );
    for (tx, win) in [(1, 0), (0, 1)] {
        let mut bad = v2();
        bad.destinations.unlisted = ClassCaps { max_per_tx: tx, max_per_window: win };
        assert_eq!(bad.validate(), Err(Invalid::Payouts));
        // and its bytes do not grant it: what is encoded is version 2 without the caps
        assert_eq!(Mandate::decode(&bad.encode()).unwrap(), m);
    }
}

#[test]
fn version_and_classes_must_agree() {
    let mut m = v2();
    m.destinations.payouts = None;
    assert_eq!(m.validate(), Err(Invalid::Payouts), "version 2 without return/voucher");
    // encoded, it is a version 2 mandate with zero caps — never something wider
    let back = Mandate::decode(&m.encode()).unwrap();
    let p = back.destinations.payouts.unwrap();
    assert_eq!((p.ret.max_per_tx, p.ret.max_per_window, p.voucher_max_per_window, p.voucher_pk), (0, 0, 0, None));

    let mut m = base_mandate(&wallet(0x01), &wallet(0x02));
    m.destinations.payouts = v2().destinations.payouts;
    assert_eq!(m.validate(), Err(Invalid::Payouts), "version 1 with return/voucher");

    let mut m = v2();
    m.version = 3;
    assert_eq!(m.validate(), Err(Invalid::Version));
    let mut bytes = v2().encode();
    bytes[..2].copy_from_slice(&3u16.to_le_bytes());
    assert!(Mandate::decode(&bytes).is_err(), "an unknown version does not decode");
}

#[test]
fn version_2_requires_the_fee_cap_per_window() {
    let mut m = v2();
    m.limits.max_fee_per_window = None;
    assert_eq!(m.validate(), Err(Invalid::FeeWindow));
    // version 1 stays as it was: the cap is optional there
    assert_eq!(base_mandate(&wallet(0x01), &wallet(0x02)).validate(), Ok(()));
}

#[test]
fn a_voucher_key_that_is_not_a_point_is_refused() {
    let mut m = v2();
    payouts(&mut m).voucher_pk = Some([0x04; 65]);
    assert_eq!(m.validate(), Err(Invalid::Payouts));
}

#[test]
fn truncated_and_trailing_bytes_do_not_decode() {
    let bytes = v2().encode();
    assert!(Mandate::decode(&bytes[..bytes.len().checked_sub(1).unwrap()]).is_err());
    let mut more = bytes.clone();
    more.push(0);
    assert!(Mandate::decode(&more).is_err());
}

type Edit = Box<dyn Fn(&mut Mandate)>;

#[test]
fn the_loosening_table_of_return_and_voucher() {
    let other = p256_key(0x44).pk;
    let key = p256_key(0x33).pk;
    let mut base = v2();
    payouts(&mut base).voucher_pk = Some(key);
    let table: Vec<(&str, Edit, Change)> = vec![
        ("nothing changed", Box::new(|_| {}), Change::Tightening),
        ("return per tx lowered", Box::new(|m| payouts(m).ret.max_per_tx = 999_999), Change::Tightening),
        ("return per tx raised", Box::new(|m| payouts(m).ret.max_per_tx = 1_000_001), Change::Loosening),
        ("return per window lowered", Box::new(|m| payouts(m).ret.max_per_window = 4_999_999), Change::Tightening),
        ("return per window raised", Box::new(|m| payouts(m).ret.max_per_window = 5_000_001), Change::Loosening),
        (
            "return removed (zero)",
            Box::new(|m| payouts(m).ret = ClassCaps { max_per_tx: 0, max_per_window: 0 }),
            Change::Tightening,
        ),
        ("voucher cap lowered", Box::new(|m| payouts(m).voucher_max_per_window = 1_999_999), Change::Tightening),
        ("voucher cap raised", Box::new(|m| payouts(m).voucher_max_per_window = 2_000_001), Change::Loosening),
        // the removal hands the power to sign vouchers to the owner key, which did not have it (condition 6)
        (
            "voucher key removed: the owner key would sign",
            Box::new(|m| payouts(m).voucher_pk = None),
            Change::Loosening,
        ),
        (
            "voucher key removed with the cap at zero: still a change of who may sign",
            Box::new(|m| {
                payouts(m).voucher_pk = None;
                payouts(m).voucher_max_per_window = 0;
            }),
            Change::Loosening,
        ),
        (
            "a leaked voucher key is stopped by the zero cap",
            Box::new(|m| payouts(m).voucher_max_per_window = 0),
            Change::Tightening,
        ),
        ("voucher key replaced", Box::new(move |m| payouts(m).voucher_pk = Some(other)), Change::Loosening),
        ("fee per window lowered", Box::new(|m| m.limits.max_fee_per_window = Some(499_999)), Change::Tightening),
        ("fee per window raised", Box::new(|m| m.limits.max_fee_per_window = Some(500_001)), Change::Loosening),
    ];
    for (name, edit, want) in table {
        let mut new = base.clone();
        edit(&mut new);
        assert_eq!(compare(&base, &new), Ok(want), "{name}");
    }
    // a voucher key ADDED where there was none gives someone new the power to release funds
    let none = v2();
    let mut added = v2();
    payouts(&mut added).voucher_pk = Some(key);
    assert_eq!(compare(&none, &added), Ok(Change::Loosening));
}

#[test]
fn a_move_between_versions_always_waits_the_timelock() {
    let v1 = base_mandate(&wallet(0x01), &wallet(0x02));
    // even the most restrictive version 2 — every new cap zero — is not an immediate change from version 1,
    // and the way back to version 1 (which brings `unlisted` back) is not either
    let mut tight = v2();
    *payouts(&mut tight) =
        Payouts { ret: ClassCaps { max_per_tx: 0, max_per_window: 0 }, voucher_max_per_window: 0, voucher_pk: None };
    tight.limits.max_fee_per_window = Some(0);
    assert_eq!(compare(&v1, &tight), Ok(Change::Loosening));
    assert_eq!(compare(&tight, &v1), Ok(Change::Loosening));
    assert_eq!(compare(&v1, &v2()), Ok(Change::Loosening));
}
