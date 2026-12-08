//! The edges of the one ecall, `rcore_call` — the only place in the enclave where a length supplied from outside
//! meets a raw pointer (#57). The response is written only when it fits; a short buffer gets the needed length and
//! not one byte; a null pointer is refused before anything is read. An unknown operation is used so that the test
//! needs no state: the dispatcher answers it with a refusal, which is a response like any other.

use core::ptr::{null, null_mut};
use rcore::{rcore_call, status};

const UNKNOWN_OP: u32 = 0xFFFF;
const SENTINEL: u8 = 0xEE;
const GUARD: usize = 16;

/// The response and its length, through a buffer that is large enough.
fn baseline(input: &[u8]) -> Vec<u8> {
    let mut out = vec![SENTINEL; 4096];
    let mut n = 0usize;
    // SAFETY: `input` and `out` are live slices of the lengths passed; `n` is a live usize.
    let rc = unsafe { rcore_call(UNKNOWN_OP, input.as_ptr(), input.len(), out.as_mut_ptr(), out.len(), &mut n) };
    assert_eq!(rc, status::OK);
    assert!(n > 0 && n < out.len(), "the refusal is a non-empty response of {n} bytes");
    out.truncate(n);
    out
}

/// One call with `cap` bytes of room inside a buffer that is `GUARD` bytes longer: the status, the reported length
/// and the whole buffer, guard included.
fn with_cap(input: &[u8], cap: usize) -> (i32, usize, Vec<u8>) {
    let mut out = vec![SENTINEL; cap.checked_add(GUARD).unwrap()];
    let mut n = usize::MAX;
    // SAFETY: `out` holds at least `cap` bytes; the rest as above.
    let rc = unsafe { rcore_call(UNKNOWN_OP, input.as_ptr(), input.len(), out.as_mut_ptr(), cap, &mut n) };
    (rc, n, out)
}

#[test]
fn a_response_that_fits_exactly_is_written_and_nothing_beyond_it() {
    let want = baseline(&[]);
    let (rc, n, out) = with_cap(&[], want.len());
    assert_eq!((rc, n), (status::OK, want.len()));
    assert_eq!(&out[..n], &want[..]);
    assert!(out[n..].iter().all(|b| *b == SENTINEL), "the bytes after the response are untouched");
}

#[test]
fn a_buffer_one_byte_short_gets_the_needed_length_and_not_one_byte() {
    let want = baseline(&[]);
    for cap in [want.len().checked_sub(1).unwrap(), 1, 0] {
        let (rc, n, out) = with_cap(&[], cap);
        assert_eq!((rc, n), (status::OUT_TOO_SMALL, want.len()), "cap {cap}");
        assert!(out.iter().all(|b| *b == SENTINEL), "cap {cap}: nothing is written to a buffer that is too small");
    }
}

#[test]
fn null_pointers_are_refused_before_anything_is_read_or_written() {
    let mut out = vec![SENTINEL; 4096];
    let mut n = usize::MAX;
    let one = [0u8; 1];
    // SAFETY (all four): every non-null pointer is a live buffer of the length passed with it; the null ones are
    // what the call must refuse without dereferencing.
    let rc = unsafe { rcore_call(UNKNOWN_OP, null(), 1, out.as_mut_ptr(), out.len(), &mut n) };
    assert_eq!(rc, status::BAD_ARGS, "null input with a non-zero length");
    let rc = unsafe { rcore_call(UNKNOWN_OP, one.as_ptr(), 1, null_mut(), out.len(), &mut n) };
    assert_eq!(rc, status::BAD_ARGS, "null output");
    let rc = unsafe { rcore_call(UNKNOWN_OP, one.as_ptr(), 1, out.as_mut_ptr(), out.len(), null_mut()) };
    assert_eq!(rc, status::BAD_ARGS, "null output length");
    assert_eq!(n, usize::MAX, "a refused call reports no length");
    assert!(out.iter().all(|b| *b == SENTINEL), "a refused call writes nothing");
    // an empty input may come with a null pointer: that is the empty request, answered like any other
    let rc = unsafe { rcore_call(UNKNOWN_OP, null(), 0, out.as_mut_ptr(), out.len(), &mut n) };
    assert_eq!(rc, status::OK);
    assert_eq!(&out[..n], &baseline(&[])[..]);
}
