//! Single-row obligations for online sends in specs/fault_proxy.qnt.
use vstd::prelude::*;

verus! {
    pub struct Row {
        pub payload: int,
        pub commits: nat,
        pub uncertain: bool,
    }

    // A non-uncertain committed row is confirmed.
    pub open spec fn valid(row: Row) -> bool {
        (row.commits == 0 && row.payload == -1 && !row.uncertain)
            || (row.commits == 1 && row.payload >= 0)
    }

    pub open spec fn deliver(row: Row, payload: int, dropped: bool) -> Row {
        if row.payload != -1 && row.payload != payload {
            row
        } else if row.uncertain && row.commits == 1 {
            Row { payload: row.payload, commits: row.commits, uncertain: false }
        } else if row.commits == 0 {
            Row { payload, commits: row.commits + 1, uncertain: dropped }
        } else {
            row
        }
    }

    pub proof fn commit_is_bounded(row: Row, payload: int, dropped: bool)
        requires valid(row), payload >= 0,
        ensures
            valid(deliver(row, payload, dropped)),
            row.commits <= deliver(row, payload, dropped).commits,
            deliver(row, payload, dropped).commits <= 1,
    {
    }

    pub proof fn uncertain_resolution_does_not_commit_again(row: Row, dropped: bool)
        requires valid(row), row.uncertain,
        ensures
            deliver(row, row.payload, dropped).commits == 1,
            deliver(row, row.payload, dropped).payload == row.payload,
            !deliver(row, row.payload, dropped).uncertain,
    {
    }

    pub proof fn conflicting_payload_is_not_a_new_commit(row: Row, payload: int, dropped: bool)
        requires valid(row), row.payload >= 0, payload >= 0, row.payload != payload,
        ensures
            deliver(row, payload, dropped) == row,
            deliver(row, payload, dropped).commits == 1,
    {
    }
}

fn main() {}
