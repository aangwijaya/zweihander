//! CI behaviour: `--baseline` and `--fail-on` (stub; filled in by a later M5 node).

use zwei_core::{Report, Severity};

/// Drop Findings of `report` that are in `baseline`; returns how many.
pub fn apply_baseline(_report: &mut Report, _baseline: &Report) -> usize {
    0
}

/// True when `report` has a failed Finding at or above `threshold`.
pub fn fails(_report: &Report, _threshold: Severity) -> bool {
    false
}
