//! Exact deterministic percentage math for AXP Coverage 1.0.
//!
//! Uses integer half-up rounding to tenths of a percent:
//! `floor((1000 * num + floor(den / 2)) / den) / 10`.

/// Compute a percentage rounded to tenths (`0.0..=100.0`) using integer half-up math.
/// Returns `None` when `den == 0`.
#[must_use]
pub fn pct(num: u64, den: u64) -> Option<f64> {
    if den == 0 {
        return None;
    }
    let scaled = (num as u128)
        .saturating_mul(1000)
        .saturating_add((den as u128) / 2)
        / (den as u128);
    Some((scaled as f64) / 10.0)
}

/// Compute `current - base` rounded to tenths, returning `None` if either side is `None`.
#[must_use]
pub fn delta_pct(current: Option<f64>, base: Option<f64>) -> Option<f64> {
    match (current, base) {
        (Some(c), Some(b)) => {
            let ci = (c * 10.0).round() as i64;
            let bi = (b * 10.0).round() as i64;
            Some(((ci - bi) as f64) / 10.0)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_denominator_returns_none() {
        assert_eq!(pct(0, 0), None);
        assert_eq!(pct(5, 0), None);
    }

    #[test]
    fn exact_half_up_tenths() {
        assert_eq!(pct(260, 340), Some(76.5));
        assert_eq!(pct(260, 310), Some(83.9));
        assert_eq!(pct(330, 340), Some(97.1));
        assert_eq!(pct(1, 2000), Some(0.1));
        assert_eq!(pct(10, 10), Some(100.0));
        assert_eq!(pct(0, 10), Some(0.0));
    }

    #[test]
    fn delta_handles_nulls() {
        assert_eq!(delta_pct(Some(91.1), Some(91.4)), Some(-0.3));
        assert_eq!(delta_pct(Some(91.1), None), None);
        assert_eq!(delta_pct(None, Some(91.4)), None);
    }
}
