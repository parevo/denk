use serde::Serialize;

/// Nearest-rank percentiles of a set of integers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Percentiles {
    /// Median.
    pub p50: u64,
    /// 95th percentile.
    pub p95: u64,
    /// 99th percentile.
    pub p99: u64,
    /// Maximum.
    pub max: u64,
}

impl Percentiles {
    /// Returns `None` for an empty set.
    pub fn of(mut values: Vec<u64>) -> Option<Self> {
        values.sort_unstable();
        let max = *values.last()?;
        let at = |p: usize| values[(values.len() * p).div_ceil(100).max(1) - 1];
        Some(Self {
            p50: at(50),
            p95: at(95),
            p99: at(99),
            max,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Percentiles;

    #[test]
    fn nearest_rank() {
        assert_eq!(Percentiles::of(vec![]), None);
        let one = Percentiles::of(vec![7]).unwrap();
        assert_eq!((one.p50, one.p99), (7, 7));
        let p = Percentiles::of((1..=200).rev().collect()).unwrap();
        assert_eq!((p.p50, p.p95, p.p99, p.max), (100, 190, 198, 200));
    }
}
