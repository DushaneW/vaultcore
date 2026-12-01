//! Branch-and-bound search for a changeless input set.
//!
//! Port of the depth-first search Bitcoin Core uses (`SelectCoinsBnB`, after
//! Murch's "An Evaluation of Coin Selection Strategies"). It looks for a subset
//! of inputs whose effective values land in `[target, target + cost_of_change]`,
//! so the transaction needs no change output and any excess is cheaper to give
//! to miners than to create and later spend a change output.

/// Upper bound on search steps, same as Bitcoin Core.
pub(crate) const MAX_TRIES: usize = 100_000;

/// Returns indices into `values` of the subset with the smallest excess over
/// `target`, or `None` if no subset fits the window within [`MAX_TRIES`] steps.
///
/// `values` are effective values (amount minus the fee to spend that input)
/// and must be sorted in descending order with no zero entries.
pub(crate) fn search(values: &[u64], target: u64, cost_of_change: u64) -> Option<Vec<usize>> {
    debug_assert!(values.windows(2).all(|w| w[0] >= w[1]));
    debug_assert!(values.iter().all(|v| *v > 0));

    let upper = target.checked_add(cost_of_change)?;
    let mut available: u64 = values.iter().try_fold(0u64, |a, v| a.checked_add(*v))?;
    if available < target {
        return None;
    }

    let mut current: u64 = 0;
    let mut selection: Vec<usize> = Vec::new();
    let mut best: Option<(u64, Vec<usize>)> = None;
    let mut index = 0usize;

    for _ in 0..MAX_TRIES {
        let mut backtrack = false;
        if current + available < target || current > upper {
            backtrack = true;
        } else if current >= target {
            let excess = current - target;
            if best.as_ref().map_or(true, |(b, _)| excess < *b) {
                best = Some((excess, selection.clone()));
                if excess == 0 {
                    break;
                }
            }
            backtrack = true;
        }

        if backtrack {
            let Some(&last) = selection.last() else {
                break;
            };
            // Give back everything skipped after the last included input,
            // then flip that input from "included" to "excluded".
            while index - 1 > last {
                index -= 1;
                available += values[index];
            }
            index -= 1;
            current -= values[index];
            selection.pop();
        } else {
            available -= values[index];
            // Excluding an input and then including an identical one explores
            // the same sums twice; only take a duplicate if its twin is in.
            let skip_duplicate = index > 0
                && selection.last() != Some(&(index - 1))
                && values[index] == values[index - 1];
            if !skip_duplicate {
                selection.push(index);
                current += values[index];
            }
        }
        index += 1;
    }

    best.map(|(_, s)| s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn total(values: &[u64], picked: &[usize]) -> u64 {
        picked.iter().map(|i| values[*i]).sum()
    }

    #[test]
    fn finds_exact_match() {
        let values = [10, 7, 5, 3, 1];
        let picked = search(&values, 8, 0).unwrap();
        assert_eq!(total(&values, &picked), 8);
    }

    #[test]
    fn exact_match_needing_a_skip() {
        // Largest-first would take 10 and overshoot; 7 + 5 hits exactly.
        let values = [10, 7, 5];
        let picked = search(&values, 12, 0).unwrap();
        assert_eq!(picked, vec![1, 2]);
    }

    #[test]
    fn accepts_excess_within_cost_of_change() {
        let values = [10, 6];
        let picked = search(&values, 9, 1).unwrap();
        assert_eq!(total(&values, &picked), 10);
    }

    #[test]
    fn rejects_excess_beyond_cost_of_change() {
        assert_eq!(search(&[10, 6], 8, 1), None);
    }

    #[test]
    fn prefers_smallest_excess() {
        let values = [20, 13, 9];
        // 20 gives excess 3, 13 + 9 = 22 gives excess 5.
        let picked = search(&values, 17, 10).unwrap();
        assert_eq!(total(&values, &picked), 20);
    }

    #[test]
    fn none_when_funds_are_short() {
        assert_eq!(search(&[3, 2, 1], 7, 100), None);
    }

    #[test]
    fn empty_pool() {
        assert_eq!(search(&[], 1, 100), None);
    }

    #[test]
    fn duplicates_still_combine() {
        let values = [5, 5, 5, 5];
        let picked = search(&values, 15, 0).unwrap();
        assert_eq!(picked.len(), 3);
    }

    /// Smallest excess over all subsets in the window, by enumeration.
    fn brute_force(values: &[u64], target: u64, cost_of_change: u64) -> Option<u64> {
        (1u32..1 << values.len())
            .filter_map(|mask| {
                let sum: u64 = (0..values.len())
                    .filter(|i| mask & (1 << i) != 0)
                    .map(|i| values[i])
                    .sum();
                (sum >= target && sum <= target + cost_of_change).then(|| sum - target)
            })
            .min()
    }

    proptest::proptest! {
        #[test]
        fn matches_brute_force(
            mut values in proptest::collection::vec(1u64..10_000, 0..12),
            target in 1u64..40_000,
            cost_of_change in 0u64..500,
        ) {
            values.sort_unstable_by(|a, b| b.cmp(a));
            let found = search(&values, target, cost_of_change).map(|p| total(&values, &p) - target);
            proptest::prop_assert_eq!(found, brute_force(&values, target, cost_of_change));
        }
    }

    #[test]
    fn large_pool_terminates() {
        // Powers of two can't hit an odd target plus zero window, so the
        // search has to run out of tries or exhaust the tree.
        let values: Vec<u64> = (0..40).rev().map(|i| 2u64 << i).collect();
        assert_eq!(search(&values, 1001, 0), None);
    }
}
