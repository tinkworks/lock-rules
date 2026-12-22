//! Which direct dependencies each package hangs from, for all packages at once.
//!
//! Walking up from each package on its own takes the square of the number of new ones. Here the names of the direct
//! dependencies are taken 256 at a time, each a bit, and one pass from the top of the graph to the bottom hands them down.

/// How many names an answer shows before it counts the rest.
pub(crate) const SHOWN: usize = 3;

/// How many times 64 names one pass takes.
const WORDS: usize = 4;

/// The names of the direct dependencies that a package hangs from.
#[derive(Clone, Copy, Default)]
struct Names {
    /// How many there are.
    count: usize,
    /// A package with each of the first ones, in name order.
    first: [usize; SHOWN],
}

pub(crate) struct Above {
    /// For each package, the group of packages that all depend on each other, if only on itself.
    group: Vec<usize>,
    /// For each group.
    names: Vec<Names>,
    /// For each package, whether it is a direct dependency.
    direct: Vec<bool>,
}

impl Above {
    /// `dependents` are those of each package, `own` says which packages are ours, and `rank` where a package's name comes in
    /// name order.
    pub(crate) fn new(dependents: &[Vec<usize>], own: &[bool], rank: &[usize]) -> Self {
        let direct: Vec<bool> = dependents.iter().zip(own).map(|(up, &own_too)| !own_too && up.iter().any(|&d| own[d])).collect();
        let (group, groups) = groups(dependents);
        // Those right above each group, one after the other. Every one of them has a lower number.
        let mut members = vec![Vec::new(); groups];
        for (i, &g) in group.iter().enumerate() {
            members[g].push(i);
        }
        let (mut up, mut ends) = (Vec::new(), Vec::with_capacity(groups));
        for (g, members) in members.iter().enumerate() {
            let mut over: Vec<usize> = members.iter().flat_map(|&i| &dependents[i]).map(|&d| group[d]).filter(|&d| d != g).collect();
            over.sort_unstable();
            over.dedup();
            up.append(&mut over);
            ends.push(up.len());
        }
        let mut sorted: Vec<usize> = (0..direct.len()).filter(|&i| direct[i]).collect();
        sorted.sort_unstable_by_key(|&i| rank[i]);
        let same_name: Vec<&[usize]> = sorted.chunk_by(|&a, &b| rank[a] == rank[b]).collect();
        let mut names = vec![Names::default(); groups];
        let mut bits = vec![[0_u64; WORDS]; groups];
        for part in same_name.chunks(WORDS * 64) {
            bits.fill([0; WORDS]);
            for (bit, packages) in part.iter().enumerate() {
                for &i in *packages {
                    bits[group[i]][bit / 64] |= 1 << (bit % 64);
                }
            }
            let mut start = 0;
            for (g, &end) in ends.iter().enumerate() {
                let mut all = bits[g];
                for &over in &up[start..end] {
                    for (word, more) in all.iter_mut().zip(bits[over]) {
                        *word |= more;
                    }
                }
                bits[g] = all;
                start = end;
                let names = &mut names[g];
                for (at, mut word) in all.into_iter().enumerate() {
                    while word != 0 && names.count < SHOWN {
                        names.first[names.count] = part[at * 64 + word.trailing_zeros() as usize][0];
                        names.count += 1;
                        word &= word - 1;
                    }
                    names.count += word.count_ones() as usize;
                }
            }
        }
        Self { group, names, direct }
    }

    /// Whether one of our own crates depends on it.
    pub(crate) fn direct(&self, package: usize) -> bool {
        self.direct[package]
    }

    /// For a package that isn't direct: how many names of direct dependencies are above it, and a package with each of the
    /// first ones.
    pub(crate) fn names(&self, package: usize) -> (usize, &[usize]) {
        let names = &self.names[self.group[package]];
        (names.count, &names.first[..names.count.min(SHOWN)])
    }
}

/// The group of each package, and how many there are: packages that reach each other over `edges` share one, and a group's
/// number is higher than that of every other group it reaches. This is Tarjan's algorithm, without recursion.
fn groups(edges: &[Vec<usize>]) -> (Vec<usize>, usize) {
    const NONE: usize = usize::MAX;
    let (mut group, mut groups) = (vec![NONE; edges.len()], 0);
    // When a package was first seen, and the earliest open one that it reaches.
    let (mut seen, mut low, mut time) = (vec![NONE; edges.len()], vec![NONE; edges.len()], 0);
    let (mut open, mut path) = (Vec::new(), Vec::new());
    for root in 0..edges.len() {
        let mut enter = (seen[root] == NONE).then_some(root);
        loop {
            if let Some(i) = enter.take() {
                (seen[i], low[i]) = (time, time);
                time += 1;
                open.push(i);
                path.push((i, 0));
            }
            let Some((i, next)) = path.last_mut() else { break };
            let i = *i;
            if let Some(&to) = edges[i].get(*next) {
                *next += 1;
                if seen[to] == NONE {
                    enter = Some(to);
                } else if group[to] == NONE {
                    low[i] = low[i].min(seen[to]);
                }
                continue;
            }
            path.pop();
            if let Some(&(from, _)) = path.last() {
                low[from] = low[from].min(low[i]);
            }
            if low[i] == seen[i] {
                while let Some(member) = open.pop() {
                    group[member] = groups;
                    if member == i {
                        break;
                    }
                }
                groups += 1;
            }
        }
    }
    (group, groups)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// Walks up from one package, as the answer is defined.
    fn walked(dependents: &[Vec<usize>], own: &[bool], rank: &[usize], package: usize) -> BTreeSet<usize> {
        let direct = |i: usize| !own[i] && dependents[i].iter().any(|&d| own[d]);
        let (mut seen, mut todo, mut found) = (BTreeSet::from([package]), vec![package], BTreeSet::new());
        while let Some(i) = todo.pop() {
            found.extend(direct(i).then_some(rank[i]));
            todo.extend(dependents[i].iter().filter(|&&d| seen.insert(d)));
        }
        found
    }

    #[test]
    fn it_finds_what_walking_up_from_each_package_finds() {
        // A linear congruential generator: the same graphs on every run.
        let mut state = 1_u64;
        let mut below = |n: usize| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(state >> 33).unwrap() % n
        };
        let mut most = 0;
        for case in 0..400 {
            // Some have more direct dependencies than one pass takes, and cycles, which development dependencies allow.
            let n = if case % 50 == 0 { 1200 } else { 1 + below(14) };
            let own: Vec<bool> = (0..n).map(|i| i == 0 || below(12) == 0).collect();
            let rank: Vec<usize> = (0..n).map(|_| below(n)).collect();
            let mut dependents = vec![Vec::new(); n];
            for (i, up) in dependents.iter_mut().enumerate() {
                for _ in 0..below(4) + usize::from(n > 14) {
                    up.push(match below(6) {
                        0 | 1 => 0,
                        2 => below(n),
                        // Close by, so that there is much above some.
                        _ => i - below(i.min(4) + 1),
                    });
                }
            }
            let above = Above::new(&dependents, &own, &rank);
            for i in 0..n {
                assert_eq!(above.direct(i), !own[i] && dependents[i].iter().any(|&d| own[d]), "case {case}, package {i}");
                let (count, first) = above.names(i);
                let expected = walked(&dependents, &own, &rank, i);
                most = most.max(count);
                assert_eq!(count, expected.len(), "case {case}, package {i}");
                let first: Vec<usize> = first.iter().map(|&i| rank[i]).collect();
                assert_eq!(first, expected.into_iter().take(SHOWN).collect::<Vec<_>>(), "case {case}, package {i}");
            }
        }
        assert!(most > WORDS * 64, "no case needs a second pass: {most}");
    }
}
