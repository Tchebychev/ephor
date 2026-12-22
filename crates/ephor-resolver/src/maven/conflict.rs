//! Conflict resolution ported from maven-resolver 1.9: `ConflictMarker`, `ConflictIdSorter` and
//! `ConflictResolver` with `NearestVersionSelector`, `JavaScopeSelector`, `JavaScopeDeriver` and
//! `SimpleOptionalitySelector`.

use std::collections::{HashMap, HashSet, VecDeque};

use rv_maven_types::{Version, VersionRange};

use super::artifact::ConflictKey;
use super::collect::{Node, Tree};

/// Removes every loser from the tree and sets the winners' effective scope and optionality.
/// Fails, like Maven, when version ranges cannot be satisfied together.
pub(crate) fn resolve(tree: &mut Tree) -> Result<(), String> {
    let conflict_ids = mark(tree);
    let (sorted, cycles) = sort(tree, &conflict_ids);
    let mut cyclic: HashMap<usize, HashSet<usize>> = HashMap::new();
    for cycle in &cycles {
        for &id in cycle {
            cyclic.entry(id).or_default().extend(cycle.iter().copied());
        }
    }
    let mut state = State::new(tree, conflict_ids);
    let count = sorted.len();
    for (position, id) in sorted.into_iter().enumerate() {
        state.prepare(Some(id), cyclic.get(&id));
        let root = state.tree.root;
        state.gather(root)?;
        state.finish();
        let winner = if state.items.is_empty() {
            None
        } else {
            let winner = state.select_version()?;
            state.select_scope(winner);
            state.select_optionality(winner);
            state.remove_losers(winner);
            Some(state.items[winner].node)
        };
        state.resolved.insert(id, winner);
        if position + 1 == count && !cycles.is_empty() {
            if let Some(winner) = winner {
                state.prepare(None, None);
                state.gather(winner)?;
            }
        }
    }
    Ok(())
}

fn keys(node: &Node) -> Vec<ConflictKey> {
    let Some(dependency) = &node.dependency else {
        return Vec::new();
    };
    let mut keys = vec![dependency.artifact.key()];
    for relocation in &node.relocations {
        if !keys.contains(relocation) {
            keys.push(relocation.clone());
        }
    }
    keys
}

/// Assigns the same id to the nodes that conflict.
fn mark(tree: &Tree) -> Vec<Option<usize>> {
    let mut groups: Vec<(HashSet<ConflictKey>, usize)> = Vec::new();
    let mut by_key: HashMap<ConflictKey, usize> = HashMap::new();
    let mut visited = vec![false; tree.nodes.len()];
    let mut pending = vec![tree.root];
    let mut counter = 0;
    while let Some(index) = pending.pop() {
        if std::mem::replace(&mut visited[index], true) {
            continue;
        }
        let keys = keys(&tree.nodes[index]);
        if !keys.is_empty() {
            let key_set: HashSet<ConflictKey> = keys.iter().cloned().collect();
            let mut group: Option<usize> = None;
            let mut fix = false;
            let mut new_group = |set: HashSet<ConflictKey>, groups: &mut Vec<_>| {
                groups.push((set, counter));
                counter += 1;
                groups.len() - 1
            };
            for key in &keys {
                let found = by_key.get(key).copied();
                if group == found {
                    continue;
                }
                match (group, found) {
                    (None, Some(found)) => {
                        if groups[found].0.is_superset(&key_set) {
                            group = Some(found);
                            break;
                        }
                        let set = groups[found].0.union(&key_set).cloned().collect();
                        group = Some(new_group(set, &mut groups));
                        fix = true;
                    }
                    (Some(_), None) => fix = true,
                    (Some(current), Some(found)) => {
                        if groups[found].0.is_superset(&groups[current].0) {
                            group = Some(found);
                            fix = false;
                            break;
                        }
                        if !groups[current].0.is_superset(&groups[found].0) {
                            let set = groups[found].0.union(&groups[current].0).cloned().collect();
                            group = Some(new_group(set, &mut groups));
                            fix = true;
                        }
                    }
                    (None, None) => {}
                }
            }
            let group = group.unwrap_or_else(|| {
                fix = true;
                new_group(key_set.clone(), &mut groups)
            });
            if fix {
                for key in groups[group].0.clone() {
                    by_key.insert(key, group);
                }
            }
        }
        // Depth-first, in declaration order.
        pending.extend(tree.lists[tree.nodes[index].children].iter().rev());
    }
    tree.nodes
        .iter()
        .enumerate()
        .map(|(index, node)| {
            let dependency = node.dependency.as_ref()?;
            if !visited[index] {
                return None;
            }
            by_key
                .get(&dependency.artifact.key())
                .map(|&group| groups[group].1)
        })
        .collect()
}

struct ConflictId {
    key: usize,
    children: Vec<usize>,
    in_degree: i64,
    min_depth: usize,
}

struct Sorter {
    ids: Vec<ConflictId>,
    by_key: HashMap<usize, usize>,
}

impl Sorter {
    fn intern(&mut self, key: usize, depth: usize) -> usize {
        if let Some(&index) = self.by_key.get(&key) {
            self.pull_up(index, depth);
            return index;
        }
        self.ids.push(ConflictId {
            key,
            children: Vec::new(),
            in_degree: 0,
            min_depth: depth,
        });
        self.by_key.insert(key, self.ids.len() - 1);
        self.ids.len() - 1
    }

    fn pull_up(&mut self, index: usize, depth: usize) {
        let mut pending = vec![(index, depth)];
        while let Some((index, depth)) = pending.pop() {
            if depth < self.ids[index].min_depth {
                self.ids[index].min_depth = depth;
                let children = &self.ids[index].children;
                pending.extend(children.iter().rev().map(|&child| (child, depth + 1)));
            }
        }
    }

    fn link(&mut self, parent: usize, child: usize) {
        if !self.ids[parent].children.contains(&child) {
            self.ids[parent].children.push(child);
            self.ids[child].in_degree += 1;
        }
    }

    /// The iteration order of the Java `HashSet` holding the children.
    fn ordered_children(&self, index: usize) -> Vec<usize> {
        let mut children = self.ids[index].children.clone();
        let mut capacity = 16;
        while children.len() * 4 > capacity * 3 {
            capacity *= 2;
        }
        children.sort_by_key(|&child| {
            let hash = self.ids[child].key;
            (hash ^ (hash >> 16)) & (capacity - 1)
        });
        children
    }

    fn add_root(&self, queue: &mut VecDeque<usize>, id: usize) {
        let depth = self.ids[id].min_depth;
        let position = queue
            .iter()
            .rposition(|&other| self.ids[other].min_depth <= depth)
            .map_or(0, |p| p + 1);
        queue.insert(position, id);
    }
}

/// Topologically sorted conflict ids and the cycles among them.
fn sort(tree: &Tree, conflict_ids: &[Option<usize>]) -> (Vec<usize>, Vec<Vec<usize>>) {
    let mut sorter = Sorter {
        ids: Vec::new(),
        by_key: HashMap::new(),
    };
    // Depth-first over nodes, mirroring the recursion of `ConflictIdSorter`.
    let mut visited = vec![false; tree.nodes.len()];
    let mut stack: Vec<(usize, Option<usize>, usize, usize)> = Vec::new();
    visited[tree.root] = true;
    stack.push((tree.root, None, 1, 0));
    while let Some((node, id, depth, position)) = stack.pop() {
        let list = &tree.lists[tree.nodes[node].children];
        let Some(&child) = list.get(position) else {
            continue;
        };
        stack.push((node, id, depth, position + 1));
        let Some(key) = conflict_ids[child] else {
            continue;
        };
        let child_id = sorter.intern(key, depth);
        if let Some(id) = id {
            sorter.link(id, child_id);
        }
        if !std::mem::replace(&mut visited[child], true) {
            stack.push((child, Some(child_id), depth + 1, 0));
        }
    }

    let mut order = Vec::with_capacity(sorter.ids.len());
    let mut queue = VecDeque::new();
    for index in 0..sorter.ids.len() {
        if sorter.ids[index].in_degree <= 0 {
            sorter.add_root(&mut queue, index);
        }
    }
    let process = |sorter: &mut Sorter, queue: &mut VecDeque<usize>, order: &mut Vec<usize>| {
        while let Some(root) = queue.pop_front() {
            order.push(sorter.ids[root].key);
            for child in sorter.ordered_children(root) {
                sorter.ids[child].in_degree -= 1;
                if sorter.ids[child].in_degree == 0 {
                    sorter.add_root(queue, child);
                }
            }
        }
    };
    process(&mut sorter, &mut queue, &mut order);
    let cyclic = order.len() < sorter.ids.len();
    while order.len() < sorter.ids.len() {
        let Some(nearest) = (0..sorter.ids.len())
            .filter(|&i| sorter.ids[i].in_degree > 0)
            .min_by_key(|&i| (sorter.ids[i].min_depth, sorter.ids[i].in_degree))
        else {
            break;
        };
        sorter.ids[nearest].in_degree = 0;
        sorter.add_root(&mut queue, nearest);
        process(&mut sorter, &mut queue, &mut order);
    }
    let cycles = if cyclic {
        find_cycles(&sorter)
    } else {
        Vec::new()
    };
    (order, cycles)
}

fn find_cycles(sorter: &Sorter) -> Vec<Vec<usize>> {
    let mut cycles = Vec::new();
    let mut visited = vec![false; sorter.ids.len()];
    // Position of each id on the current path.
    let mut path: Vec<usize> = Vec::new();
    let mut on_path: HashMap<usize, usize> = HashMap::new();
    for start in 0..sorter.ids.len() {
        let mut stack = vec![(start, false)];
        while let Some((id, leaving)) = stack.pop() {
            if leaving {
                path.pop();
                on_path.remove(&id);
                continue;
            }
            if let Some(&depth) = on_path.get(&id) {
                cycles.push(path[depth..].iter().map(|&i| sorter.ids[i].key).collect());
                continue;
            }
            on_path.insert(id, path.len());
            path.push(id);
            stack.push((id, true));
            if !std::mem::replace(&mut visited[id], true) {
                for child in sorter.ordered_children(id).into_iter().rev() {
                    stack.push((child, false));
                }
            }
        }
    }
    cycles
}

const OPTIONAL_FALSE: u8 = 1;
const OPTIONAL_TRUE: u8 = 2;
const CHANGE_SCOPE: u8 = 1;
const CHANGE_OPTIONAL: u8 = 2;

struct Item {
    /// The parent's child list: the identity of a parent.
    parent: Option<usize>,
    node: usize,
    depth: usize,
    scopes: HashSet<String>,
    optionalities: u8,
}

struct Info {
    min_depth: usize,
    scopes: HashSet<Option<String>>,
    optionalities: u8,
    items: Vec<usize>,
}

struct Frame {
    node: usize,
    scope: Option<String>,
    optional: bool,
    /// `None` on a revisit: conflict items are created once per parent list.
    info: Option<usize>,
}

struct State<'t> {
    tree: &'t mut Tree,
    conflict_ids: Vec<Option<usize>>,
    current: Option<usize>,
    resolved: HashMap<usize, Option<usize>>,
    potential_ancestors: HashSet<usize>,
    items: Vec<Item>,
    infos: HashMap<usize, Info>,
    on_stack: HashSet<usize>,
    frames: Vec<Frame>,
}

impl<'t> State<'t> {
    fn new(tree: &'t mut Tree, conflict_ids: Vec<Option<usize>>) -> Self {
        Self {
            tree,
            conflict_ids,
            current: None,
            resolved: HashMap::new(),
            potential_ancestors: HashSet::new(),
            items: Vec::new(),
            infos: HashMap::new(),
            on_stack: HashSet::new(),
            frames: Vec::new(),
        }
    }

    fn prepare(&mut self, id: Option<usize>, cyclic_predecessors: Option<&HashSet<usize>>) {
        self.current = id;
        self.items.clear();
        self.infos.clear();
        if let Some(predecessors) = cyclic_predecessors {
            self.potential_ancestors.extend(predecessors);
        }
    }

    fn gather(&mut self, node: usize) -> Result<bool, String> {
        let id = self.conflict_ids[node];
        if id.is_some() && id == self.current {
            self.add(node);
        } else if self.is_loser(node, id) {
            return Ok(false);
        } else if self.push(node, id) {
            let list = self.tree.nodes[node].children;
            let mut position = 0;
            while let Some(&child) = self.tree.lists[list].get(position) {
                if self.gather(child)? {
                    position += 1;
                } else {
                    self.tree.lists[list].remove(position);
                }
            }
            self.pop();
        }
        Ok(true)
    }

    fn is_loser(&self, node: usize, id: Option<usize>) -> bool {
        id.and_then(|id| self.resolved.get(&id).copied().flatten())
            .is_some_and(|winner| winner != node)
    }

    fn push(&mut self, node: usize, id: Option<usize>) -> bool {
        match id {
            Some(id) if !self.potential_ancestors.contains(&id) => return false,
            None if self.tree.nodes[node].dependency.is_some() => return false,
            _ => {}
        }
        let list = self.tree.nodes[node].children;
        if !self.on_stack.insert(list) {
            return false;
        }
        let depth = self.frames.len();
        let scope = self.derive_scope(node, id);
        let optional = self.derive_optional(node, id);
        let bit = if optional {
            OPTIONAL_TRUE
        } else {
            OPTIONAL_FALSE
        };
        let Some(info) = self.infos.get_mut(&list) else {
            self.infos.insert(
                list,
                Info {
                    min_depth: depth,
                    scopes: HashSet::from([scope.clone()]),
                    optionalities: bit,
                    items: Vec::new(),
                },
            );
            self.frames.push(Frame {
                node,
                scope,
                optional,
                info: Some(list),
            });
            return true;
        };
        info.min_depth = info.min_depth.min(depth);
        let mut changes = 0;
        if info.scopes.insert(scope.clone()) {
            changes |= CHANGE_SCOPE;
        }
        if info.optionalities & bit == 0 {
            info.optionalities |= bit;
            changes |= CHANGE_OPTIONAL;
        }
        if changes == 0 {
            self.on_stack.remove(&list);
            return false;
        }
        let items = info.items.clone();
        self.frames.push(Frame {
            node,
            scope,
            optional,
            info: None,
        });
        if changes & CHANGE_SCOPE != 0 {
            for &item in items.iter().rev() {
                let derived = self.derive_scope(self.items[item].node, None);
                self.items[item].scopes.insert(derived.unwrap_or_default());
            }
        }
        if changes & CHANGE_OPTIONAL != 0 {
            for &item in items.iter().rev() {
                let derived = self.derive_optional(self.items[item].node, None);
                self.items[item].optionalities |= if derived {
                    OPTIONAL_TRUE
                } else {
                    OPTIONAL_FALSE
                };
            }
        }
        true
    }

    fn pop(&mut self) {
        if let Some(frame) = self.frames.pop() {
            self.on_stack.remove(&self.tree.nodes[frame.node].children);
        }
    }

    fn add(&mut self, node: usize) {
        let (parent, info) = match self.frames.last() {
            None => (None, None),
            Some(frame) => match frame.info {
                Some(info) => (Some(self.tree.nodes[frame.node].children), Some(info)),
                None => return,
            },
        };
        let scope = self.derive_scope(node, None).unwrap_or_default();
        let optional = self.derive_optional(node, None);
        if let Some(info) = info.and_then(|info| self.infos.get_mut(&info)) {
            info.items.push(self.items.len());
        }
        self.items.push(Item {
            parent,
            node,
            depth: 0,
            scopes: HashSet::from([scope]),
            optionalities: if optional {
                OPTIONAL_TRUE
            } else {
                OPTIONAL_FALSE
            },
        });
    }

    /// Sets the depth of every conflict item from its parent's smallest depth.
    fn finish(&mut self) {
        for item in &mut self.items {
            if let Some(info) = item.parent.and_then(|parent| self.infos.get(&parent)) {
                item.depth = info.min_depth + 1;
            }
        }
        if let Some(current) = self.current {
            self.potential_ancestors.insert(current);
        }
    }

    fn derive_scope(&self, node: usize, id: Option<usize>) -> Option<String> {
        let data = &self.tree.nodes[node];
        let own = data.dependency.as_ref().map(|d| d.scope.clone());
        if data.managed_scope || id.is_some_and(|id| self.resolved.contains_key(&id)) {
            return own;
        }
        let Some(frame) = self.frames.last() else {
            return own;
        };
        let child = own.unwrap_or_default();
        Some(derived_scope(frame.scope.as_deref().unwrap_or_default(), &child).to_string())
    }

    fn derive_optional(&self, node: usize, id: Option<usize>) -> bool {
        let data = &self.tree.nodes[node];
        let optional = data
            .dependency
            .as_ref()
            .is_some_and(super::artifact::Dep::is_optional);
        if optional || data.managed_optional || id.is_some_and(|id| self.resolved.contains_key(&id))
        {
            return optional;
        }
        self.frames.last().is_some_and(|frame| frame.optional)
    }

    fn version(&self, item: usize) -> &Version {
        &self.tree.nodes[self.items[item].node].version
    }

    fn is_nearer(&self, item: usize, other: usize) -> bool {
        if self.items[item].parent == self.items[other].parent {
            self.version(item) > self.version(other)
        } else {
            self.items[item].depth < self.items[other].depth
        }
    }

    fn select_version(&self) -> Result<usize, String> {
        let mut constraints: Vec<&[VersionRange]> = Vec::new();
        let mut candidates: Vec<usize> = Vec::new();
        let mut winner: Option<usize> = None;
        let contains = |ranges: &[VersionRange], version: &Version| {
            ranges.iter().any(|range| range.matches(version))
        };
        for item in 0..self.items.len() {
            let node = &self.tree.nodes[self.items[item].node];
            let mut backtrack = false;
            if let Some(ranges) = &node.ranges {
                if !constraints.contains(&ranges.as_slice()) {
                    constraints.push(ranges);
                    backtrack =
                        winner.is_some_and(|winner| !contains(ranges, self.version(winner)));
                }
            }
            let acceptable = constraints.iter().all(|r| contains(r, &node.version));
            if acceptable {
                candidates.push(item);
            }
            if backtrack {
                candidates.retain(|&candidate| {
                    constraints
                        .iter()
                        .all(|r| contains(r, self.version(candidate)))
                });
                winner = None;
                for &candidate in &candidates {
                    if winner.is_none_or(|w| self.is_nearer(candidate, w)) {
                        winner = Some(candidate);
                    }
                }
                if winner.is_none() {
                    return Err(self.unsolvable());
                }
            } else if acceptable && winner.is_none_or(|w| self.is_nearer(item, w)) {
                winner = Some(item);
            }
        }
        winner.ok_or_else(|| self.unsolvable())
    }

    fn unsolvable(&self) -> String {
        let name = self
            .items
            .first()
            .map(|item| self.tree.nodes[item.node].artifact.name())
            .unwrap_or_default();
        format!("no version of {name} satisfies every range")
    }

    fn select_scope(&mut self, winner: usize) {
        let node = self.items[winner].node;
        let own = self.scope_of(node);
        let scope = if own == "system" {
            own
        } else {
            self.effective_scope()
        };
        if let Some(dependency) = &mut self.tree.nodes[node].dependency {
            dependency.scope = scope;
        }
    }

    fn scope_of(&self, node: usize) -> String {
        self.tree.nodes[node]
            .dependency
            .as_ref()
            .map(|d| d.scope.clone())
            .unwrap_or_default()
    }

    /// A direct declaration wins; otherwise the widest derived scope.
    fn effective_scope(&self) -> String {
        let mut scopes = HashSet::new();
        for item in &self.items {
            if item.depth <= 1 {
                return self.scope_of(item.node);
            }
            scopes.extend(item.scopes.iter().map(String::as_str));
        }
        if scopes.len() > 1 {
            scopes.remove("system");
        }
        if scopes.len() == 1 {
            return scopes.into_iter().next().unwrap_or_default().to_string();
        }
        ["compile", "runtime", "provided", "test"]
            .into_iter()
            .find(|scope| scopes.contains(scope))
            .unwrap_or_default()
            .to_string()
    }

    fn select_optionality(&mut self, winner: usize) {
        let mut optional = true;
        for item in &self.items {
            if item.depth <= 1 {
                optional = self.tree.nodes[item.node]
                    .dependency
                    .as_ref()
                    .is_some_and(super::artifact::Dep::is_optional);
                break;
            }
            if item.optionalities & OPTIONAL_FALSE != 0 {
                optional = false;
            }
        }
        let node = self.items[winner].node;
        if let Some(dependency) = &mut self.tree.nodes[node].dependency {
            dependency.optional = Some(optional);
        }
    }

    fn remove_losers(&mut self, winner: usize) {
        for (index, item) in self.items.iter().enumerate() {
            if index == winner {
                continue;
            }
            if let Some(parent) = item.parent {
                let list = &mut self.tree.lists[parent];
                if let Some(position) = list.iter().position(|&child| child == item.node) {
                    list.remove(position);
                }
            }
        }
    }
}

/// `JavaScopeDeriver`.
fn derived_scope<'a>(parent: &'a str, child: &'a str) -> &'a str {
    match (parent, child) {
        (_, "system" | "test") | ("" | "compile", _) => child,
        ("test" | "runtime", _) => parent,
        ("system" | "provided", _) => "provided",
        _ => "runtime",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_derive_as_maven_documents_them() {
        for (parent, child, expected) in [
            ("compile", "compile", "compile"),
            ("compile", "runtime", "runtime"),
            ("provided", "compile", "provided"),
            ("provided", "runtime", "provided"),
            ("runtime", "compile", "runtime"),
            ("test", "compile", "test"),
            ("test", "runtime", "test"),
        ] {
            assert_eq!(derived_scope(parent, child), expected, "{parent} {child}");
        }
    }
}
