//! Merge tree: the final rootfs computed from layer headers alone (pass 1).
//!
//! Each layer applies its whiteouts to the lower layers first, then its own entries in tar
//! order (r2 §2.3). Whiteout ancestors are checked against the tree as it stood before the
//! layer (F3). A hardlink binds to the file object its target held at that moment, so later
//! layers replacing or deleting the target never change it (r2 §2.4).

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::error::{Result, StoreError};
use crate::oci::path::{OPAQUE_MARKER, WHITEOUT_PREFIX, components, split_parent};
use crate::oci::tarstream::reject;

/// Identity of a layer entry: which layer, which real entry within it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct EntryRef {
    pub layer: u16,
    pub entry: u32,
}

/// Owner and permission bits of a node (`mode` keeps the raw low 12 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Meta {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

impl Meta {
    /// Root and implicit parent directories.
    pub(crate) const DEFAULT_DIR: Meta = Meta {
        uid: 0,
        gid: 0,
        mode: 0o755,
    };
}

pub(crate) type NodeId = u32;
pub(crate) const ROOT: NodeId = 0;

#[derive(Debug)]
enum NodeKind {
    Dir {
        children: BTreeMap<Box<str>, NodeId>,
        meta: Meta,
    },
    File {
        object: EntryRef,
        meta: Meta,
    },
    Symlink {
        source: EntryRef,
        uid: u32,
        gid: u32,
    },
}

#[derive(Debug)]
struct Node {
    parent: NodeId,
    name: Box<str>,
    kind: NodeKind,
    /// Layer whose entries last created or updated this node.
    layer: Option<u16>,
}

/// What one scanned entry contributes to its layer.
#[derive(Debug, Clone)]
pub(crate) enum ScanKind {
    Dir,
    File,
    Symlink,
    /// Normalized target path.
    Hardlink(Box<str>),
    /// Device or FIFO: skipped.
    Special,
    /// `.wh.<name>`: removes `<name>` from lower layers.
    Whiteout,
    /// `.wh..wh..opq`: clears the directory's lower-layer children.
    Opaque,
}

/// One entry of a layer, reduced to what the merge needs.
#[derive(Debug, Clone)]
pub(crate) struct Scan {
    pub entry: u32,
    /// Normalized path; `""` is the root.
    pub path: Box<str>,
    pub kind: ScanKind,
    pub meta: Meta,
}

/// Merge-tree limits (r2 §2.6, design-final F1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct TreeLimits {
    /// Live nodes, and separately the current layer's scan list.
    pub max_nodes: usize,
    /// Node slots ever allocated: removed nodes keep their slot.
    pub max_slots: usize,
    /// Component names ever allocated plus the current layer's scan-list strings.
    pub max_name_bytes: u64,
}

/// Result of pass 1, in the order pass 2 needs.
#[derive(Debug, Default)]
pub(crate) struct TreePlan {
    /// Directories other than the root, parents before children.
    pub dirs: Vec<NodeId>,
    /// Paths of each surviving file object, the first in tree order first.
    pub files: HashMap<EntryRef, Vec<NodeId>>,
    /// Surviving symlinks by the entry that created them.
    pub symlinks: HashMap<EntryRef, NodeId>,
}

#[derive(Debug)]
pub(crate) struct MergeTree {
    nodes: Vec<Node>,
    live: usize,
    name_bytes: u64,
    scan_len: usize,
    scan_bytes: u64,
    limits: TreeLimits,
}

fn limit(reason: impl Into<String>) -> StoreError {
    StoreError::InvalidImage {
        reason: reason.into(),
    }
}

impl MergeTree {
    pub(crate) fn new(limits: TreeLimits) -> Self {
        Self {
            nodes: vec![Node {
                parent: ROOT,
                name: "".into(),
                kind: NodeKind::Dir {
                    children: BTreeMap::new(),
                    meta: Meta::DEFAULT_DIR,
                },
                layer: None,
            }],
            live: 1,
            name_bytes: 0,
            scan_len: 0,
            scan_bytes: 0,
            limits,
        }
    }

    fn check_budget(&self) -> Result<()> {
        // Live nodes and the scan list are capped separately: a layer's entries turn into
        // nodes while its scan list is still held, so a combined cap would count them twice.
        if self.live > self.limits.max_nodes || self.scan_len > self.limits.max_nodes {
            return Err(limit(format!("image has more than {} entries", self.limits.max_nodes)));
        }
        if self.name_bytes + self.scan_bytes > self.limits.max_name_bytes {
            return Err(limit(format!(
                "image path names exceed {} bytes",
                self.limits.max_name_bytes
            )));
        }
        Ok(())
    }

    /// Account for one scan-list entry holding `bytes` of strings (F1).
    pub(crate) fn charge_scan(&mut self, bytes: usize) -> Result<()> {
        self.scan_len += 1;
        self.scan_bytes += bytes as u64;
        self.check_budget()
    }

    fn end_layer(&mut self) {
        self.scan_len = 0;
        self.scan_bytes = 0;
    }

    fn child(&self, dir: NodeId, name: &str) -> Option<NodeId> {
        match &self.nodes[dir as usize].kind {
            NodeKind::Dir { children, .. } => children.get(name).copied(),
            _ => None,
        }
    }

    fn is_dir(&self, id: NodeId) -> bool {
        matches!(self.nodes[id as usize].kind, NodeKind::Dir { .. })
    }

    fn alloc(&mut self, parent: NodeId, name: &str, kind: NodeKind, layer: u16) -> Result<NodeId> {
        if self.nodes.len() >= self.limits.max_slots {
            return Err(limit(format!(
                "image churns more than {} tree nodes",
                self.limits.max_slots
            )));
        }
        let id = NodeId::try_from(self.nodes.len()).map_err(|_| limit("too many tree nodes"))?;
        self.live += 1;
        self.name_bytes += name.len() as u64;
        self.check_budget()?;
        self.nodes.push(Node {
            parent,
            name: name.into(),
            kind,
            layer: Some(layer),
        });
        let NodeKind::Dir { children, .. } = &mut self.nodes[parent as usize].kind else {
            unreachable!("parent of a new node is always a directory");
        };
        children.insert(name.into(), id);
        Ok(id)
    }

    /// Remove `id` and everything below it.
    fn remove(&mut self, id: NodeId) {
        let parent = self.nodes[id as usize].parent;
        let name = std::mem::take(&mut self.nodes[id as usize].name);
        if let NodeKind::Dir { children, .. } = &mut self.nodes[parent as usize].kind {
            children.remove(&name);
        }
        self.drop_subtree(id);
    }

    fn drop_subtree(&mut self, id: NodeId) {
        let mut stack = vec![id];
        while let Some(n) = stack.pop() {
            self.live -= 1;
            let node = &mut self.nodes[n as usize];
            node.name = "".into();
            if let NodeKind::Dir { children, .. } = &mut node.kind {
                stack.extend(std::mem::take(children).into_values());
            }
        }
    }

    fn clear_children(&mut self, dir: NodeId) {
        let NodeKind::Dir { children, .. } = &mut self.nodes[dir as usize].kind else {
            return;
        };
        let kids: Vec<NodeId> = std::mem::take(children).into_values().collect();
        for k in kids {
            self.drop_subtree(k);
        }
    }

    /// Merge one layer's scan list. Returns how many special entries it skipped.
    pub(crate) fn apply_layer(&mut self, layer: u16, scan: &[Scan], ctx: &str) -> Result<u64> {
        // Paths this layer itself adds, by type.
        let mut layer_dirs: HashSet<&str> = HashSet::new();
        let mut layer_nondirs: HashSet<&str> = HashSet::new();
        for s in scan {
            match s.kind {
                ScanKind::Dir => {
                    layer_dirs.insert(&*s.path);
                }
                ScanKind::File | ScanKind::Symlink | ScanKind::Hardlink(_) => {
                    layer_nondirs.insert(&*s.path);
                }
                ScanKind::Special | ScanKind::Whiteout | ScanKind::Opaque => {}
            }
        }

        // Whiteouts: check every one against the tree as it stood before this layer, then apply.
        enum Op {
            Clear(NodeId),
            Remove(NodeId, Box<str>),
        }
        let mut ops = Vec::new();
        for s in scan {
            let (walk, op_name) = match s.kind {
                ScanKind::Opaque => (split_parent(&s.path).0, None),
                ScanKind::Whiteout => {
                    let (parent, leaf) = split_parent(&s.path);
                    let name = &leaf[WHITEOUT_PREFIX.len()..];
                    (parent, Some(name))
                }
                _ => continue,
            };
            // F3.3: no ancestor may be a non-directory this same layer adds.
            let mut prefix = String::new();
            for c in components(walk) {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(c);
                if layer_nondirs.contains(prefix.as_str()) {
                    return Err(reject(
                        ctx,
                        format!("whiteout {:?} lies below {prefix:?}, which this layer adds as a non-directory", s.path),
                    ));
                }
            }
            // F3.1 / F3.2: walk the pre-layer tree.
            let mut cur = Some(ROOT);
            let mut prefix = String::new();
            for c in components(walk) {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(c);
                let Some(dir) = cur else { break };
                match self.child(dir, c) {
                    None => cur = None,
                    Some(id) if self.is_dir(id) => cur = Some(id),
                    Some(_) => {
                        if layer_dirs.contains(prefix.as_str()) && !layer_nondirs.contains(prefix.as_str()) {
                            // This layer replaces the non-directory with a directory: nothing
                            // below it can exist, so the whiteout does nothing.
                            cur = None;
                        } else {
                            return Err(reject(
                                ctx,
                                format!("whiteout {:?} lies below non-directory {prefix:?}", s.path),
                            ));
                        }
                    }
                }
            }
            if let Some(dir) = cur {
                ops.push(match op_name {
                    None => Op::Clear(dir),
                    Some(name) => Op::Remove(dir, name.into()),
                });
            }
        }
        for op in ops {
            match op {
                // An earlier op may already have removed the directory: then nothing to do.
                Op::Clear(dir) => {
                    if self.is_live_dir(dir) {
                        self.clear_children(dir);
                    }
                }
                Op::Remove(dir, name) => {
                    if self.is_live_dir(dir)
                        && let Some(id) = self.child(dir, &name)
                    {
                        self.remove(id);
                    }
                }
            }
        }

        // Additions, in tar order.
        let mut skipped = 0u64;
        for s in scan {
            match &s.kind {
                ScanKind::Whiteout | ScanKind::Opaque => {}
                ScanKind::Special => skipped += 1,
                ScanKind::Dir if s.path.is_empty() => {
                    self.set_dir_meta(ROOT, s.meta, layer);
                }
                kind => {
                    let (parent_path, name) = split_parent(&s.path);
                    let parent = self.ensure_dirs(parent_path, layer, ctx)?;
                    let existing = self.child(parent, name);
                    if let ScanKind::Dir = kind {
                        match existing {
                            Some(id) if self.is_dir(id) => self.set_dir_meta(id, s.meta, layer),
                            Some(id) => {
                                if self.nodes[id as usize].layer == Some(layer) {
                                    return Err(reject(ctx, format!("{:?} is both a directory and a non-directory in one layer", s.path)));
                                }
                                self.remove(id);
                                self.alloc(parent, name, new_dir(s.meta), layer)?;
                            }
                            None => {
                                self.alloc(parent, name, new_dir(s.meta), layer)?;
                            }
                        }
                        continue;
                    }
                    let node_kind = match kind {
                        ScanKind::File => NodeKind::File {
                            object: EntryRef { layer, entry: s.entry },
                            meta: s.meta,
                        },
                        ScanKind::Symlink => NodeKind::Symlink {
                            source: EntryRef { layer, entry: s.entry },
                            uid: s.meta.uid,
                            gid: s.meta.gid,
                        },
                        ScanKind::Hardlink(target) => {
                            let (object, meta) = self.resolve_file(target, ctx)?;
                            NodeKind::File { object, meta }
                        }
                        _ => unreachable!("handled above"),
                    };
                    if let Some(id) = existing {
                        if self.nodes[id as usize].layer == Some(layer) {
                            return Err(reject(ctx, format!("{:?} appears twice in one layer", s.path)));
                        }
                        self.remove(id);
                    }
                    self.alloc(parent, name, node_kind, layer)?;
                }
            }
        }
        self.end_layer();
        Ok(skipped)
    }

    fn is_live_dir(&self, id: NodeId) -> bool {
        // Removed nodes lose their name; only the root is legitimately nameless.
        (id == ROOT || !self.nodes[id as usize].name.is_empty()) && self.is_dir(id)
    }

    fn set_dir_meta(&mut self, id: NodeId, new: Meta, layer: u16) {
        let node = &mut self.nodes[id as usize];
        if let NodeKind::Dir { meta, .. } = &mut node.kind {
            *meta = new;
        }
        node.layer = Some(layer);
    }

    /// Walk `path` from the root, creating missing directories with default metadata. Every
    /// directory on the way counts as used by `layer`, so a later entry of the same layer that
    /// turns one of them into a non-directory is a conflict, whether or not a lower layer
    /// created it.
    fn ensure_dirs(&mut self, path: &str, layer: u16, ctx: &str) -> Result<NodeId> {
        let mut cur = ROOT;
        for c in components(path) {
            cur = match self.child(cur, c) {
                Some(id) if self.is_dir(id) => {
                    self.nodes[id as usize].layer = Some(layer);
                    id
                }
                Some(_) => {
                    return Err(reject(ctx, format!("{path:?}: parent {c:?} is not a directory")));
                }
                None => self.alloc(cur, c, new_dir(Meta::DEFAULT_DIR), layer)?,
            };
        }
        Ok(cur)
    }

    /// The file object a hardlink target holds right now.
    fn resolve_file(&self, target: &str, ctx: &str) -> Result<(EntryRef, Meta)> {
        let mut cur = ROOT;
        for c in components(target) {
            let Some(id) = self.child(cur, c) else {
                return Err(reject(ctx, format!("hardlink target {target:?} does not exist")));
            };
            cur = id;
        }
        match &self.nodes[cur as usize].kind {
            NodeKind::File { object, meta } if cur != ROOT => Ok((*object, *meta)),
            _ => Err(reject(ctx, format!("hardlink target {target:?} is not a regular file"))),
        }
    }

    /// Lay out the surviving tree for pass 2, in tree order (by component bytes).
    pub(crate) fn plan(&self) -> TreePlan {
        let mut plan = TreePlan::default();
        let mut stack = vec![ROOT];
        while let Some(id) = stack.pop() {
            match &self.nodes[id as usize].kind {
                NodeKind::Dir { children, .. } => {
                    if id != ROOT {
                        plan.dirs.push(id);
                    }
                    stack.extend(children.values().rev().copied());
                }
                NodeKind::File { object, .. } => plan.files.entry(*object).or_default().push(id),
                NodeKind::Symlink { source, .. } => {
                    plan.symlinks.insert(*source, id);
                }
            }
        }
        plan
    }

    /// Path of `id` relative to the root.
    pub(crate) fn rel_path(&self, id: NodeId) -> String {
        let mut names = Vec::new();
        let mut cur = id;
        while cur != ROOT {
            let node = &self.nodes[cur as usize];
            names.push(&*node.name);
            cur = node.parent;
        }
        names.reverse();
        names.join("/")
    }

    /// Owner and mode of a directory or file node.
    pub(crate) fn meta(&self, id: NodeId) -> Meta {
        match &self.nodes[id as usize].kind {
            NodeKind::Dir { meta, .. } | NodeKind::File { meta, .. } => *meta,
            NodeKind::Symlink { uid, gid, .. } => Meta {
                uid: *uid,
                gid: *gid,
                mode: 0o777,
            },
        }
    }

    /// Live nodes, the root included.
    pub(crate) fn live_nodes(&self) -> usize {
        self.live
    }

    /// Every live path (`/` for the root) with its kind, origin and metadata.
    #[cfg(test)]
    pub(crate) fn describe(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut stack = vec![ROOT];
        while let Some(id) = stack.pop() {
            let path = if id == ROOT { "/".to_owned() } else { self.rel_path(id) };
            let text = match &self.nodes[id as usize].kind {
                NodeKind::Dir { children, meta } => {
                    stack.extend(children.values().copied());
                    format!("dir {}:{} {:o}", meta.uid, meta.gid, meta.mode)
                }
                NodeKind::File { object, meta } => format!(
                    "file L{}E{} {}:{} {:o}",
                    object.layer, object.entry, meta.uid, meta.gid, meta.mode
                ),
                NodeKind::Symlink { source, uid, gid } => {
                    format!("link L{}E{} {uid}:{gid}", source.layer, source.entry)
                }
            };
            out.insert(path, text);
        }
        out
    }
}

fn new_dir(meta: Meta) -> NodeKind {
    NodeKind::Dir {
        children: BTreeMap::new(),
        meta,
    }
}

/// Classify a whiteout leaf: `Some(true)` opaque, `Some(false)` plain whiteout, `None` not a
/// whiteout. Rejects other `.wh..wh.` names and empty or dot names.
pub(crate) fn whiteout_kind(leaf: &str, ctx: &str) -> Result<Option<bool>> {
    if leaf == OPAQUE_MARKER {
        return Ok(Some(true));
    }
    let Some(name) = leaf.strip_prefix(WHITEOUT_PREFIX) else {
        return Ok(None);
    };
    if name.starts_with(WHITEOUT_PREFIX) || name.is_empty() || name == "." || name == ".." {
        return Err(reject(ctx, format!("invalid whiteout name {leaf:?}")));
    }
    Ok(Some(false))
}
