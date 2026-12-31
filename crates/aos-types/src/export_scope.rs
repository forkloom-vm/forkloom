//! Which part of a tree an export covers: a directory of it, without what is left out.

use std::collections::HashMap;

use thiserror::Error;

use crate::patch_path::{PatchPathValidator, PathPolicy, check_canonical_base_path};

/// Most rules of one export.
pub const MAX_EXCLUDE_RULES: usize = 256;

/// Why there is no such [`ExportScope`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExportScopeError {
    /// Not a directory that can be asked for.
    #[error("directory {directory:?}: {reason}")]
    Directory {
        /// As given.
        directory: String,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// Not a rule.
    #[error("exclude {rule:?}: {reason}")]
    Rule {
        /// As given.
        rule: String,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// More than [`MAX_EXCLUDE_RULES`].
    #[error("more than {MAX_EXCLUDE_RULES} things to exclude")]
    TooManyRules,
}

/// A directory of a tree, and what is left out below it.
#[derive(Debug, Clone, Default)]
pub struct ExportScope {
    directory: String,
    exclude: ExcludeRules,
}

impl ExportScope {
    /// `directory` is absolute; empty or `/` is all of the tree. For `exclude` see
    /// [`ExcludeRules`].
    pub fn new(directory: &str, exclude: Vec<String>) -> Result<Self, ExportScopeError> {
        let refuse = |reason| ExportScopeError::Directory {
            directory: directory.to_owned(),
            reason,
        };
        let inside = match directory {
            "" | "/" => "",
            _ => match directory.strip_prefix('/') {
                None => return Err(refuse("not absolute")),
                Some(p) => {
                    canonical(p).map_err(refuse)?;
                    p
                }
            },
        };
        // The changes are relative to it: nothing would show any more that they are git's.
        let names = PatchPathValidator::new(PathPolicy::CrossPlatform);
        if inside.split('/').any(|c| names.is_dotgit(c)) {
            return Err(refuse("inside .git, which is never exported"));
        }
        Ok(Self {
            directory: inside.to_owned(),
            exclude: ExcludeRules::new(exclude)?,
        })
    }

    /// Relative to the root of the tree; empty for the root itself.
    #[must_use]
    pub fn directory(&self) -> &str {
        &self.directory
    }

    /// What is left out.
    #[must_use]
    pub fn exclude(&self) -> &ExcludeRules {
        &self.exclude
    }
}

fn canonical(path: &str) -> Result<(), &'static str> {
    check_canonical_base_path(path).map_err(|e| match e {
        crate::BaseTreeError::NonCanonical(reason) => reason,
        _ => "not a path",
    })
}

/// What an export leaves out. A rule that begins with `/` is one path, relative to the directory of
/// the export; any other is a name, wherever it is. There are no wildcards, and case matters.
#[derive(Debug, Clone, Default)]
pub struct ExcludeRules {
    rules: Vec<String>,
    /// To the index of the rule. Paths have no `/` in front.
    paths: HashMap<String, usize>,
    names: HashMap<String, usize>,
}

impl ExcludeRules {
    fn new(rules: Vec<String>) -> Result<Self, ExportScopeError> {
        if rules.len() > MAX_EXCLUDE_RULES {
            return Err(ExportScopeError::TooManyRules);
        }
        let mut made = Self::default();
        for (i, rule) in rules.iter().enumerate() {
            let refuse = |reason| ExportScopeError::Rule {
                rule: rule.clone(),
                reason,
            };
            let (map, what) = match rule.strip_prefix('/') {
                Some(path) => (&mut made.paths, path),
                None if rule.contains('/') => {
                    return Err(refuse("neither a name nor a path that begins with \"/\""));
                }
                None => (&mut made.names, rule.as_str()),
            };
            canonical(what).map_err(refuse)?;
            if map.insert(what.to_owned(), i).is_some() {
                return Err(refuse("given twice"));
            }
        }
        made.rules = rules;
        Ok(made)
    }

    /// As they were given.
    #[must_use]
    pub fn rules(&self) -> &[String] {
        &self.rules
    }

    /// The index of the rule that leaves `path` out, not one for a directory above it. A rule for
    /// the path comes before one for the name.
    #[must_use]
    pub fn find(&self, path: &str) -> Option<usize> {
        let name = || path.rsplit('/').next().unwrap_or(path);
        self.paths
            .get(path)
            .or_else(|| self.names.get(name()))
            .copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(rules: &[&str]) -> Result<ExcludeRules, ExportScopeError> {
        ExcludeRules::new(rules.iter().map(|r| (*r).to_owned()).collect())
    }

    #[test]
    fn a_directory_is_absolute_and_not_of_git() {
        for (given, inside) in [("", ""), ("/", ""), ("/src", "src"), ("/a b/c.git", "a b/c.git")] {
            assert_eq!(ExportScope::new(given, vec![]).unwrap().directory(), inside);
        }
        let long = "/a".repeat(3000);
        for bad in [
            "src", "/src/", "//src", "/a//b", "/a/../b", "/./a", "/..", "/a\0", &long, "/.git",
            "/r/.git/hooks", "/r/.GIT", "/r/git~1/x",
        ] {
            let e = ExportScope::new(bad, vec![]).unwrap_err();
            assert!(matches!(e, ExportScopeError::Directory { .. }), "{bad}");
        }
    }

    #[test]
    fn rules_are_names_or_paths() {
        let r = rules(&["node_modules", "/build/out", ".git", "/out", "out"]).unwrap();
        for (path, rule) in [
            ("node_modules", Some(0)),
            ("a/node_modules", Some(0)),
            ("build/out", Some(1)),
            ("out", Some(3)),
            ("a/out", Some(4)),
            ("build", None),
            ("Node_modules", None),
            ("node_modules/x", None),
        ] {
            assert_eq!(r.find(path), rule, "{path}");
        }
        assert_eq!(r.rules().len(), 5);
        for bad in [
            "", "/", ".", "..", "a\0", "a/", "/a/", "build/out", "/a//b", "/a/./b", "/a/../b", "//a",
        ] {
            let e = rules(&[bad]).unwrap_err();
            assert!(matches!(e, ExportScopeError::Rule { .. }), "{bad:?}");
        }
        assert!(rules(&["a", "b", "a"]).is_err());
        assert!(rules(&["/a", "a"]).is_ok());
        let many: Vec<String> = (0..=MAX_EXCLUDE_RULES).map(|i| i.to_string()).collect();
        assert!(ExcludeRules::new(many[1..].to_vec()).is_ok());
        assert_eq!(
            ExcludeRules::new(many).unwrap_err(),
            ExportScopeError::TooManyRules
        );
    }
}
