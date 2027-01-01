use std::collections::BTreeSet;

use plugin_toolkit::prelude::*;

pub use plugin_toolkit::authz::{require_admin, require_caller_admin};

pub fn intersect(confirmed: &[String], current: &[String]) -> (Vec<String>, Vec<String>) {
    let now: BTreeSet<&str> = current.iter().map(String::as_str).collect();
    let mut seen = BTreeSet::new();
    let mut act = Vec::new();
    let mut dropped = Vec::new();
    for item in confirmed {
        if !seen.insert(item.as_str()) {
            continue;
        }
        if now.contains(item.as_str()) {
            act.push(item.clone());
        } else {
            dropped.push(item.clone());
        }
    }
    (act, dropped)
}

pub fn require_confirmed(tool: &str, confirmed: &[String], current: &[String]) -> Result<()> {
    if confirmed.is_empty() && !current.is_empty() {
        bail!(
            "{tool}: execute needs the items from the dry run; re-run with `dryRun` and pass its items"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intersect_acts_only_on_confirmed_items_still_valid() {
        let confirmed = vec!["a".to_string(), "b".to_string(), "a".to_string()];
        let current = vec!["b".to_string(), "c".to_string()];
        let (act, dropped) = intersect(&confirmed, &current);
        assert_eq!(act, vec!["b"]);
        assert_eq!(dropped, vec!["a"]);
    }

    #[test]
    fn empty_confirmation_is_refused_unless_nothing_to_do() {
        assert!(require_confirmed("t", &[], &["x".to_string()]).is_err());
        assert!(require_confirmed("t", &[], &[]).is_ok());
        assert!(require_confirmed("t", &["x".to_string()], &[]).is_ok());
    }
}
