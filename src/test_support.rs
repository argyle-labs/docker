use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use plugin_toolkit::abi::{DbOp, DbReply, DbRow, DbValue};
use plugin_toolkit::contract::{CallerIdentity, ToolCtx};

pub fn caller(role: &str) -> CallerIdentity {
    CallerIdentity {
        user_id: "u".into(),
        username: "op".into(),
        role: role.into(),
        can_mutate: true,
    }
}

pub fn test_ctx() -> ToolCtx {
    use plugin_toolkit::contract::config::Config;
    use std::sync::Arc;
    ToolCtx::new(Arc::new(Config::under(&std::env::temp_dir())))
}

pub fn non_admins() -> Vec<ToolCtx> {
    vec![
        test_ctx(),
        test_ctx().with_auth(caller("user")),
        test_ctx().with_auth(caller("member")),
    ]
}

pub fn assert_admin_refusal(err: &str) {
    assert!(
        err.contains("permission denied (ref ") && !err.contains("admin"),
        "{err}"
    );
}

pub fn have_compose() -> bool {
    let ok = std::process::Command::new(crate::resolve_docker_bin())
        .args(["compose", "version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("skipped: no docker compose CLI");
    }
    ok
}

type Tables = BTreeMap<(String, String), Vec<DbRow>>;

fn text(row: &DbRow, col: &str) -> Option<String> {
    match row.get(col) {
        Some(DbValue::Text(s)) => Some(s.clone()),
        _ => None,
    }
}

fn apply(tables: &mut Tables, op: DbOp) -> Result<DbReply, String> {
    let mut reply = DbReply::default();
    match op {
        DbOp::List { namespace, table } => {
            reply.rows = tables.get(&(namespace, table)).cloned().unwrap_or_default();
        }
        DbOp::Get {
            namespace,
            table,
            key_col,
            key,
        } => {
            reply.rows = tables
                .get(&(namespace, table))
                .into_iter()
                .flatten()
                .filter(|r| text(r, &key_col).as_deref() == Some(key.as_str()))
                .cloned()
                .collect();
        }
        DbOp::Insert {
            namespace,
            table,
            row,
        } => {
            let rows = tables.entry((namespace, table)).or_default();
            let name = text(&row, "name");
            if name.is_some() && rows.iter().any(|r| text(r, "name") == name) {
                return Err("UNIQUE constraint failed: name".into());
            }
            rows.push(row);
            reply.affected = 1;
        }
        DbOp::Upsert {
            namespace,
            table,
            row,
        } => {
            let rows = tables.entry((namespace, table)).or_default();
            rows.retain(|r| text(r, "name") != text(&row, "name"));
            rows.push(row);
            reply.affected = 1;
        }
        DbOp::Update {
            namespace,
            table,
            key_col,
            row,
        } => {
            for r in tables.entry((namespace, table)).or_default() {
                if text(r, &key_col) == text(&row, &key_col) {
                    r.extend(row.clone());
                    reply.affected += 1;
                }
            }
        }
        DbOp::Delete {
            namespace,
            table,
            key_col,
            key,
        } => {
            let rows = tables.entry((namespace, table)).or_default();
            let before = rows.len();
            rows.retain(|r| text(r, &key_col).as_deref() != Some(key.as_str()));
            reply.affected = (before - rows.len()) as u64;
        }
    }
    Ok(reply)
}

fn store_apply(tables: &mut Tables, op_json: &str) -> Result<String, String> {
    use plugin_toolkit::abi::{StoreOp, StoreReply};
    let op: StoreOp = plugin_toolkit::serde_json::from_str(op_json).map_err(|e| e.to_string())?;
    let rows = tables
        .entry(("docker".to_string(), "store".to_string()))
        .or_default();
    let find = |rows: &[DbRow], key: &str| {
        rows.iter()
            .position(|r| text(r, "key").as_deref() == Some(key))
    };
    let mut reply = StoreReply::default();
    match op {
        StoreOp::Get { key } => {
            reply.value = find(rows, &key).and_then(|i| text(&rows[i], "value"));
            reply.found = reply.value.is_some();
        }
        StoreOp::Set { key, value } => {
            if let Some(i) = find(rows, &key) {
                rows.remove(i);
            }
            let mut row = DbRow::new();
            row.insert("key".to_string(), DbValue::Text(key));
            row.insert("value".to_string(), DbValue::Text(value));
            rows.push(row);
            reply.found = true;
        }
        StoreOp::Delete { key } => {
            reply.found = find(rows, &key).map(|i| rows.remove(i)).is_some();
        }
        StoreOp::Keys => reply.keys = rows.iter().filter_map(|r| text(r, "key")).collect(),
        StoreOp::DeclareSettings { .. } | StoreOp::Settings => {}
    }
    plugin_toolkit::serde_json::to_string(&reply).map_err(|e| e.to_string())
}

pub fn with_db<R>(body: impl FnOnce() -> R) -> (R, Tables) {
    let tables: Rc<RefCell<Tables>> = Rc::default();
    let sink_tables = Rc::clone(&tables);
    let sink: plugin_toolkit::capsink::CapSink = Box::new(move |cap, op_json| {
        if cap == "store.op" {
            return store_apply(&mut sink_tables.borrow_mut(), op_json);
        }
        if cap != "db.op" {
            return Err(format!("unexpected capability {cap}"));
        }
        let op: DbOp = plugin_toolkit::serde_json::from_str(op_json).map_err(|e| e.to_string())?;
        let reply = apply(&mut sink_tables.borrow_mut(), op)?;
        plugin_toolkit::serde_json::to_string(&reply).map_err(|e| e.to_string())
    });
    let out = plugin_toolkit::capsink::with_cap_sink(sink, body);
    let left = tables.borrow().clone();
    (out, left)
}

pub fn with_secrets<R>(
    seed: BTreeMap<String, String>,
    body: impl FnOnce() -> R,
) -> (R, BTreeMap<String, String>) {
    use plugin_toolkit::abi::{SecretOp, SecretReply};
    let store = Rc::new(RefCell::new(seed));
    let sink_store = Rc::clone(&store);
    let sink: plugin_toolkit::capsink::CapSink = Box::new(move |cap, op_json| {
        if cap != "secret.op" {
            return Err(format!("unexpected capability {cap}"));
        }
        let op: SecretOp =
            plugin_toolkit::serde_json::from_str(op_json).map_err(|e| e.to_string())?;
        let mut s = sink_store.borrow_mut();
        let reply = match op {
            SecretOp::Get { name } => SecretReply {
                found: s.contains_key(&name),
                value: s.get(&name).cloned(),
            },
            SecretOp::Set { name, value, .. } => {
                s.insert(name, value);
                SecretReply {
                    value: None,
                    found: true,
                }
            }
            SecretOp::Exists { name } => SecretReply {
                value: None,
                found: s.contains_key(&name),
            },
            SecretOp::Delete { name } => SecretReply {
                value: None,
                found: s.remove(&name).is_some(),
            },
        };
        plugin_toolkit::serde_json::to_string(&reply).map_err(|e| e.to_string())
    });
    let out = plugin_toolkit::capsink::with_cap_sink(sink, body);
    let left = store.borrow().clone();
    (out, left)
}
