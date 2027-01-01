//! JSONL record codec for exporting, validating, and importing SQLite tables.

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use rusqlite::Connection;
use rusqlite::types::{Value as SqlValue, ValueRef};
use serde_json::{Map, Value, json};

use super::registry::TableSpec;
use super::{create_private_file, damaged};
use crate::StoreError;
use crate::mirror::mirror_repository_name;

pub(super) fn export_table_jsonl(
    conn: &Connection,
    spec: &TableSpec,
    dest: &Path,
) -> Result<usize, StoreError> {
    let cols = spec.columns.join(", ");
    let sql = format!(
        "SELECT {cols} FROM {} ORDER BY {}",
        spec.name, spec.order_by
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;

    let mut file = create_private_file(dest)?;
    let mut count = 0usize;
    while let Some(row) = rows.next()? {
        let mut obj = Map::with_capacity(spec.columns.len());
        for (idx, col) in spec.columns.iter().enumerate() {
            let val = if spec.name == "repository_mirrors" && *col == "local_path" {
                json!(mirror_repository_name(&row.get::<_, String>(0)?))
            } else {
                sql_ref_to_json(row.get_ref(idx)?)?
            };
            obj.insert((*col).to_owned(), val);
        }
        serde_json::to_writer(&mut file, &Value::Object(obj))
            .map_err(|err| StoreError::InvalidInput(format!("JSONL encode error: {err}")))?;
        file.write_all(b"\n")?;
        count += 1;
    }
    file.sync_all()?;
    Ok(count)
}

pub(super) fn validate_jsonl_file(
    abs: &Path,
    rel: &str,
    spec: &TableSpec,
) -> Result<usize, StoreError> {
    let file = File::open(abs).map_err(|err| damaged(rel, &err.to_string()))?;
    let reader = BufReader::new(file);
    let mut count = 0usize;
    for (idx, line) in reader.lines().enumerate() {
        let line = line.map_err(|err| damaged(rel, &format!("line {}: {err}", idx + 1)))?;
        if line.is_empty() {
            return Err(damaged(
                rel,
                &format!("line {}: unexpected blank line", idx + 1),
            ));
        }
        let value: Value = serde_json::from_str(&line)
            .map_err(|err| damaged(rel, &format!("line {}: invalid JSON: {err}", idx + 1)))?;
        let obj = value
            .as_object()
            .ok_or_else(|| damaged(rel, &format!("line {}: expected JSON object", idx + 1)))?;
        for col in spec.columns {
            if !obj.contains_key(*col) {
                return Err(damaged(
                    rel,
                    &format!("line {}: missing column '{col}'", idx + 1),
                ));
            }
        }
        count += 1;
    }
    Ok(count)
}

pub(super) fn import_table_jsonl(
    conn: &Connection,
    abs: &Path,
    rel: &str,
    spec: &TableSpec,
) -> Result<usize, StoreError> {
    let cols = spec.columns.join(", ");
    let placeholders = (1..=spec.columns.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("INSERT INTO {} ({cols}) VALUES ({placeholders})", spec.name);
    let mut stmt = conn.prepare(&sql)?;

    let file = File::open(abs).map_err(|err| damaged(rel, &err.to_string()))?;
    let reader = BufReader::new(file);
    let mut count = 0usize;

    for (idx, line) in reader.lines().enumerate() {
        let line = line.map_err(|err| damaged(rel, &format!("line {}: {err}", idx + 1)))?;
        let value: Value = serde_json::from_str(&line)
            .map_err(|err| damaged(rel, &format!("line {}: invalid JSON: {err}", idx + 1)))?;
        let mut obj = match value {
            Value::Object(map) => map,
            _ => {
                return Err(damaged(
                    rel,
                    &format!("line {}: expected JSON object", idx + 1),
                ));
            }
        };

        // Never mark a restored credential_ref as active because OS secrets are not exported.
        if spec.name == "credential_refs"
            && obj.get("status").and_then(Value::as_str) == Some("active")
        {
            obj.insert("status".into(), Value::String("missing".into()));
            obj.insert(
                "status_message".into(),
                Value::String("reconnect after restore (credentials are not exported)".into()),
            );
        }

        let mut params = Vec::with_capacity(spec.columns.len());
        for col in spec.columns {
            let v = obj.get(*col).ok_or_else(|| {
                damaged(rel, &format!("line {}: missing column '{col}'", idx + 1))
            })?;
            params.push(json_to_sql_value(v, rel, idx + 1)?);
        }
        stmt.execute(rusqlite::params_from_iter(params))
            .map_err(|err| damaged(rel, &format!("line {}: insert failed: {err}", idx + 1)))?;
        count += 1;
    }

    Ok(count)
}

fn sql_ref_to_json(value: ValueRef<'_>) -> Result<Value, StoreError> {
    Ok(match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes)
                .map_err(|_| StoreError::InvalidInput("database contains non-UTF-8 text".into()))?;
            Value::String(s.to_owned())
        }
        ValueRef::Blob(bytes) => json!({ "$blob_hex": hex_encode(bytes) }),
    })
}

fn json_to_sql_value(value: &Value, rel: &str, line: usize) -> Result<SqlValue, StoreError> {
    match value {
        Value::Null => Ok(SqlValue::Null),
        Value::Bool(b) => Ok(SqlValue::Integer(i64::from(*b))),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(SqlValue::Integer(i))
            } else if let Some(f) = n.as_f64() {
                Ok(SqlValue::Real(f))
            } else {
                Err(damaged(
                    rel,
                    &format!("line {line}: unsupported numeric value"),
                ))
            }
        }
        Value::String(s) => Ok(SqlValue::Text(s.clone())),
        Value::Object(map) if map.len() == 1 && map.contains_key("$blob_hex") => {
            let hex = map["$blob_hex"]
                .as_str()
                .ok_or_else(|| damaged(rel, &format!("line {line}: invalid $blob_hex")))?;
            let bytes = hex_decode(hex)
                .ok_or_else(|| damaged(rel, &format!("line {line}: invalid hex in $blob_hex")))?;
            Ok(SqlValue::Blob(bytes))
        }
        _ => Err(damaged(
            rel,
            &format!("line {line}: unsupported JSON value in record column"),
        )),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(chunk).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteStore;
    use crate::export::registry::find_table_spec;
    use crate::tests::{cleanup, temp_db};

    #[test]
    fn hex_round_trip_and_invalid_inputs() {
        let raw = [0x00, 0x0a, 0x7f, 0xff];
        let encoded = hex_encode(&raw);
        assert_eq!(encoded, "000a7fff");
        assert_eq!(hex_decode(&encoded).as_deref(), Some(&raw[..]));
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("zz"), None);
    }

    #[test]
    fn sql_and_json_value_conversions_handle_blobs_and_primitives() {
        assert_eq!(sql_ref_to_json(ValueRef::Null).unwrap(), Value::Null);
        assert_eq!(sql_ref_to_json(ValueRef::Integer(42)).unwrap(), json!(42));
        assert_eq!(
            sql_ref_to_json(ValueRef::Text(b"hello")).unwrap(),
            json!("hello")
        );
        let blob_json = sql_ref_to_json(ValueRef::Blob(&[0xde, 0xad])).unwrap();
        assert_eq!(blob_json, json!({ "$blob_hex": "dead" }));
        assert_eq!(
            json_to_sql_value(&blob_json, "test.jsonl", 1).unwrap(),
            SqlValue::Blob(vec![0xde, 0xad])
        );
        assert!(json_to_sql_value(&json!([1, 2]), "test.jsonl", 1).is_err());
    }

    #[test]
    fn jsonl_export_validate_and_import_round_trip_runners() {
        let src_db = temp_db("codec-src");
        let dst_db = temp_db("codec-dst");
        let jsonl = src_db.with_extension("runners.jsonl");

        let src = SqliteStore::open(&src_db).unwrap();
        src.conn
            .execute(
                "INSERT INTO runners (id, status, trust_class, capabilities) VALUES (?1, ?2, ?3, ?4)",
                ("runner-1", "approved", "trusted", r#"{"os":"linux"}"#),
            )
            .unwrap();

        let spec = find_table_spec("runners").unwrap();
        let exported = export_table_jsonl(&src.conn, spec, &jsonl).unwrap();
        assert_eq!(exported, 1);
        let validated = validate_jsonl_file(&jsonl, "records/runners.jsonl", spec).unwrap();
        assert_eq!(validated, 1);

        let dst = SqliteStore::open(&dst_db).unwrap();
        let imported =
            import_table_jsonl(&dst.conn, &jsonl, "records/runners.jsonl", spec).unwrap();
        assert_eq!(imported, 1);

        let status: String = dst
            .conn
            .query_row(
                "SELECT status FROM runners WHERE id = 'runner-1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(status, "approved");

        let _ = std::fs::remove_file(&jsonl);
        drop((src, dst));
        cleanup(&src_db);
        cleanup(&dst_db);
    }
}
