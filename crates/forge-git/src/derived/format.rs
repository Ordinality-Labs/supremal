use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use forge_core::derived::NumericTable;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Map, Value};

pub type CapKey = Vec<String>;
pub(super) type Table = NumericTable<CapKey>;

const DEFAULT_LIMIT: &str = "max_lines";
const SECTIONS: [&str; 3] = ["allowlist", "test_allowlist", "inline_test_allowlist"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Format {
    Table,
    FileSizeRatchet,
    Opaque,
}

impl Format {
    pub(super) fn parse(self, bytes: &[u8]) -> Result<Table, String> {
        match self {
            Self::Table => {
                let entries: UniqueMap<u64> =
                    serde_json::from_slice(bytes).map_err(|err| err.to_string())?;
                Ok(entries
                    .0
                    .into_iter()
                    .map(|(key, value)| (vec![key], value))
                    .collect())
            }
            Self::FileSizeRatchet => {
                let fields: UniqueMap<Box<RawValue>> =
                    serde_json::from_slice(bytes).map_err(|err| err.to_string())?;
                let mut result = Table::new();
                for (field, value) in fields.0 {
                    if field == DEFAULT_LIMIT {
                        let limit =
                            serde_json::from_str(value.get()).map_err(|err| err.to_string())?;
                        result.insert(vec![field], limit);
                    } else if SECTIONS.contains(&field.as_str()) {
                        let section: UniqueMap<u64> =
                            serde_json::from_str(value.get()).map_err(|err| err.to_string())?;
                        for (key, value) in section.0 {
                            result.insert(vec![field.clone(), key], value);
                        }
                    } else {
                        return Err(format!("unknown ratchet field: {field}"));
                    }
                }
                if !result.contains_key(&[DEFAULT_LIMIT.to_owned()][..]) {
                    return Err(format!("missing required ratchet field: {DEFAULT_LIMIT}"));
                }
                Ok(result)
            }
            Self::Opaque => Err("opaque format cannot be parsed as a numeric table".into()),
        }
    }

    pub(super) fn render(self, table: &Table) -> Result<Vec<u8>, String> {
        let mut bytes = match self {
            Self::Table => serde_json::to_vec_pretty(
                &table
                    .iter()
                    .map(|(key, &value)| (&key[0], value))
                    .collect::<BTreeMap<_, _>>(),
            )
            .map_err(|err| err.to_string())?,
            Self::FileSizeRatchet => {
                let limit = table
                    .get(&[DEFAULT_LIMIT.to_owned()][..])
                    .ok_or_else(|| format!("missing required ratchet field: {DEFAULT_LIMIT}"))?;
                let mut fields = vec![(DEFAULT_LIMIT, limit.to_string())];
                for section in SECTIONS {
                    let min_threshold = match section {
                        "allowlist" | "test_allowlist" => *limit,
                        _ => 0,
                    };
                    let entries: Map<String, Value> = table
                        .iter()
                        .filter_map(|(key, &value)| match &key[..] {
                            [field, name] if field == section && value > min_threshold => {
                                Some((name.clone(), Value::from(value)))
                            }
                            _ => None,
                        })
                        .collect();
                    let json =
                        serde_json::to_string_pretty(&entries).map_err(|err| err.to_string())?;
                    fields.push((section, json.replace('\n', "\n  ")));
                }
                format!(
                    "{{\n  {}\n}}",
                    fields
                        .iter()
                        .map(|(name, json)| { format!("\"{name}\": {json}") })
                        .collect::<Vec<_>>()
                        .join(",\n  ")
                )
                .into_bytes()
            }
            Self::Opaque => {
                return Err("opaque format cannot be rendered as a numeric table".into());
            }
        };
        bytes.push(b'\n');
        Ok(bytes)
    }
}

struct UniqueMap<V>(BTreeMap<String, V>);

impl<'de, V: Deserialize<'de>> Deserialize<'de> for UniqueMap<V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MapVisitor<V>(PhantomData<V>);

        impl<'de, V: Deserialize<'de>> Visitor<'de> for MapVisitor<V> {
            type Value = UniqueMap<V>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object with unique keys")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = BTreeMap::new();
                while let Some((key, value)) = map.next_entry()? {
                    if entries.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate object key"));
                    }
                }
                Ok(UniqueMap(entries))
            }
        }

        deserializer.deserialize_map(MapVisitor(PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn file_size_ratchet_render_prunes_stale_caps_at_or_below_max_lines() {
        let mut table = Table::new();
        table.insert(vec!["max_lines".into()], 800);
        table.insert(vec!["allowlist".into(), "still_over.rs".into()], 801);
        table.insert(vec!["allowlist".into(), "at_limit.rs".into()], 800);
        table.insert(vec!["allowlist".into(), "below_limit.rs".into()], 780);
        table.insert(vec!["test_allowlist".into(), "big_test.rs".into()], 950);
        table.insert(
            vec!["test_allowlist".into(), "at_limit_test.rs".into()],
            800,
        );
        table.insert(
            vec!["test_allowlist".into(), "below_limit_test.rs".into()],
            750,
        );
        table.insert(
            vec!["inline_test_allowlist".into(), "has_inline.rs".into()],
            15,
        );
        table.insert(
            vec!["inline_test_allowlist".into(), "zero_inline.rs".into()],
            0,
        );

        let rendered = Format::FileSizeRatchet.render(&table).unwrap();
        let parsed: Value = serde_json::from_slice(&rendered).unwrap();
        assert_eq!(
            parsed,
            json!({
                "max_lines": 800,
                "allowlist": {
                    "still_over.rs": 801
                },
                "test_allowlist": {
                    "big_test.rs": 950
                },
                "inline_test_allowlist": {
                    "has_inline.rs": 15
                }
            })
        );
    }
}
