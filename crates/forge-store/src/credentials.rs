use forge_core::auth::{CredentialRef, CredentialStatus, Provider};
use rusqlite::{OptionalExtension, Row, params};

use crate::{SqliteStore, StoreError};

const COLUMNS: &str = "id, provider, instance, provider_user_id, login, scopes, store_backend,
    status, expires_at_ms, created_at_ms, updated_at_ms";

fn read(row: &Row<'_>) -> rusqlite::Result<CredentialRef> {
    let invalid = |column| {
        rusqlite::Error::InvalidColumnType(
            column,
            "credential metadata".to_owned(),
            rusqlite::types::Type::Text,
        )
    };
    Ok(CredentialRef {
        id: row.get(0)?,
        provider: Provider::parse(row.get_ref(1)?.as_str()?).ok_or_else(|| invalid(1))?,
        instance: row.get(2)?,
        provider_user_id: row.get(3)?,
        login: row.get(4)?,
        scopes: row.get(5)?,
        store_backend: row.get(6)?,
        status: CredentialStatus::parse(row.get_ref(7)?.as_str()?).ok_or_else(|| invalid(7))?,
        expires_at_ms: row.get(8)?,
        created_at_ms: row.get(9)?,
        updated_at_ms: row.get(10)?,
    })
}

impl SqliteStore {
    pub fn credential_refs(&self) -> Result<Vec<CredentialRef>, StoreError> {
        let mut query = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM credential_refs ORDER BY provider, instance, provider_user_id"
        ))?;
        Ok(query.query_map([], read)?.collect::<Result<_, _>>()?)
    }

    pub fn active_credential_count(&self) -> Result<usize, StoreError> {
        if self.schema_version()? < 12 {
            return Ok(0);
        }
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM credential_refs WHERE status = 'active'",
            [],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    pub fn credential_ref(&self, id: &str) -> Result<Option<CredentialRef>, StoreError> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM credential_refs WHERE id = ?1"),
                [id],
                read,
            )
            .optional()?)
    }

    pub fn credential_ref_for_account(
        &self,
        provider: Provider,
        instance: &str,
        provider_user_id: &str,
    ) -> Result<Option<CredentialRef>, StoreError> {
        Ok(self.conn.query_row(
            &format!("SELECT {COLUMNS} FROM credential_refs WHERE provider = ?1 AND instance = ?2 AND provider_user_id = ?3"),
            params![provider.as_str(), instance, provider_user_id],
            read,
        ).optional()?)
    }

    pub fn save_credential_ref(&mut self, row: &CredentialRef) -> Result<(), StoreError> {
        let changed = self.conn.execute(
            "INSERT INTO credential_refs (
                id, provider, instance, provider_user_id, login, scopes, store_backend,
                status, status_message, expires_at_ms, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT (provider, instance, provider_user_id) DO UPDATE SET
                login = excluded.login, scopes = excluded.scopes, status = excluded.status,
                status_message = excluded.status_message, expires_at_ms = excluded.expires_at_ms,
                updated_at_ms = excluded.updated_at_ms
             WHERE credential_refs.id = excluded.id AND credential_refs.store_backend = excluded.store_backend",
            params![
                row.id,
                row.provider.as_str(),
                row.instance,
                row.provider_user_id,
                row.login,
                row.scopes,
                row.store_backend,
                row.status.as_str(),
                row.status.message(),
                row.expires_at_ms,
                row.created_at_ms,
                row.updated_at_ms
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::InvalidInput(
                "account already has a different credential reference".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn update_credential_status(&mut self, row: &CredentialRef) -> Result<(), StoreError> {
        let changed = self.conn.execute(
            "UPDATE credential_refs SET status = ?2, status_message = ?3, expires_at_ms = ?4,
                updated_at_ms = ?5 WHERE id = ?1",
            params![
                row.id,
                row.status.as_str(),
                row.status.message(),
                row.expires_at_ms,
                row.updated_at_ms
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::InvalidInput(
                "no matching credential reference".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn delete_credential_ref(&mut self, id: &str) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM credential_refs WHERE id = ?1", [id])?;
        Ok(())
    }
}
