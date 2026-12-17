//! state.db 的唯一入口。
//!
//! 槽位、World State 和模块挂载都放这一处，别处不许再开一份「真相」。
//! 连接走 WAL，读写能并行；外键一直开着，删槽位不留下孤魂。

use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use oast_core::{CoreError, SlotId, SlotProfile, WorldState, validate_package};
use rusqlite::{Connection, ErrorCode, OptionalExtension, params};
use thiserror::Error;

const SCHEMA_VERSION: i32 = 1;

const SCHEMA: &str = r#"
CREATE TABLE slots (
    id            INTEGER PRIMARY KEY CHECK (id BETWEEN 1 AND 64),
    package       TEXT    NOT NULL CHECK (length(package) BETWEEN 1 AND 255),
    label         TEXT    NOT NULL CHECK (length(label) BETWEEN 1 AND 64),
    apk_sha256    TEXT    CHECK (apk_sha256 IS NULL OR length(apk_sha256) = 64),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
);

CREATE TABLE worlds (
    slot_id       INTEGER PRIMARY KEY REFERENCES slots(id) ON DELETE CASCADE,
    json          TEXT    NOT NULL,
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
);

CREATE TABLE modules (
    package  TEXT    PRIMARY KEY,
    sha256   TEXT    NOT NULL CHECK (length(sha256) = 64),
    label    TEXT    NOT NULL CHECK (length(label) BETWEEN 1 AND 64),
    enabled  INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
);

CREATE TABLE slot_modules (
    slot_id  INTEGER NOT NULL REFERENCES slots(id) ON DELETE CASCADE,
    module   TEXT    NOT NULL REFERENCES modules(package) ON DELETE CASCADE,
    enabled  INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    PRIMARY KEY (slot_id, module)
);
"#;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("数据库出错：{0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("JSON 出错：{0}")]
    Json(#[from] serde_json::Error),

    #[error("档案不合法：{0}")]
    Core(#[from] CoreError),

    #[error("碰不到了：{0}")]
    Io(#[from] std::io::Error),

    #[error("这个槽位已经有人了：{0}")]
    SlotExists(SlotId),

    #[error("找不到槽位：{0}")]
    SlotMissing(SlotId),

    #[error("槽位 {0} 和 World State 里的 {1} 对不上")]
    WorldSlotMismatch(SlotId, SlotId),

    #[error("名字不能空着，也别超过 64 个字")]
    BadLabel,

    #[error("SHA-256 得是 64 位小写十六进制")]
    BadSha256,

    #[error("模块不合法：{0}")]
    BadModule(String),

    #[error("数据库版本是 {found}，这版代码只认 {supported}")]
    SchemaVersion { found: i32, supported: i32 },

    #[error("数据库里的数据歪了：{0}")]
    Corrupt(String),

    #[error("连接锁坏了")]
    Lock,
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// 模块的公共档案。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleRecord {
    pub package: String,
    pub sha256: String,
    pub label: String,
    pub enabled: bool,
}

/// 挂到某个槽位上的模块，enabled 是两边的与。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotModule {
    pub package: String,
    pub sha256: String,
    pub label: String,
    pub enabled: bool,
}

/// state.db 的句柄。内部串行化，跨线程可以共享。
pub struct StateStore {
    conn: Mutex<Connection>,
}

impl StateStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        migrate(&mut conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn db(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| StoreError::Lock)
    }

    pub fn create_slot(&self, profile: &SlotProfile) -> Result<()> {
        validate_profile(profile)?;
        let created = to_i64(profile.created_at_ms)?;
        let conn = self.db()?;
        let result = conn.execute(
            "INSERT INTO slots (id, package, label, apk_sha256, created_at_ms, enabled)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                i64::from(profile.id.get()),
                profile.package,
                profile.label,
                profile.apk_sha256,
                created,
                flag(profile.enabled),
            ],
        );
        match result {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::SlotExists(profile.id))
            }
            Err(other) => Err(other.into()),
        }
    }

    pub fn get_slot(&self, id: SlotId) -> Result<Option<SlotProfile>> {
        let conn = self.db()?;
        conn.query_row(
            "SELECT id, package, label, apk_sha256, created_at_ms, enabled
             FROM slots WHERE id = ?1",
            params![i64::from(id.get())],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            },
        )
        .optional()?
        .map(decode_slot)
        .transpose()
    }

    pub fn list_slots(&self) -> Result<Vec<SlotProfile>> {
        let conn = self.db()?;
        let mut stmt = conn.prepare(
            "SELECT id, package, label, apk_sha256, created_at_ms, enabled
             FROM slots ORDER BY id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(decode_slot(row?)?);
        }
        Ok(out)
    }

    pub fn rename_slot(&self, id: SlotId, label: &str) -> Result<bool> {
        let clean = label.trim();
        if clean.is_empty() || clean.chars().count() > 64 {
            return Err(StoreError::BadLabel);
        }
        let conn = self.db()?;
        let changed = conn.execute(
            "UPDATE slots SET label = ?1 WHERE id = ?2 AND label <> ?1",
            params![clean, i64::from(id.get())],
        )?;
        Ok(changed > 0)
    }

    pub fn set_slot_enabled(&self, id: SlotId, enabled: bool) -> Result<bool> {
        let conn = self.db()?;
        let changed = conn.execute(
            "UPDATE slots SET enabled = ?1 WHERE id = ?2 AND enabled <> ?1",
            params![flag(enabled), i64::from(id.get())],
        )?;
        Ok(changed > 0)
    }

    pub fn remove_slot(&self, id: SlotId) -> Result<bool> {
        let conn = self.db()?;
        let removed = conn.execute(
            "DELETE FROM slots WHERE id = ?1",
            params![i64::from(id.get())],
        )?;
        Ok(removed > 0)
    }

    pub fn save_world(&self, world: &WorldState, now_ms: u64) -> Result<()> {
        world.validate()?;
        let updated = to_i64(now_ms)?;
        let json = serde_json::to_string(world)?;
        let conn = self.db()?;
        let result = conn.execute(
            "INSERT INTO worlds (slot_id, json, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(slot_id) DO UPDATE SET
                 json = excluded.json,
                 updated_at_ms = excluded.updated_at_ms",
            params![i64::from(world.slot.get()), json, updated],
        );
        match result {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::SlotMissing(world.slot))
            }
            Err(other) => Err(other.into()),
        }
    }

    pub fn load_world(&self, id: SlotId) -> Result<Option<WorldState>> {
        let conn = self.db()?;
        let json = conn
            .query_row(
                "SELECT json FROM worlds WHERE slot_id = ?1",
                params![i64::from(id.get())],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let Some(json) = json else {
            return Ok(None);
        };
        let world: WorldState = serde_json::from_str(&json)?;
        if world.slot != id {
            return Err(StoreError::WorldSlotMismatch(id, world.slot));
        }
        world.validate()?;
        Ok(Some(world))
    }

    pub fn upsert_module(&self, module: &ModuleRecord) -> Result<()> {
        validate_package(&module.package)
            .map_err(|_| StoreError::BadModule(module.package.clone()))?;
        validate_sha256(&module.sha256)?;
        let label = module.label.trim();
        if label.is_empty() || label.chars().count() > 64 {
            return Err(StoreError::BadModule(module.package.clone()));
        }
        let conn = self.db()?;
        conn.execute(
            "INSERT INTO modules (package, sha256, label, enabled)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(package) DO UPDATE SET
                 sha256 = excluded.sha256,
                 label = excluded.label,
                 enabled = excluded.enabled",
            params![module.package, module.sha256, label, flag(module.enabled),],
        )?;
        Ok(())
    }

    pub fn set_slot_module(&self, id: SlotId, package: &str, enabled: bool) -> Result<()> {
        let conn = self.db()?;
        let has_slot = conn
            .query_row(
                "SELECT 1 FROM slots WHERE id = ?1",
                params![i64::from(id.get())],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !has_slot {
            return Err(StoreError::SlotMissing(id));
        }
        let has_module = conn
            .query_row(
                "SELECT 1 FROM modules WHERE package = ?1",
                params![package],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !has_module {
            return Err(StoreError::BadModule(package.to_owned()));
        }
        conn.execute(
            "INSERT INTO slot_modules (slot_id, module, enabled)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(slot_id, module) DO UPDATE SET enabled = excluded.enabled",
            params![i64::from(id.get()), package, flag(enabled)],
        )?;
        Ok(())
    }

    pub fn detach_module(&self, id: SlotId, package: &str) -> Result<bool> {
        let conn = self.db()?;
        let removed = conn.execute(
            "DELETE FROM slot_modules WHERE slot_id = ?1 AND module = ?2",
            params![i64::from(id.get()), package],
        )?;
        Ok(removed > 0)
    }

    pub fn list_slot_modules(&self, id: SlotId) -> Result<Vec<SlotModule>> {
        let conn = self.db()?;
        let mut stmt = conn.prepare(
            "SELECT m.package, m.sha256, m.label, (m.enabled & sm.enabled)
             FROM slot_modules sm
             JOIN modules m ON m.package = sm.module
             WHERE sm.slot_id = ?1
             ORDER BY m.package",
        )?;
        let rows = stmt.query_map(params![i64::from(id.get())], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (package, sha256, label, enabled) = row?;
            out.push(SlotModule {
                package,
                sha256,
                label,
                enabled: enabled != 0,
            });
        }
        Ok(out)
    }
}

fn migrate(conn: &mut Connection) -> Result<()> {
    let found: i32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if found > SCHEMA_VERSION {
        return Err(StoreError::SchemaVersion {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    if found == 0 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.commit()?;
    } else if found != SCHEMA_VERSION {
        return Err(StoreError::SchemaVersion {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    Ok(())
}

fn validate_profile(profile: &SlotProfile) -> Result<()> {
    validate_package(&profile.package)?;
    let label = profile.label.trim();
    if label.is_empty() || label.chars().count() > 64 {
        return Err(StoreError::BadLabel);
    }
    if let Some(sha) = &profile.apk_sha256 {
        validate_sha256(sha)?;
    }
    Ok(())
}

fn validate_sha256(sha: &str) -> Result<()> {
    if sha.len() == 64
        && sha
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        Ok(())
    } else {
        Err(StoreError::BadSha256)
    }
}

fn flag(value: bool) -> i64 {
    i64::from(u8::from(value))
}

fn to_i64(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| StoreError::Corrupt(format!("时间戳太大：{value}")))
}

fn decode_slot(row: (i64, String, String, Option<String>, i64, i64)) -> Result<SlotProfile> {
    let (raw_id, package, label, apk_sha256, created_at_ms, enabled) = row;
    let raw = u16::try_from(raw_id)
        .map_err(|_| StoreError::Corrupt(format!("槽位编号越界：{raw_id}")))?;
    let id =
        SlotId::new(raw).map_err(|_| StoreError::Corrupt(format!("槽位编号越界：{raw_id}")))?;
    let created_at_ms = u64::try_from(created_at_ms)
        .map_err(|_| StoreError::Corrupt(format!("负的时间：{created_at_ms}")))?;
    Ok(SlotProfile {
        id,
        package,
        label,
        created_at_ms,
        enabled: enabled != 0,
        apk_sha256,
    })
}
