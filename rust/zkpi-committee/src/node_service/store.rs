use super::*;

#[repr(C)]
pub(super) struct Sqlite3 {
    pub(super) _private: [u8; 0],
}

#[link(name = "sqlite3")]
unsafe extern "C" {
    pub(super) fn sqlite3_open_v2(
        filename: *const c_char,
        database: *mut *mut Sqlite3,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    pub(super) fn sqlite3_close_v2(database: *mut Sqlite3) -> c_int;
    pub(super) fn sqlite3_exec(
        database: *mut Sqlite3,
        sql: *const c_char,
        callback: Option<
            unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int,
        >,
        data: *mut c_void,
        error: *mut *mut c_char,
    ) -> c_int;
    pub(super) fn sqlite3_free(pointer: *mut c_void);
    pub(super) fn sqlite3_busy_timeout(database: *mut Sqlite3, milliseconds: c_int) -> c_int;
}

pub(super) const SQLITE_OK: c_int = 0;
pub(super) const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
pub(super) const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
pub(super) const SQLITE_OPEN_FULLMUTEX: c_int = 0x0001_0000;

pub(super) struct Database(*mut Sqlite3);

// Access is serialized by NodeStore's mutex and SQLite itself is opened in
// FULLMUTEX mode.
unsafe impl Send for Database {}

impl Drop for Database {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this is the sole owner and no query survives the mutex.
            let _ = unsafe { sqlite3_close_v2(self.0) };
        }
    }
}

unsafe extern "C" fn collect_rows(
    data: *mut c_void,
    columns: c_int,
    values: *mut *mut c_char,
    _names: *mut *mut c_char,
) -> c_int {
    // SAFETY: sqlite3_exec passes back the exact pointer supplied by query.
    let rows = unsafe { &mut *(data.cast::<Vec<Vec<Option<String>>>>()) };
    let mut row = Vec::with_capacity(columns as usize);
    for index in 0..columns as isize {
        // SAFETY: SQLite supplies `columns` entries.
        let value = unsafe { *values.offset(index) };
        if value.is_null() {
            row.push(None);
        } else {
            // SAFETY: SQLite values are NUL-terminated for the callback's duration.
            row.push(Some(
                unsafe { CStr::from_ptr(value) }
                    .to_string_lossy()
                    .into_owned(),
            ));
        }
    }
    rows.push(row);
    0
}

impl Database {
    pub(super) fn open(path: &Path) -> Result<Self, String> {
        let filename = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| "database path contains a NUL byte".to_string())?;
        let mut database = ptr::null_mut();
        // SAFETY: filename lives through the call and database is an out pointer.
        let result = unsafe {
            sqlite3_open_v2(
                filename.as_ptr(),
                &mut database,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                ptr::null(),
            )
        };
        if result != SQLITE_OK || database.is_null() {
            if !database.is_null() {
                // SAFETY: open returned this handle.
                let _ = unsafe { sqlite3_close_v2(database) };
            }
            return Err(format!("SQLite open failed with code {result}"));
        }
        // SAFETY: database is live.
        unsafe { sqlite3_busy_timeout(database, 5_000) };
        let this = Self(database);
        this.execute(
            "PRAGMA journal_mode=WAL;\
             PRAGMA synchronous=FULL;\
             PRAGMA foreign_keys=ON;\
             CREATE TABLE IF NOT EXISTS requests (\
               principal BLOB NOT NULL, request_id BLOB NOT NULL,\
               request_digest BLOB NOT NULL, response BLOB NOT NULL,\
               state INTEGER NOT NULL DEFAULT 1,\
               PRIMARY KEY(principal,request_id));\
             CREATE TABLE IF NOT EXISTS frames (\
               principal BLOB NOT NULL, slot INTEGER NOT NULL,\
               frame_digest BLOB NOT NULL, frame BLOB NOT NULL,\
               claim_digest BLOB NOT NULL,\
               received_ns INTEGER NOT NULL, PRIMARY KEY(principal,slot));\
             CREATE TABLE IF NOT EXISTS entity_usage (\
               scope_nullifier BLOB NOT NULL, epoch INTEGER NOT NULL,\
               requests INTEGER NOT NULL, lots INTEGER NOT NULL,\
               PRIMARY KEY(scope_nullifier,epoch));\
             CREATE TABLE IF NOT EXISTS slots (\
               slot INTEGER PRIMARY KEY, expected_digest BLOB NOT NULL,\
               expected_count INTEGER NOT NULL,\
               state INTEGER NOT NULL, duplicate_count INTEGER NOT NULL DEFAULT 0,\
               manifest_digest BLOB, batch_digest BLOB, order_digest BLOB);\
             CREATE TABLE IF NOT EXISTS sealed_frames (\
               slot INTEGER NOT NULL, ordinal INTEGER NOT NULL,\
               principal BLOB NOT NULL, frame_digest BLOB NOT NULL,\
               PRIMARY KEY(slot,ordinal), UNIQUE(slot,principal),\
               FOREIGN KEY(slot) REFERENCES slots(slot));",
        )?;
        let request_columns = this.query("PRAGMA table_info(requests)")?;
        if !request_columns
            .iter()
            .any(|row| row.get(1).and_then(Option::as_deref) == Some("state"))
        {
            this.execute("ALTER TABLE requests ADD COLUMN state INTEGER NOT NULL DEFAULT 1")?;
        }
        let slot_columns = this.query("PRAGMA table_info(slots)")?;
        if !slot_columns
            .iter()
            .any(|row| row.get(1).and_then(Option::as_deref) == Some("order_digest"))
        {
            this.execute("ALTER TABLE slots ADD COLUMN order_digest BLOB")?;
        }
        let frame_columns = this.query("PRAGMA table_info(frames)")?;
        if !frame_columns
            .iter()
            .any(|row| row.get(1).and_then(Option::as_deref) == Some("claim_digest"))
        {
            // Old development rows cannot prove a pre-quote claim. They stay
            // readable for migration, but slot close fails until resubmitted.
            this.execute("ALTER TABLE frames ADD COLUMN claim_digest BLOB")?;
        }
        Ok(this)
    }

    pub(super) fn query(&self, sql: &str) -> Result<Vec<Vec<Option<String>>>, String> {
        let sql = CString::new(sql).map_err(|_| "SQL contains a NUL byte".to_string())?;
        let mut error = ptr::null_mut();
        let mut rows = Vec::<Vec<Option<String>>>::new();
        // SAFETY: all pointers remain live until sqlite3_exec returns.
        let result = unsafe {
            sqlite3_exec(
                self.0,
                sql.as_ptr(),
                Some(collect_rows),
                (&mut rows as *mut Vec<Vec<Option<String>>>).cast(),
                &mut error,
            )
        };
        if result != SQLITE_OK {
            let message = if error.is_null() {
                format!("SQLite error {result}")
            } else {
                // SAFETY: SQLite allocated this message and asks sqlite3_free to release it.
                let message = unsafe { CStr::from_ptr(error) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { sqlite3_free(error.cast()) };
                message
            };
            return Err(message);
        }
        Ok(rows)
    }

    pub(super) fn execute(&self, sql: &str) -> Result<(), String> {
        self.query(sql).map(|_| ())
    }
}

pub(super) fn blob(value: &[u8]) -> String {
    format!("X'{}'", hex::encode(value))
}

pub struct NodeStore {
    pub path: PathBuf,
    pub(super) database: Mutex<Database>,
}

pub(super) struct StoredFrame {
    pub(super) principal: String,
    pub(super) raw: Vec<u8>,
    pub(super) received_ns: u64,
}

pub(super) struct SealedSlot {
    pub(super) manifest_digest: [u8; 32],
    pub(super) batch_digest: [u8; 32],
    pub(super) order_digest: [u8; 32],
    pub(super) ordered: Vec<(String, [u8; 32])>,
}

pub(super) fn insert_request(
    database: &Database,
    principal: &str,
    request_id: &str,
    request_digest: &[u8; 32],
    response: &Value,
) -> Result<(), String> {
    let response = serde_json::to_vec(response).map_err(|error| error.to_string())?;
    database.execute(&format!(
        "INSERT INTO requests(principal,request_id,request_digest,response,state) VALUES({},{},{},{},1)",
        blob(principal.as_bytes()),
        blob(request_id.as_bytes()),
        blob(request_digest),
        blob(&response)
    ))
}

pub(super) fn transaction<T>(
    database: &Database,
    operation: impl FnOnce(&Database) -> Result<T, String>,
) -> Result<T, String> {
    database.execute("BEGIN IMMEDIATE")?;
    match operation(database) {
        Ok(value) => match database.execute("COMMIT") {
            Ok(()) => Ok(value),
            Err(error) => {
                let _ = database.execute("ROLLBACK");
                Err(error)
            }
        },
        Err(error) => {
            let _ = database.execute("ROLLBACK");
            Err(error)
        }
    }
}

pub(super) fn usage(
    database: &Database,
    scope_nullifier: &[u8; 32],
    epoch: u64,
) -> Result<(u64, u64), String> {
    let rows = database.query(&format!(
        "SELECT requests,lots FROM entity_usage WHERE scope_nullifier={} AND epoch={epoch}",
        blob(scope_nullifier)
    ))?;
    let Some(row) = rows.first() else {
        return Ok((0, 0));
    };
    let requests = row
        .first()
        .and_then(Option::as_deref)
        .unwrap_or("0")
        .parse::<u64>()
        .map_err(|error| error.to_string())?;
    let lots = row
        .get(1)
        .and_then(Option::as_deref)
        .unwrap_or("0")
        .parse::<u64>()
        .map_err(|error| error.to_string())?;
    Ok((requests, lots))
}

impl NodeStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        Ok(Self {
            database: Mutex::new(Database::open(&path)?),
            path,
        })
    }

    pub fn cached(
        &self,
        principal: &str,
        request_id: &str,
        request_digest: &[u8; 32],
    ) -> Result<Option<Value>, String> {
        let sql = format!(
            "SELECT hex(request_digest),hex(response),state FROM requests WHERE principal={} AND request_id={}",
            blob(principal.as_bytes()),
            blob(request_id.as_bytes())
        );
        let rows = self
            .database
            .lock()
            .expect("node database lock")
            .query(&sql)?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let stored = hex::decode(row[0].as_deref().unwrap_or_default())
            .map_err(|error| error.to_string())?;
        if stored != request_digest {
            return Err("request identifier was reused with a different body".into());
        }
        if row.get(2).and_then(Option::as_deref) != Some("1") {
            return Err("request is incomplete after a prior execution attempt".into());
        }
        let response = hex::decode(row[1].as_deref().unwrap_or_default())
            .map_err(|error| error.to_string())?;
        Ok(Some(
            serde_json::from_slice(&response).map_err(|error| error.to_string())?,
        ))
    }

    pub fn cache(
        &self,
        principal: &str,
        request_id: &str,
        request_digest: &[u8; 32],
        response: &Value,
    ) -> Result<(), String> {
        let response = serde_json::to_vec(response).map_err(|error| error.to_string())?;
        let sql = format!(
            "INSERT INTO requests(principal,request_id,request_digest,response,state) VALUES({},{},{},{},1)",
            blob(principal.as_bytes()),
            blob(request_id.as_bytes()),
            blob(request_digest),
            blob(&response)
        );
        self.database
            .lock()
            .expect("node database lock")
            .execute(&sql)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn submit_frame_request_inner(
        &self,
        node: u16,
        principal: &str,
        request_id: &str,
        request_digest: &[u8; 32],
        frame: &Frame,
        raw: &[u8],
        claim_digest: &[u8; 32],
        scope_nullifier: &[u8; 32],
        epoch: u64,
        limits: EntityLimits,
        expected_digest: &[u8; 32],
        expected_count: usize,
        fail_after_idempotency: bool,
    ) -> Result<Value, String> {
        let database = self.database.lock().expect("node database lock");
        transaction(&database, |database| {
            let slot_rows = database.query(&format!(
                "SELECT hex(expected_digest),expected_count,state,duplicate_count FROM slots WHERE slot={}",
                frame.slot
            ))?;
            if let Some(row) = slot_rows.first() {
                let stored_expected = hex::decode(row[0].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?;
                if stored_expected != expected_digest {
                    return Err("slot population changed after the slot was opened".into());
                }
                let stored_count = row
                    .get(1)
                    .and_then(Option::as_deref)
                    .unwrap_or("0")
                    .parse::<usize>()
                    .map_err(|error| error.to_string())?;
                if stored_count != expected_count {
                    return Err("slot population count changed after the slot was opened".into());
                }
                if row.get(2).and_then(Option::as_deref) == Some("1") {
                    return Err("the slot is already closed".into());
                }
            }

            let digest: [u8; 32] = Sha256::digest(raw).into();
            let prior = database.query(&format!(
                "SELECT hex(frame_digest) FROM frames WHERE principal={} AND slot={}",
                blob(principal.as_bytes()),
                frame.slot
            ))?;
            if let Some(row) = prior.first() {
                let stored = hex::decode(row[0].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())?;
                let message = if stored == digest {
                    "duplicate frame for principal and slot"
                } else {
                    "principal attempted to replace its frame for this slot"
                };
                let response = json!({
                    "ok": false,
                    "error": "Error",
                    "message": message,
                });
                insert_request(database, principal, request_id, request_digest, &response)?;
                database.execute(&format!(
                    "UPDATE slots SET duplicate_count=duplicate_count+1 WHERE slot={}",
                    frame.slot
                ))?;
                return Ok(response);
            }

            let (requests, used_lots) = usage(database, scope_nullifier, epoch)?;
            if requests.saturating_add(1) > limits.max_requests {
                return Err("legal entity request cap exceeded".into());
            }
            if used_lots > limits.max_probe_lots {
                return Err("legal entity probe-volume cap exceeded".into());
            }
            if *claim_digest == ZERO_MANIFEST_DIGEST {
                return Err("admission claim digest must be non-zero".into());
            }
            let response = json!({
                "ok": true,
                "node": node,
                "slot": frame.slot,
                "accepted": true,
                "frame_digest": hex::encode(digest),
                "admission_claim_digest": hex::encode(claim_digest),
            });

            // The idempotency row deliberately comes first inside the same
            // SQLite transaction. Any error or process death before COMMIT
            // rolls it and every effect back together.
            insert_request(database, principal, request_id, request_digest, &response)?;
            if fail_after_idempotency {
                return Err("injected crash after idempotency row".into());
            }
            if slot_rows.is_empty() {
                database.execute(&format!(
                    "INSERT INTO slots(slot,expected_digest,expected_count,state,duplicate_count) VALUES({}, {}, {expected_count}, 0, 0)",
                    frame.slot,
                    blob(expected_digest)
                ))?;
            }
            database.execute(&format!(
                "INSERT INTO entity_usage(scope_nullifier,epoch,requests,lots) VALUES({}, {epoch}, 1, 0) \
                 ON CONFLICT(scope_nullifier,epoch) DO UPDATE SET requests=requests+1",
                blob(scope_nullifier)
            ))?;
            let received_ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
                .min(i64::MAX as u128) as i64;
            database.execute(&format!(
                "INSERT INTO frames(principal,slot,frame_digest,frame,claim_digest,received_ns) VALUES({},{},{},{},{},{received_ns})",
                blob(principal.as_bytes()),
                frame.slot,
                blob(&digest),
                blob(raw),
                blob(claim_digest)
            ))?;
            Ok(response)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_frame_request(
        &self,
        node: u16,
        principal: &str,
        request_id: &str,
        request_digest: &[u8; 32],
        frame: &Frame,
        raw: &[u8],
        claim_digest: &[u8; 32],
        scope_nullifier: &[u8; 32],
        epoch: u64,
        limits: EntityLimits,
        expected_digest: &[u8; 32],
        expected_count: usize,
    ) -> Result<Value, String> {
        self.submit_frame_request_inner(
            node,
            principal,
            request_id,
            request_digest,
            frame,
            raw,
            claim_digest,
            scope_nullifier,
            epoch,
            limits,
            expected_digest,
            expected_count,
            false,
        )
    }

    pub(super) fn close_slot_request(
        &self,
        principal: &str,
        request_id: &str,
        request_digest: &[u8; 32],
        slot: u32,
        expected_digest: &[u8; 32],
        seal: impl FnOnce(Vec<StoredFrame>) -> Result<SealedSlot, String>,
    ) -> Result<Value, String> {
        let database = self.database.lock().expect("node database lock");
        transaction(&database, |database| {
            let rows = database.query(&format!(
                "SELECT hex(expected_digest),state,duplicate_count FROM slots WHERE slot={slot}"
            ))?;
            let Some(row) = rows.first() else {
                return Err("slot was never opened".into());
            };
            let stored_expected = hex::decode(row[0].as_deref().unwrap_or_default())
                .map_err(|error| error.to_string())?;
            if stored_expected != expected_digest {
                return Err("slot population changed after the slot was opened".into());
            }
            let duplicate_count = row
                .get(2)
                .and_then(Option::as_deref)
                .unwrap_or("0")
                .parse::<u64>()
                .map_err(|error| error.to_string())?;
            if duplicate_count != 0 {
                return Err(format!(
                    "slot contains {duplicate_count} duplicate frame submission(s)"
                ));
            }
            if row.get(1).and_then(Option::as_deref) == Some("1") {
                return Err("slot is already closed".into());
            }
            let frames = database
                .query(&format!(
                    "SELECT hex(principal),hex(frame),hex(claim_digest),received_ns FROM frames WHERE slot={slot} ORDER BY principal"
                ))?
                .into_iter()
                .map(|row| {
                    let principal = String::from_utf8(
                        hex::decode(row[0].as_deref().unwrap_or_default())
                            .map_err(|error| error.to_string())?,
                    )
                    .map_err(|error| error.to_string())?;
                    let raw = hex::decode(row[1].as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?;
                    let claim_digest: [u8; 32] = hex::decode(
                        row[2].as_deref().ok_or_else(|| {
                            "stored frame predates admission-claim binding".to_string()
                        })?,
                    )
                    .map_err(|error| error.to_string())?
                    .try_into()
                    .map_err(|_| "stored admission claim has the wrong size".to_string())?;
                    if claim_digest == ZERO_MANIFEST_DIGEST {
                        return Err("stored admission claim is zero".to_string());
                    }
                    let received_ns = row
                        .get(3)
                        .and_then(Option::as_deref)
                        .unwrap_or("0")
                        .parse::<u64>()
                        .map_err(|error| error.to_string())?;
                    Ok(StoredFrame {
                        principal,
                        raw,
                        received_ns,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            let sealed = seal(frames)?;
            let response = json!({
                "ok": true,
                "slot": slot,
                "closed": true,
                "frame_count": sealed.ordered.len(),
                "manifest_digest": hex::encode(sealed.manifest_digest),
                "batch_digest": hex::encode(sealed.batch_digest),
                "order_digest": hex::encode(sealed.order_digest),
            });
            insert_request(database, principal, request_id, request_digest, &response)?;
            database.execute(&format!(
                "UPDATE slots SET state=1,manifest_digest={},batch_digest={},order_digest={} WHERE slot={slot}",
                blob(&sealed.manifest_digest),
                blob(&sealed.batch_digest),
                blob(&sealed.order_digest)
            ))?;
            for (ordinal, (frame_principal, frame_digest)) in sealed.ordered.iter().enumerate() {
                database.execute(&format!(
                    "INSERT INTO sealed_frames(slot,ordinal,principal,frame_digest) VALUES({slot},{ordinal},{},{})",
                    blob(frame_principal.as_bytes()),
                    blob(frame_digest)
                ))?;
            }
            Ok(response)
        })
    }

    pub fn sealed_execution(&self, slot: u32) -> Result<SealedExecution, String> {
        let database = self.database.lock().expect("node database lock");
        let rows = database.query(&format!(
            "SELECT state,duplicate_count,hex(batch_digest),expected_count,hex(order_digest) FROM slots WHERE slot={slot}"
        ))?;
        let Some(row) = rows.first() else {
            return Err("slot was never opened".into());
        };
        let duplicate_count = row
            .get(1)
            .and_then(Option::as_deref)
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|error| error.to_string())?;
        if duplicate_count != 0 {
            return Err(format!(
                "slot contains {duplicate_count} duplicate frame submission(s)"
            ));
        }
        if row.first().and_then(Option::as_deref) != Some("1") {
            let expected_count = row
                .get(3)
                .and_then(Option::as_deref)
                .unwrap_or("0")
                .parse::<u64>()
                .map_err(|error| error.to_string())?;
            let actual_count = database
                .query(&format!("SELECT count(*) FROM frames WHERE slot={slot}"))?
                .first()
                .and_then(|row| row.first())
                .and_then(Option::as_deref)
                .unwrap_or("0")
                .parse::<u64>()
                .map_err(|error| error.to_string())?;
            if actual_count < expected_count {
                return Err(format!(
                    "fixed population incomplete: {} cover or request frame(s) missing",
                    expected_count - actual_count
                ));
            }
            return Err("slot is not closed".into());
        }
        let stored_batch: [u8; 32] =
            hex::decode(row.get(2).and_then(Option::as_deref).unwrap_or_default())
                .map_err(|error| error.to_string())?
                .try_into()
                .map_err(|_| "stored batch digest has the wrong size".to_string())?;
        let stored_order: [u8; 32] =
            hex::decode(row.get(4).and_then(Option::as_deref).unwrap_or_default())
                .map_err(|error| error.to_string())?
                .try_into()
                .map_err(|_| "stored order digest has the wrong size".to_string())?;
        let rows = database.query(&format!(
            "SELECT hex(sf.frame_digest),hex(f.frame),hex(sf.principal) FROM sealed_frames sf \
             LEFT JOIN frames f ON f.slot=sf.slot AND f.principal=sf.principal \
             WHERE sf.slot={slot} ORDER BY sf.ordinal"
        ))?;
        if rows.is_empty() {
            return Err("closed slot has no sealed frame manifest".into());
        }
        let mut frames = Vec::with_capacity(rows.len());
        let mut principals = Vec::with_capacity(rows.len());
        for row in rows {
            let expected = hex::decode(row[0].as_deref().unwrap_or_default())
                .map_err(|error| error.to_string())?;
            let raw = hex::decode(row[1].as_deref().unwrap_or_default())
                .map_err(|error| error.to_string())?;
            if Sha256::digest(&raw).as_slice() != expected {
                return Err("stored frame bytes do not match the closed-slot digest".into());
            }
            frames.push(raw);
            principals.push(
                String::from_utf8(
                    hex::decode(row[2].as_deref().unwrap_or_default())
                        .map_err(|error| error.to_string())?,
                )
                .map_err(|error| error.to_string())?,
            );
        }
        let actual = sealed_batch_digest(slot, &frames)?;
        if actual != stored_batch {
            return Err("stored frames do not match the closed-slot batch digest".into());
        }
        if sealed_order_digest(slot, &principals) != stored_order {
            return Err("stored principal order does not match the closed-slot digest".into());
        }
        Ok(SealedExecution {
            slot,
            batch_digest: stored_batch,
            frames,
        })
    }

    /// Return one participant's position in a closed fixed-population slot.
    /// The coordinator calls this for every registered principal on the fixed
    /// schedule; asking for a digest therefore does not identify which frame
    /// was real. The raw TLS certificate fingerprint never leaves the node.
    pub fn admission_position(
        &self,
        slot: u32,
        requested_principal: &[u8; 32],
    ) -> Result<AdmissionPosition, String> {
        let database = self.database.lock().expect("node database lock");
        let slot_rows = database.query(&format!(
            "SELECT state,hex(batch_digest),hex(order_digest) FROM slots WHERE slot={slot}"
        ))?;
        let Some(slot_row) = slot_rows.first() else {
            return Err("slot was never opened".into());
        };
        if slot_row.first().and_then(Option::as_deref) != Some("1") {
            return Err("slot is not closed".into());
        }
        let batch_digest: [u8; 32] = hex::decode(
            slot_row
                .get(1)
                .and_then(Option::as_deref)
                .unwrap_or_default(),
        )
        .map_err(|error| error.to_string())?
        .try_into()
        .map_err(|_| "stored batch digest has the wrong size".to_string())?;
        let order_digest: [u8; 32] = hex::decode(
            slot_row
                .get(2)
                .and_then(Option::as_deref)
                .unwrap_or_default(),
        )
        .map_err(|error| error.to_string())?
        .try_into()
        .map_err(|_| "stored order digest has the wrong size".to_string())?;
        let rows = database.query(&format!(
            "SELECT sf.ordinal,hex(sf.principal),hex(f.claim_digest) FROM sealed_frames sf \
             JOIN frames f ON f.slot=sf.slot AND f.principal=sf.principal \
             WHERE sf.slot={slot} ORDER BY sf.ordinal"
        ))?;
        for row in rows {
            let ordinal = row
                .first()
                .and_then(Option::as_deref)
                .unwrap_or_default()
                .parse::<u64>()
                .map_err(|error| error.to_string())?;
            let principal = String::from_utf8(
                hex::decode(row.get(1).and_then(Option::as_deref).unwrap_or_default())
                    .map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
            if admission_principal_digest(&principal)? == *requested_principal {
                let claim_digest: [u8; 32] =
                    hex::decode(row.get(2).and_then(Option::as_deref).unwrap_or_default())
                        .map_err(|error| error.to_string())?
                        .try_into()
                        .map_err(|_| "stored admission claim has the wrong size".to_string())?;
                if claim_digest == ZERO_MANIFEST_DIGEST {
                    return Err("stored admission claim is zero".into());
                }
                return Ok(AdmissionPosition {
                    sequence: ordinal
                        .checked_add(1)
                        .ok_or_else(|| "admission sequence overflow".to_string())?,
                    ticket_id: principal_ticket_id(slot, &principal)?,
                    batch_digest,
                    order_digest,
                    claim_digest,
                });
            }
        }
        Err("principal is not in the closed slot population".into())
    }

    pub fn entity_usage(
        &self,
        scope_nullifier: &[u8; 32],
        epoch: u64,
    ) -> Result<(u64, u64), String> {
        let rows = self
            .database
            .lock()
            .expect("node database lock")
            .query(&format!(
                "SELECT requests,lots FROM entity_usage WHERE scope_nullifier={} AND epoch={epoch}",
                blob(scope_nullifier)
            ))?;
        let Some(row) = rows.first() else {
            return Ok((0, 0));
        };
        let requests = row
            .first()
            .and_then(Option::as_deref)
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|error| error.to_string())?;
        let lots = row
            .get(1)
            .and_then(Option::as_deref)
            .unwrap_or("0")
            .parse::<u64>()
            .map_err(|error| error.to_string())?;
        Ok((requests, lots))
    }

    pub fn frames_for_slot(&self, slot: u32) -> Result<Vec<Vec<u8>>, String> {
        self.database
            .lock()
            .expect("node database lock")
            .query(&format!(
                "SELECT hex(frame) FROM frames WHERE slot={slot} ORDER BY principal"
            ))?
            .into_iter()
            .map(|row| {
                hex::decode(row[0].as_deref().unwrap_or_default())
                    .map_err(|error| error.to_string())
            })
            .collect()
    }

    pub(super) fn count(&self, table: &str) -> Result<u64, String> {
        let rows = self
            .database
            .lock()
            .expect("node database lock")
            .query(&format!("SELECT count(*) FROM {table}"))?;
        rows.first()
            .and_then(|row| row.first())
            .and_then(Option::as_deref)
            .ok_or_else(|| "SQLite count returned no value".to_string())?
            .parse()
            .map_err(|error: std::num::ParseIntError| error.to_string())
    }

    pub fn frame_count(&self) -> Result<u64, String> {
        self.count("frames")
    }

    pub fn request_count(&self) -> Result<u64, String> {
        self.count("requests")
    }
}

pub(super) fn expected_clients(principals: &BTreeMap<String, Principal>) -> Vec<String> {
    principals
        .iter()
        .filter(|(_, principal)| principal.role == Role::Client)
        .map(|(fingerprint, _)| fingerprint.clone())
        .collect()
}

pub(super) fn population_digest(principals: &[String]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"QOMM:NODE:EXPECTED-PRINCIPALS:v1");
    digest.update((principals.len() as u64).to_be_bytes());
    for principal in principals {
        digest.update((principal.len() as u64).to_be_bytes());
        digest.update(principal.as_bytes());
    }
    digest.finalize().into()
}

pub(super) fn sealed_batch_digest(slot: u32, frames: &[Vec<u8>]) -> Result<[u8; 32], String> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"QOMM:SEALED:BATCH:v1");
    bytes.extend_from_slice(&slot.to_be_bytes());
    bytes.extend_from_slice(
        &u32::try_from(frames.len())
            .map_err(|_| "sealed batch contains too many frames".to_string())?
            .to_be_bytes(),
    );
    for frame in frames {
        bytes.extend_from_slice(
            &u32::try_from(frame.len())
                .map_err(|_| "sealed frame is too large".to_string())?
                .to_be_bytes(),
        );
        bytes.extend_from_slice(frame);
    }
    Ok(Sha256::digest(bytes).into())
}

pub(super) fn sealed_order_digest(slot: u32, principals: &[String]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"QOMM:NODE:SEALED-ORDER:v1");
    digest.update(slot.to_be_bytes());
    digest.update((principals.len() as u64).to_be_bytes());
    for principal in principals {
        digest.update((principal.len() as u64).to_be_bytes());
        digest.update(principal.as_bytes());
    }
    digest.finalize().into()
}

pub(super) fn ticket_for_principal(
    slot: u32,
    principal: &str,
    authority: &SigningKey,
) -> Result<AdmissionTicket, String> {
    let ticket_id = principal_ticket_id(slot, principal)?;
    let mut ticket = AdmissionTicket {
        slot: u64::from(slot),
        ticket_id,
        issued_at: 0,
        expires_at: u64::MAX,
        signature: Signature::from_bytes(&[0; 64]),
    };
    ticket.signature = authority.try_sign(&ticket.unsigned()?)?;
    Ok(ticket)
}

pub(super) fn seal_stored_slot(
    node: u16,
    slot: u32,
    expected: &[String],
    stored: Vec<StoredFrame>,
    keys: &NodeSealingKeys,
) -> Result<SealedSlot, String> {
    let tickets = expected
        .iter()
        .map(|principal| ticket_for_principal(slot, principal, &keys.authority))
        .collect::<Result<Vec<_>, _>>()?;
    let mut principal_tickets = BTreeMap::new();
    let mut digest_principals = BTreeMap::new();
    for (principal, ticket) in expected.iter().zip(&tickets) {
        principal_tickets.insert(principal.clone(), ticket.clone());
        digest_principals.insert(ticket.digest()?, principal.clone());
    }
    let mut sealer = FixedSlotSealer::new(
        u64::from(slot),
        u64::from(node),
        unix_nanos().saturating_sub(1),
        tickets,
        keys.authority.verifying_key(),
        keys.beacon.verifying_key(),
        keys.node.clone(),
        ZERO_MANIFEST_DIGEST,
    )?;
    let deadline_ns = sealer.deadline_ns;
    for stored_frame in stored {
        let ticket = principal_tickets
            .get(&stored_frame.principal)
            .ok_or_else(|| "slot contains a frame from an unexpected principal".to_string())?;
        let frame = Frame::decode(&stored_frame.raw).map_err(|error| error.to_string())?;
        sealer.admit(ticket, frame, stored_frame.received_ns)?;
    }
    // All nodes derive the same slot rotation. A local close timestamp here
    // used to make honest nodes disagree on simultaneous-RFQ order. Because
    // every KYB-scoped entity contributes exactly one real-or-cover frame, the
    // query payload cannot grind this content-independent ordering key.
    let beacon_value: [u8; 32] = Sha256::new()
        .chain_update(b"QOMM:NODE:SLOT-ROTATION:v1")
        .chain_update(slot.to_be_bytes())
        .chain_update(population_digest(expected))
        .finalize()
        .into();
    let beacon = RandomnessBeacon::sign(u64::from(slot) + 1, beacon_value, &keys.beacon)?;
    let (frames, manifest) = sealer.close(&beacon, deadline_ns.saturating_add(1))?;
    let ordered = manifest
        .ordered_ticket_digests
        .iter()
        .zip(&manifest.ordered_frame_digests)
        .map(|(ticket, frame)| {
            digest_principals
                .get(ticket)
                .cloned()
                .map(|principal| (principal, *frame))
                .ok_or_else(|| "closed manifest contains an unexpected ticket".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let encoded = frames
        .iter()
        .map(|frame| frame.encode().to_vec())
        .collect::<Vec<_>>();
    let ordered_principals = ordered
        .iter()
        .map(|(principal, _)| principal.clone())
        .collect::<Vec<_>>();
    Ok(SealedSlot {
        manifest_digest: manifest.digest()?,
        batch_digest: sealed_batch_digest(slot, &encoded)?,
        order_digest: sealed_order_digest(slot, &ordered_principals),
        ordered,
    })
}
