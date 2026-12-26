//! MCP tool dispatch. Cloud mutations are serialized; SSH work runs independently.
use crate::{
    cloud, inventory, ssh,
    storage::{Store, StoredState},
};
use serde_json::{Value, json};
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{sync::Mutex, time::Instant};
use tokio_util::sync::CancellationToken;

pub const DEFAULT_SYNC_TTL: u64 = 60;
const SYNC_TIMEOUT: Duration = Duration::from_secs(120);
const CACHED_SSH_SYNC_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq)]
enum Refresh {
    HostRead,
    Connection,
    Inventory,
}

pub fn catalog() -> &'static Value {
    static CATALOG: OnceLock<Value> = OnceLock::new();
    CATALOG.get_or_init(|| {
        serde_json::from_str(include_str!("tool_catalog.json"))
            .expect("embedded catalog is valid JSON")
    })
}

#[derive(Debug)]
pub struct ToolError {
    pub code: &'static str,
    pub message: String,
}

impl ToolError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for ToolError {}

pub type ToolResult = Result<Value, ToolError>;

fn error(code: &'static str, e: impl std::fmt::Display) -> ToolError {
    ToolError::new(code, e.to_string())
}

fn login_failure(e: anyhow::Error) -> ToolError {
    let code = if e.downcast_ref::<cloud::OtpRequired>().is_some() {
        "otp_required"
    } else {
        "login_failed"
    };
    error(code, e)
}

pub struct Runtime {
    store: Mutex<Store>,
    mutation: Mutex<()>,
}

impl Runtime {
    pub fn new(store: Store) -> Arc<Self> {
        Arc::new(Self {
            store: Mutex::new(store),
            mutation: Mutex::new(()),
        })
    }

    async fn snapshot(&self) -> Result<StoredState, ToolError> {
        let mut store = self.store.lock().await;
        store.reload().map_err(|e| error("storage_error", e))?;
        Ok(store.state.clone())
    }

    async fn commit(&self, previous: &StoredState, next: StoredState) -> Result<(), ToolError> {
        let mut store = self.store.lock().await;
        store.reload().map_err(|e| error("storage_error", e))?;
        // A CLI in another process may have logged out while the HTTP request ran.
        // Never resurrect its old session or replace newer inventory.
        if serde_json::to_value(&store.state).ok() != serde_json::to_value(previous).ok() {
            return Err(ToolError::new(
                "state_changed",
                "Local state changed in another process; retry the operation.",
            ));
        }
        store.state = next;
        if let Err(e) = store.save() {
            let _ = store.reload();
            return Err(error("storage_error", e));
        }
        Ok(())
    }

    pub async fn call(&self, name: &str, args: Value, cancel: CancellationToken) -> ToolResult {
        validate(name, &args)?;
        if matches!(name, "exec" | "files") {
            // The SSH layer owns cancellation and closes every hop before returning.
            let (state, warning) = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(ToolError::new("cancelled", "Cancelled by the client")),
                value = self.ensure_fresh(Refresh::Connection) => value?,
            };
            if cancel.is_cancelled() {
                return Err(ToolError::new("cancelled", "Cancelled by the client"));
            }
            let spec = inventory::resolve(&state.inventory, required_string(&args, "name")?)
                .map_err(|e| match &warning {
                    Some(reason) => ToolError::new(
                        "sync_failed",
                        format!("{reason} Cached route unavailable: {e}"),
                    ),
                    None => error("ssh_failed", e),
                })?;
            let mut out = if name == "exec" {
                ssh::run_exec(&spec, &args, cancel)
                    .await
                    .map_err(|e| error("ssh_failed", e))?
            } else {
                ssh::run_files(&spec, &args, cancel)
                    .await
                    .map_err(|e| error("file_failed", e))?
            };
            if name == "exec" {
                out["ok"] = json!(out["timed_out"] != true && out["exit_code"] == 0);
            } else if args["action"] == "list"
                && let Some(page) = Pagination::from_args(&args)?
            {
                page.apply(&mut out, "entries")?;
            }
            if let Some(message) = warning {
                out["stale"] = json!(true);
                out["sync_error"] = json!(message);
                out["last_synced"] = json!(state.last_synced);
            }
            return Ok(out);
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ToolError::new("cancelled", "Cancelled by the client")),
            value = self.call_inner(name, &args) => value,
        }
    }

    async fn call_inner(&self, name: &str, args: &Value) -> ToolResult {
        match name {
            "status" => {
                let state = self.snapshot().await?;
                let session = state.session.as_ref().unwrap_or(&Value::Null);
                let mut out = inventory::counts(&state.inventory);
                out["logged_in"] = json!(login_identity(&state).is_some());
                out["username"] = session.get("username").cloned().unwrap_or(json!(""));
                out["encryption_schema"] = session
                    .get("encryption_schema")
                    .cloned()
                    .unwrap_or(json!(""));
                out["is_team"] = json!(is_team_account(&state));
                out["has_keypair"] = json!(
                    session["private_key"]
                        .as_str()
                        .is_some_and(|s| !s.is_empty())
                );
                out["last_synced"] = json!(state.last_synced.as_deref().unwrap_or(""));
                out["stale"] = json!(is_stale(state.last_synced.as_deref(), sync_ttl()));
                out["vault_remembered"] = json!(vault_password(&state).is_some());
                out["sync_ttl"] = json!(sync_ttl());
                append_unreadable_count(&mut out, &state.inventory);
                append_sync_warnings(&mut out, &state, args["diagnostics"] == true);
                Ok(out)
            }
            "login" => {
                let method = args["method"].as_str().unwrap_or("email");
                let _guard = self.mutation.lock().await;
                let previous = self.snapshot().await?;
                let mut next = previous.clone();
                if method == "google" {
                    let pending =
                        cloud::login_google_start().map_err(|e| error("login_failed", e))?;
                    next.pending_sso = Some(pending.clone());
                    self.commit(&previous, next).await?;
                    return Ok(pending);
                }
                let username = required_string(args, "username")?;
                let password = required_secret(args, "password")?;
                let session = cloud::login_email(username, password, args["otp"].as_str())
                    .await
                    .map_err(login_failure)?;
                let remember = args["remember"].as_bool().unwrap_or(true);
                let out = login_summary(&session, remember);
                next.session = Some(session);
                next.vault_password = remember.then(|| password.to_string());
                next.inventory = json!({});
                next.last_synced = None;
                next.pending_sso = None;
                self.commit(&previous, next).await?;
                Ok(out)
            }
            "login_complete" => {
                let _guard = self.mutation.lock().await;
                let previous = self.snapshot().await?;
                let pending = previous.pending_sso.as_ref().ok_or_else(|| {
                    ToolError::new(
                        "login_failed",
                        "Start Google sign-in with login(method=google) first.",
                    )
                })?;
                let password = required_secret(args, "password")?;
                let session = cloud::login_google_complete(
                    pending,
                    required_string(args, "callback_url")?,
                    password,
                    args["otp"].as_str(),
                )
                .await
                .map_err(login_failure)?;
                let remember = args["remember"].as_bool().unwrap_or(true);
                let out = login_summary(&session, remember);
                let mut next = previous.clone();
                next.session = Some(session);
                next.vault_password = remember.then(|| password.to_string());
                next.inventory = json!({});
                next.last_synced = None;
                next.pending_sso = None;
                self.commit(&previous, next).await?;
                Ok(out)
            }
            "logout" => {
                let _guard = self.mutation.lock().await;
                let previous = self.snapshot().await?;
                self.commit(&previous, StoredState::default()).await?;
                Ok(json!({"ok":true,"logged_in":false}))
            }
            "sync" => {
                let _guard = self.mutation.lock().await;
                let previous = self.snapshot().await?;
                let deadline = Instant::now() + SYNC_TIMEOUT;
                let (_sync, previous) = self.begin_sync(&previous, deadline).await?;
                let supplied = args["password"].as_str().filter(|s| !s.is_empty());
                let password = supplied
                    .map(str::to_owned)
                    .or_else(|| vault_password(&previous))
                    .ok_or_else(password_required)?;
                let mut next = self
                    .pull_state(&previous, &password, deadline)
                    .await
                    .map_err(|e| error("sync_failed", e))?;
                if let Some(password) = supplied
                    && args["remember"].as_bool().unwrap_or(true)
                {
                    next.vault_password = Some(password.to_string());
                }
                let counts = inventory::counts(&next.inventory);
                let mut out = json!({"ok":true,"last_synced":next.last_synced,"hosts":counts["hosts"],"counts":counts,"vault_remembered":vault_password(&next).is_some()});
                append_unreadable_count(&mut out, &next.inventory);
                append_sync_warnings(&mut out, &next, false);
                self.commit(&previous, next).await?;
                Ok(out)
            }
            "hosts" | "host" => {
                let (state, warning) = self.ensure_fresh(Refresh::HostRead).await?;
                let mut out = if name == "hosts" {
                    let hosts = inventory::hosts(&state.inventory, args["query"].as_str())
                        .map_err(|e| error("inventory_failed", e))?;
                    json!({"count":hosts.as_array().map_or(0, Vec::len),"hosts":hosts})
                } else {
                    inventory::host_details(
                        &state.inventory,
                        required_string(args, "name")?,
                        account_agent_forwarding(&state),
                    )
                    .map_err(|e| error("host_not_found", e))?
                };
                if name == "hosts" {
                    append_unreadable_count(&mut out, &state.inventory);
                    if let Some(page) = Pagination::from_args(args)? {
                        page.apply(&mut out, "hosts")?;
                    }
                }
                if let Some(message) = warning {
                    out["stale"] = json!(true);
                    out["sync_error"] = json!(message);
                    if name == "host" {
                        out["ssh_command"] = Value::Null;
                        out["ssh_command_reason"] = json!("Sync before generating an SSH command.");
                    }
                }
                Ok(out)
            }
            "inventory" => {
                let (state, _) = self.ensure_fresh(Refresh::Inventory).await?;
                let kind = required_string(args, "kind")?;
                let mut out = inventory::list(
                    &state.inventory,
                    kind,
                    args["include_script"].as_bool().unwrap_or(true),
                )
                .map_err(|e| error("inventory_failed", e))?;
                append_unreadable_count(&mut out, &state.inventory);
                if let Some(page) = Pagination::from_args(args)? {
                    page.apply(&mut out, "items")?;
                }
                Ok(out)
            }
            _ => Err(ToolError::new("unknown_tool", "Unknown tool")),
        }
    }

    async fn begin_sync(
        &self,
        previous: &StoredState,
        deadline: Instant,
    ) -> Result<(std::fs::File, StoredState), ToolError> {
        login_identity(previous).ok_or_else(not_signed_in)?;
        let directory = self.store.lock().await.directory.clone();
        let guard = tokio::time::timeout_at(deadline, crate::storage::sync_lock(&directory))
            .await
            .map_err(|_| ToolError::new("sync_failed", "Cloud synchronization timed out."))?
            .map_err(|e| error("storage_error", e))?;
        Ok((guard, self.same_login_snapshot(previous).await?))
    }

    // A second terminal may have refreshed, signed out or switched accounts
    // while this call waited for the sync lock or the cloud.
    async fn same_login_snapshot(&self, previous: &StoredState) -> Result<StoredState, ToolError> {
        let identity = login_identity(previous).ok_or_else(not_signed_in)?;
        let current = self.snapshot().await?;
        if identity != login_identity(&current).ok_or_else(not_signed_in)? {
            return Err(ToolError::new(
                "state_changed",
                "Termius login changed in another process; retry the operation.",
            ));
        }
        Ok(current)
    }

    async fn pull_state(
        &self,
        previous: &StoredState,
        password: &str,
        deadline: Instant,
    ) -> anyhow::Result<StoredState> {
        let mut next = previous.clone();
        let session = next.session.as_mut().ok_or_else(not_signed_in)?;
        let snapshot = tokio::time::timeout_at(deadline, cloud::pull(session, password))
            .await
            .map_err(|_| cloud::Unavailable("Cloud synchronization timed out."))??;
        let timestamp = match snapshot.get("last_synced") {
            Some(Value::String(s)) if !s.is_empty() => s.clone(),
            Some(v) if v.is_number() => v.to_string(),
            _ => now_timestamp(),
        };
        next.inventory = snapshot;
        next.last_synced = Some(timestamp);
        Ok(next)
    }

    async fn ensure_fresh(
        &self,
        mode: Refresh,
    ) -> Result<(StoredState, Option<String>), ToolError> {
        let _guard = self.mutation.lock().await;
        let previous = self.snapshot().await?;
        let ttl = if mode == Refresh::HostRead {
            600
        } else {
            sync_ttl()
        };
        let fresh = |state: &StoredState| {
            !is_stale(state.last_synced.as_deref(), ttl)
                && state.inventory.get("host_set").is_some()
        };
        if fresh(&previous) {
            login_identity(&previous).ok_or_else(not_signed_in)?;
            vault_password(&previous).ok_or_else(password_required)?;
            return Ok((previous, None));
        }
        let cached_ssh = mode == Refresh::Connection && has_cached_hosts(&previous);
        let deadline = Instant::now()
            + if cached_ssh {
                CACHED_SSH_SYNC_TIMEOUT
            } else {
                SYNC_TIMEOUT
            };
        let (_sync, previous) = match self.begin_sync(&previous, deadline).await {
            Ok(ready) => ready,
            Err(e) if cached_ssh && e.code == "sync_failed" => {
                return self.cached_connection(&previous, e).await;
            }
            Err(e) => return Err(e),
        };
        let password = vault_password(&previous).ok_or_else(password_required)?;
        if fresh(&previous) {
            return Ok((previous, None));
        }
        match self.pull_state(&previous, &password, deadline).await {
            Ok(next) => {
                self.commit(&previous, next.clone()).await?;
                Ok((next, None))
            }
            Err(e) if mode == Refresh::HostRead => Ok((previous, Some(e.to_string()))),
            Err(e) if mode == Refresh::Connection && cloud::is_unavailable(&e) => {
                self.cached_connection(&previous, error("sync_failed", e))
                    .await
            }
            Err(e) => Err(error("sync_failed", e)),
        }
    }

    async fn cached_connection(
        &self,
        previous: &StoredState,
        failure: ToolError,
    ) -> Result<(StoredState, Option<String>), ToolError> {
        let current = self.same_login_snapshot(previous).await?;
        vault_password(&current).ok_or_else(password_required)?;
        if !has_cached_hosts(&current) {
            return Err(failure);
        }
        let warning =
            is_stale(current.last_synced.as_deref(), sync_ttl()).then_some(failure.message);
        Ok((current, warning))
    }
}

fn has_cached_hosts(state: &StoredState) -> bool {
    state.last_synced.is_some()
        && state.inventory["host_set"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
}

fn login_summary(session: &Value, remembered: bool) -> Value {
    json!({"ok":true,"username":session["username"],"encryption_schema":session["encryption_schema"],"vault_remembered":remembered})
}

// Lists must still disclose an incomplete vault. Cached transport diagnostics
// do not belong on every unrelated successful action.
fn append_unreadable_count(out: &mut Value, snapshot: &Value) {
    if let Some(count) = snapshot["unreadable_entities"].as_u64()
        && count > 0
    {
        out["unreadable_entities"] = json!(count);
    }
}

fn is_team_account(state: &StoredState) -> bool {
    state
        .session
        .as_ref()
        .is_some_and(|session| session["is_team"] == true || session["is_team"] == "yes")
}

fn append_sync_warnings(out: &mut Value, state: &StoredState, diagnostics: bool) {
    let Some(warnings) = state.inventory["sync_warnings"].as_array() else {
        return;
    };
    let is_team = is_team_account(state);
    let visible: Vec<&str> = warnings
        .iter()
        .filter_map(Value::as_str)
        .filter(|warning| {
            if *warning == cloud::TEAM_VAULT_KEYS_WARNING {
                // This controls display only. A personal account may still
                // need shared keys, so cloud retrieval must not use this flag.
                is_team
            } else {
                diagnostics
            }
        })
        .collect();
    if !visible.is_empty() {
        out["sync_warnings"] = json!(visible);
    }
}

fn account_agent_forwarding(state: &StoredState) -> bool {
    let setting = state
        .session
        .as_ref()
        .and_then(|session| session.pointer("/settings/agent_forwarding"));
    // Python defaults a missing saved setting to yes. Cloud values first pass
    // through set_settings(), which uses Python truthiness rather than parsing
    // yes/no strings. Match that conversion for the raw JSON cached here.
    match setting {
        None => true,
        Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(value)) => value.as_f64().is_some_and(|value| value != 0.0),
        Some(Value::String(value)) => !value.is_empty(),
        Some(Value::Array(value)) => !value.is_empty(),
        Some(Value::Object(value)) => !value.is_empty(),
    }
}

struct Pagination {
    offset: usize,
    limit: Option<usize>,
}

impl Pagination {
    fn from_args(args: &Value) -> Result<Option<Self>, ToolError> {
        if args.get("offset").is_none() && args.get("limit").is_none() {
            return Ok(None);
        }
        let offset = match args.get("offset") {
            None => 0,
            Some(value) => value
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| {
                    ToolError::new("invalid_argument", "offset must be a nonnegative integer")
                })?,
        };
        let limit = args
            .get("limit")
            .map(|value| {
                value
                    .as_u64()
                    .filter(|n| (1..=10_000).contains(n))
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or_else(|| {
                        ToolError::new(
                            "invalid_argument",
                            "limit must be an integer from 1 to 10000",
                        )
                    })
            })
            .transpose()?;
        Ok(Some(Self { offset, limit }))
    }

    fn apply(&self, out: &mut Value, field: &str) -> Result<(), ToolError> {
        let items = out
            .get_mut(field)
            .and_then(Value::as_array_mut)
            .ok_or_else(|| ToolError::new("internal_error", "Invalid list result"))?;
        let total = items.len();
        let start = self.offset.min(total);
        let count = self.limit.unwrap_or(total).min(total - start);
        let end = start + count;
        items.truncate(end);
        items.drain(..start);
        out["count"] = json!(count);
        out["total"] = json!(total);
        out["offset"] = json!(self.offset);
        out["next_offset"] = json!((end < total).then_some(end));
        Ok(())
    }
}

fn not_signed_in() -> ToolError {
    ToolError::new("not_signed_in", "Not signed in. Call login.")
}
fn password_required() -> ToolError {
    ToolError::new(
        "vault_password_required",
        "Vault password is required. Pass it to sync, set TERMIUS_VAULT_PASSWORD, or sign in with remember=true.",
    )
}
fn login_identity(state: &StoredState) -> Option<(&str, &str)> {
    let session = state.session.as_ref()?;
    let username = session["username"].as_str()?;
    let token = session["apikey"].as_str()?;
    (!username.is_empty() && !token.is_empty()).then_some((username, token))
}
fn vault_password(state: &StoredState) -> Option<String> {
    std::env::var("TERMIUS_VAULT_PASSWORD")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| state.vault_password.clone().filter(|s| !s.is_empty()))
}
pub fn sync_ttl() -> u64 {
    std::env::var("TERMIUS_SYNC_TTL")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_SYNC_TTL)
}
pub fn is_stale(raw: Option<&str>, ttl: u64) -> bool {
    let Some(raw) = raw else { return true };
    let raw = raw.trim();
    let seconds = raw
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .or_else(|| {
            OffsetDateTime::parse(raw, &Rfc3339)
                .ok()
                .map(|d| d.unix_timestamp() as f64)
        })
        .or_else(|| {
            // Source-compatible naive ISO timestamps explicitly mean UTC.
            // Appending Z cannot turn an already offset-aware malformed value valid.
            let normalized = format!("{}Z", raw.replacen(' ', "T", 1));
            OffsetDateTime::parse(&normalized, &Rfc3339)
                .ok()
                .map(|date| date.unix_timestamp() as f64)
        });
    match seconds {
        Some(v) => {
            let age = OffsetDateTime::now_utc().unix_timestamp() as f64 - v;
            age < -300.0 || age >= ttl as f64
        }
        None => true,
    }
}
fn now_timestamp() -> String {
    let now = OffsetDateTime::now_utc();
    now.format(&Rfc3339)
        .unwrap_or_else(|_| now.unix_timestamp().to_string())
}
fn required_string<'a>(args: &'a Value, key: &str) -> Result<&'a str, ToolError> {
    args[key]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ToolError::new("invalid_argument", format!("{key} is required")))
}
fn required_secret<'a>(args: &'a Value, key: &str) -> Result<&'a str, ToolError> {
    args[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ToolError::new("invalid_argument", format!("{key} is required")))
}
pub fn validate(name: &str, args: &Value) -> Result<(), ToolError> {
    let tool = catalog()
        .as_array()
        .expect("catalog array")
        .iter()
        .find(|t| t["name"] == name)
        .ok_or_else(|| ToolError::new("unknown_tool", "Unknown tool"))?;
    let object = args
        .as_object()
        .ok_or_else(|| ToolError::new("invalid_argument", "arguments must be an object"))?;
    let schema = &tool["inputSchema"];
    if let Some(required) = schema["required"].as_array() {
        for key in required {
            if !object.contains_key(key.as_str().expect("property name")) {
                return Err(ToolError::new(
                    "invalid_argument",
                    format!("{} is required", key.as_str().unwrap()),
                ));
            }
        }
    }
    for (key, property) in schema["properties"].as_object().unwrap() {
        if let Some(value) = object.get(key) {
            let valid = match property["type"].as_str() {
                Some("string") => value.is_string(),
                Some("integer") => value.is_u64() || value.is_i64(),
                Some("boolean") => value.is_boolean(),
                _ => true,
            };
            if !valid {
                return Err(ToolError::new(
                    "invalid_argument",
                    format!("{key} has an invalid type"),
                ));
            }
            if let Some(values) = property["enum"].as_array()
                && !values.contains(value)
            {
                return Err(ToolError::new(
                    "invalid_argument",
                    format!("{key} has an unsupported value"),
                ));
            }
        }
    }
    if let Some(v) = object.get("timeout")
        && !v.as_u64().is_some_and(|n| (1..=86400).contains(&n))
    {
        return Err(ToolError::new(
            "invalid_argument",
            "timeout must be an integer from 1 to 86400 seconds",
        ));
    }
    if name == "exec" {
        required_string(args, "command")?;
        if let Some(value) = object.get("max_output_chars")
            && !value.as_u64().is_some_and(|n| n <= 200_000)
        {
            return Err(ToolError::new(
                "invalid_argument",
                "max_output_chars must be an integer from 0 to 200000",
            ));
        }
    }
    if matches!(name, "hosts" | "inventory") || (name == "files" && args["action"] == "list") {
        Pagination::from_args(args)?;
    }
    if name == "files" {
        let action = required_string(args, "action")?;
        if action != "list" {
            required_string(args, "path")?;
            if args.get("offset").is_some() || args.get("limit").is_some() {
                return Err(ToolError::new(
                    "invalid_argument",
                    "limit and offset are only supported by files action=list",
                ));
            }
        }
        if matches!(action, "get" | "put") {
            required_string(args, "local_path")?;
        }
        if action == "rename" {
            required_string(args, "dest")?;
        }
        if action == "write" && args["content"].as_str().is_none() {
            return Err(ToolError::new("invalid_argument", "content is required"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cached_ssh_rechecks_local_state_after_cloud_failure() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("state");
        let mut peer = Store::open_with(directory.clone(), None, Some("0"))?;
        peer.state.session = Some(json!({"username":"fixture","apikey":"device-token"}));
        peer.state.vault_password = Some("test-password".into());
        peer.state.last_synced = Some("0".into());
        peer.state.inventory = json!({"host_set":[{"id":42}]});
        peer.save()?;
        let previous = peer.state.clone();
        let runtime = Runtime::new(Store::open_with(directory, None, Some("0"))?);
        let fallback =
            || runtime.cached_connection(&previous, ToolError::new("sync_failed", "offline"));

        // A malformed local session fails before making a network request.
        let result = runtime.ensure_fresh(Refresh::Connection).await;
        assert_eq!(result.err().unwrap().code, "sync_failed");
        let (state, warning) = fallback().await?;
        assert_eq!(warning.as_deref(), Some("offline"));
        assert_eq!(state.last_synced.as_deref(), Some("0"));

        peer.state.inventory = json!({"host_set":[]});
        peer.save()?;
        assert_eq!(fallback().await.err().unwrap().code, "sync_failed");
        peer.state.inventory = json!({"host_set":[{"id":43}]});
        peer.state.last_synced = Some(now_timestamp());
        peer.save()?;
        let (state, warning) = fallback().await?;
        assert!(warning.is_none());
        assert_eq!(state.inventory["host_set"][0]["id"], 43);
        peer.state.session = Some(json!({"username":"fixture","apikey":"new-token"}));
        peer.save()?;
        assert_eq!(fallback().await.err().unwrap().code, "state_changed");
        peer.state = StoredState::default();
        peer.save()?;
        assert_eq!(fallback().await.err().unwrap().code, "not_signed_in");
        Ok(())
    }

    #[tokio::test]
    async fn waiting_terminal_reuses_a_refresh_but_never_switches_logins() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("state");
        let mut peer = Store::open_with(directory.clone(), None, Some("0"))?;
        peer.state.session = Some(json!({"username":"fixture","apikey":"fixture-token"}));
        peer.state.vault_password = Some("fixture-password".into());
        peer.save()?;
        let runtime = Runtime::new(Store::open_with(directory.clone(), None, Some("0"))?);

        for switch_login in [false, true] {
            peer.state.last_synced = None;
            peer.save()?;
            let guard = crate::storage::sync_lock(&directory).await?;
            let pending = runtime.ensure_fresh(Refresh::Connection);
            tokio::pin!(pending);
            assert!(futures_util::poll!(&mut pending).is_pending());
            if switch_login {
                peer.state.session = Some(json!({"username":"fixture","apikey":"another-token"}));
            }
            peer.state.inventory = json!({"host_set":[{"id":42}]});
            peer.state.last_synced = Some(now_timestamp());
            peer.save()?;
            drop(guard);
            let result = tokio::time::timeout(Duration::from_secs(2), pending).await?;
            if switch_login {
                assert_eq!(result.err().unwrap().code, "state_changed");
            } else {
                let (state, warning) = result?;
                assert!(warning.is_none());
                assert_eq!(state.inventory["host_set"][0]["id"], 42);
            }
        }
        Ok(())
    }

    #[test]
    fn warning_projection_is_account_aware_without_mutating_cached_diagnostics() {
        const OTHER_WARNING: &str = "Personal keyserver keys could not be authenticated";
        for flag in [
            json!(true),
            json!(false),
            json!("yes"),
            json!("no"),
            Value::Null,
        ] {
            let state = StoredState {
                session: Some(json!({"is_team":flag})),
                inventory: json!({"sync_warnings":[cloud::TEAM_VAULT_KEYS_WARNING, OTHER_WARNING]}),
                ..StoredState::default()
            };
            let cached = state.inventory.clone();
            for diagnostics in [false, true] {
                let mut out = json!({});
                append_sync_warnings(&mut out, &state, diagnostics);
                let mut expected = Vec::new();
                if flag == true || flag == "yes" {
                    expected.push(cloud::TEAM_VAULT_KEYS_WARNING);
                }
                if diagnostics {
                    expected.push(OTHER_WARNING);
                }
                if expected.is_empty() {
                    assert!(out.get("sync_warnings").is_none());
                } else {
                    assert_eq!(out["sync_warnings"], json!(expected));
                }
                assert_eq!(state.inventory, cached);
            }
        }
        for warnings in [Value::Null, json!([]), json!([null, 1, false, {}])] {
            let state = StoredState {
                session: Some(json!({"is_team":true})),
                inventory: json!({"sync_warnings":warnings}),
                ..StoredState::default()
            };
            let mut out = json!({});
            append_sync_warnings(&mut out, &state, true);
            assert!(out.get("sync_warnings").is_none());
        }
    }

    #[test]
    fn account_forwarding_matches_python_cloud_setting_truthiness_and_saved_default() {
        assert!(account_agent_forwarding(&StoredState::default()));
        let mut state = StoredState {
            session: Some(json!({"settings":{}})),
            ..StoredState::default()
        };
        assert!(account_agent_forwarding(&state));
        for (setting, expected) in [
            (json!(true), true),
            (json!(false), false),
            (Value::Null, false),
            (json!(0), false),
            (json!(0.0), false),
            (json!(-0.0), false),
            (json!(1), true),
            (json!(-1), true),
            (json!(0.01), true),
            (json!(u64::MAX), true),
            (json!(""), false),
            (json!("yes"), true),
            (json!("no"), true),
            (json!("false"), true),
            (json!([]), false),
            (json!([false]), true),
            (json!({}), false),
            (json!({"enabled":false}), true),
        ] {
            state.session.as_mut().unwrap()["settings"]["agent_forwarding"] = setting.clone();
            assert_eq!(account_agent_forwarding(&state), expected, "{setting}");
        }
    }

    #[test]
    fn otp_retry_code_depends_on_the_challenge_type_not_error_text() {
        let challenge = anyhow::Error::new(cloud::OtpRequired).context("Sign-in challenge");
        assert_eq!(login_failure(challenge).code, "otp_required");
        let ordinary = anyhow::anyhow!("A non-challenge error mentioning OTP or 2FA");
        assert_eq!(login_failure(ordinary).code, "login_failed");
    }

    #[test]
    fn validation_does_not_coerce_destructive_arguments() {
        assert!(
            validate(
                "files",
                &json!({"name":"x","action":"rm","path":"/x","recursive":"false"})
            )
            .is_err()
        );
        assert!(validate("exec", &json!({"name":"x","command":"true","timeout":0})).is_err());
        assert!(validate("exec", &json!({"name":"x","command":"true","timeout":1.5})).is_err());
        assert!(validate("status", &json!({"i":"client-injected intent"})).is_ok());
        assert!(
            validate(
                "files",
                &json!({"name":"x","action":"write","path":"/x","content":""})
            )
            .is_ok()
        );
        assert!(validate("files", &json!({"name":"x","action":"get","path":"/x"})).is_err());
    }
    #[test]
    fn invalid_output_controls_are_rejected_before_cloud_or_ssh_work() {
        for value in [
            json!(-1),
            json!(0),
            json!(10_001),
            json!(u64::MAX),
            json!(null),
            json!(1.5),
            json!("1"),
            json!(true),
        ] {
            assert!(validate("hosts", &json!({"limit":value})).is_err());
            assert!(validate("inventory", &json!({"kind":"groups","limit":value})).is_err());
            assert!(validate("files", &json!({"name":"x","action":"list","limit":value})).is_err());
        }
        for value in [json!(-1), json!(null), json!(1.5), json!("1"), json!(true)] {
            assert!(validate("hosts", &json!({"offset":value})).is_err());
        }
        for value in [
            json!(-1),
            json!(200_001),
            json!(null),
            json!("16"),
            json!(1.5),
        ] {
            assert!(
                validate(
                    "exec",
                    &json!({"name":"x","command":"true","max_output_chars":value})
                )
                .is_err()
            );
        }
        assert!(validate("status", &json!({"diagnostics":"false"})).is_err());
        assert!(
            validate(
                "inventory",
                &json!({"kind":"snippets","include_script":"false"})
            )
            .is_err()
        );
        assert!(
            validate(
                "files",
                &json!({"name":"x","action":"rm","path":"/x","limit":1})
            )
            .is_err()
        );
        assert!(
            validate(
                "exec",
                &json!({"name":"x","command":"true","max_output_chars":0})
            )
            .is_ok()
        );
        assert!(validate("hosts", &json!({"limit":1,"offset":0})).is_ok());
    }
    #[test]
    fn stale_dates_are_conservative() {
        assert!(is_stale(None, 60));
        assert!(is_stale(Some("NaN"), 60));
        assert!(is_stale(Some("not-a-date"), 60));
        assert!(is_stale(Some("2999-01-01T00:00:00Z"), 60));
        assert!(!is_stale(Some(&now_timestamp()), 60));
        assert!(is_stale(Some("0"), 60));
    }
    #[test]
    fn tool_catalog_is_compatible() {
        let tools = catalog().as_array().unwrap();
        assert_eq!(tools.len(), 10);
        for tool in tools {
            assert_eq!(tool["outputSchema"]["type"], "object");
        }
        assert!(validate("unrecognized", &json!({})).is_err());
    }
}
