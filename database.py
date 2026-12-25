"""ExnessBot persistence layer (SQLite).

Everything the application stores lives here: users and authentication state,
encrypted broker credentials, per-account settings, positions, trades, equity,
daily-risk state, order intents (idempotency), emergency-stop flags, learning
outcomes and decisions, and a secret-free audit log.

Design rules
  * Every account-scoped function takes (user_id, account_label). No function
    returns another user's rows; no query omits the user_id predicate.
  * Plaintext passwords, broker secrets and encryption keys are never stored.
    Broker credentials are AES-256-GCM encrypted with a key derived from the
    KEYS_PASSPHRASE environment variable (never written to the database).
  * Migrations are additive and idempotent. Existing rows are never deleted or
    overwritten by a migration; a verified backup is taken first.
  * All writes go through transaction() (BEGIN IMMEDIATE) so they are atomic.

Environment
  SQLITE_DB_PATH   absolute path of the database file (default ./data/exnessbot.sqlite3)
  KEYS_PASSPHRASE  20+ characters; required to save/read broker credentials
  OWNER_EMAIL      the one address that may hold the 'owner' role
  DB_BACKUP_KEEP   number of automatic pre-migration backups to retain (default 5)
"""
import base64
import contextlib
import hashlib
import hmac
import json
import math
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SCHEMA_VERSION = 5
VERIFIED_PNL_STATUS = "broker_realized_net"
STRATEGIES = ("scalp", "day", "swing", "scalp_money")


class DatabaseError(RuntimeError):
    """Base class for persistence failures."""


class CredentialError(DatabaseError):
    """Stored credentials cannot be read or written safely."""


class AccountConflictError(ValueError):
    """An Exness account is already bound elsewhere or would be replaced unsafely."""


# ----------------------------------------------------------------------------
# Connection handling
# ----------------------------------------------------------------------------
def _database_path():
    configured = os.getenv("SQLITE_DB_PATH", "").strip()
    if configured:
        path = Path(configured).expanduser()
        if not path.is_absolute():
            raise RuntimeError("SQLITE_DB_PATH must be an absolute path")
    else:
        path = Path(__file__).resolve().parent / "data" / "exnessbot.sqlite3"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def get_connection():
    """Open a short-lived connection. Callers must close it (prefer transaction())."""
    conn = sqlite3.connect(str(_database_path()), timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


@contextlib.contextmanager
def transaction():
    """Atomic write transaction. Commits on success, rolls back on any exception."""
    conn = get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        else:
            conn.execute("COMMIT")
    finally:
        conn.close()


@contextlib.contextmanager
def _reader():
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()


def check_connection():
    """Safe health probe: never exposes paths, credentials or row contents."""
    with _reader() as conn:
        conn.execute("SELECT 1").fetchone()
        version = conn.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0] \
            if _table_exists(conn, "schema_migrations") else 0
    return {"ok": True, "database": _database_path().name, "migrations_applied": int(version)}


def _table_exists(conn, name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _columns(conn, table):
    return {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}


# ----------------------------------------------------------------------------
# Backups
# ----------------------------------------------------------------------------
def backup_database(reason="manual", dest_dir=None):
    """Write a consistent copy of the database using SQLite's online backup API.

    Safe to run while the application is live. Returns the backup path.
    """
    src_path = _database_path()
    if not src_path.exists():
        raise DatabaseError("There is no database file to back up yet")
    directory = Path(dest_dir) if dest_dir else src_path.parent / "backups"
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    safe_reason = re.sub(r"[^A-Za-z0-9_-]", "", str(reason))[:24] or "backup"
    target = directory / f"{src_path.stem}-{safe_reason}-{stamp}.sqlite3"
    source = sqlite3.connect(str(src_path), timeout=30)
    try:
        dest = sqlite3.connect(str(target))
        try:
            source.backup(dest)
        finally:
            dest.close()
    finally:
        source.close()
    with contextlib.suppress(OSError):
        os.chmod(target, 0o600)
    return target


def _prune_backups(directory, keep):
    files = sorted(Path(directory).glob("*-pre-migration-*.sqlite3"))
    for old in files[:-max(1, keep)]:
        with contextlib.suppress(OSError):
            old.unlink()


# ----------------------------------------------------------------------------
# Credential encryption (AES-256-GCM, keys derived from KEYS_PASSPHRASE)
# ----------------------------------------------------------------------------
_MASTER_CACHE = {}
_MASTER_LOCK = threading.Lock()
_V2_MAGIC = b"\x02"


def _passphrase():
    phrase = os.getenv("KEYS_PASSPHRASE", "")
    if len(phrase) < 20:
        raise CredentialError("KEYS_PASSPHRASE must be configured (20+ characters) before broker credentials are used")
    return phrase


def credential_encryption_ready():
    return len(os.getenv("KEYS_PASSPHRASE", "")) >= 20


def _master_key():
    phrase = _passphrase()
    tag = hashlib.sha256(phrase.encode("utf-8")).digest()
    with _MASTER_LOCK:
        cached = _MASTER_CACHE.get(tag)
        if cached is None:
            cached = hashlib.scrypt(phrase.encode("utf-8"), salt=b"exnessbot-master-v2",
                                    n=2 ** 14, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)
            _MASTER_CACHE.clear()
            _MASTER_CACHE[tag] = cached
        return cached


def _hkdf(salt, info, length=32):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(_master_key())


def encrypt_secret(plaintext, aad):
    """Encrypt bytes with a fresh random salt and nonce; binds the blob to `aad`."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext must be bytes")
    salt, nonce = os.urandom(16), os.urandom(12)
    key = _hkdf(salt, b"exnessbot-credential-v2")
    return _V2_MAGIC + salt + nonce + AESGCM(key).encrypt(nonce, bytes(plaintext), aad)


def decrypt_secret(blob, aad):
    blob = bytes(blob)
    if len(blob) < 1 + 16 + 12 + 16 or blob[:1] != _V2_MAGIC:
        raise CredentialError("Unrecognised credential encryption format")
    salt, nonce, body = blob[1:17], blob[17:29], blob[29:]
    try:
        return AESGCM(_hkdf(salt, b"exnessbot-credential-v2")).decrypt(nonce, body, aad)
    except Exception as exc:
        raise CredentialError("Stored credentials cannot be decrypted; verify KEYS_PASSPHRASE") from exc


def _decrypt_legacy_v1(blob):
    """Read blobs written by earlier releases (PyNaCl SecretBox, static scrypt salt)."""
    try:
        from nacl.secret import SecretBox  # optional: needed only to read pre-v3 rows
    except ImportError as exc:
        raise CredentialError("These credentials use the legacy format; install PyNaCl (pip install pynacl) "
                              "so they can be read and upgraded") from exc
    key = hashlib.scrypt(_passphrase().encode("utf-8"), salt=b"exnessbot-user-broker-v1",
                         n=2 ** 14, r=8, p=1, dklen=SecretBox.KEY_SIZE, maxmem=64 * 1024 * 1024)
    try:
        return SecretBox(key).decrypt(bytes(blob))
    except Exception as exc:
        raise CredentialError("Stored credentials cannot be decrypted; verify KEYS_PASSPHRASE") from exc


def _aad(user_id, label):
    return f"exnessbot|cred|v2|{int(user_id)}|{label}".encode("utf-8")


def account_fingerprint(account_id):
    """Keyed, non-reversible identifier used to prevent duplicate Exness bindings."""
    key = _hkdf(b"exnessbot-fingerprint", b"exnessbot-account-fingerprint-v1")
    return hmac.new(key, str(account_id).strip().encode("utf-8"), hashlib.sha256).hexdigest()


def _open_payload(row, user_id, label):
    version = int(row["encryption_version"] or 1) if "encryption_version" in row.keys() else 1
    if version >= 2:
        raw = decrypt_secret(row["encrypted_payload"], _aad(user_id, label))
    else:
        raw = _decrypt_legacy_v1(row["encrypted_payload"])
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise CredentialError("Stored credentials are corrupted") from exc
    if not isinstance(payload, dict):
        raise CredentialError("Stored credentials are corrupted")
    return payload


# ----------------------------------------------------------------------------
# Schema and migrations
# ----------------------------------------------------------------------------
OWNER_EMAIL = os.getenv("OWNER_EMAIL", "muyangaconrad09@gmail.com").strip().lower()

_BASE_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('owner','user')),
        status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','active','suspended','removed')),
        email_verified_at TEXT,
        failed_login_count INTEGER NOT NULL DEFAULT 0 CHECK(failed_login_count >= 0),
        locked_until TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""",
    "CREATE INDEX IF NOT EXISTS idx_users_status ON users(status)",
    """CREATE TABLE IF NOT EXISTS email_verification_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        code_hash TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used_at TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS pending_registrations (
        email TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        code_hash TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""",
    "CREATE INDEX IF NOT EXISTS idx_email_codes_user_expiry ON email_verification_codes(user_id, expires_at)",
    """CREATE TABLE IF NOT EXISTS broker_credentials (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        broker TEXT NOT NULL DEFAULT 'exness',
        account_label TEXT NOT NULL DEFAULT 'primary',
        encrypted_payload BLOB NOT NULL,
        account_mode TEXT NOT NULL DEFAULT 'unknown' CHECK(account_mode IN ('unknown','demo','live')),
        live_trading_enabled INTEGER NOT NULL DEFAULT 0 CHECK(live_trading_enabled IN (0,1)),
        live_confirmed_at TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(user_id, broker, account_label),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS user_settings (
        user_id INTEGER PRIMARY KEY, settings_json TEXT NOT NULL,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS user_positions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        broker_position_id TEXT NOT NULL, symbol TEXT NOT NULL, position_json TEXT NOT NULL,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(user_id, broker_position_id),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_user_positions_user ON user_positions(user_id)",
    """CREATE TABLE IF NOT EXISTS user_trades (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        broker_trade_id TEXT, symbol TEXT NOT NULL, pnl NUMERIC NOT NULL DEFAULT 0,
        trade_json TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_user_trades_user_time ON user_trades(user_id, created_at)",
    """CREATE TABLE IF NOT EXISTS user_equity_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, equity NUMERIC NOT NULL,
        recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_user_equity_user_time ON user_equity_history(user_id, recorded_at)",
    """CREATE TABLE IF NOT EXISTS user_daily_risk (
        user_id INTEGER NOT NULL, trading_date TEXT NOT NULL, starting_equity NUMERIC NOT NULL,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(user_id, trading_date),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS user_account_settings (
        user_id INTEGER NOT NULL, account_label TEXT NOT NULL,
        settings_json TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(user_id,account_label),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS user_account_positions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        account_label TEXT NOT NULL, broker_position_id TEXT NOT NULL,
        symbol TEXT NOT NULL, position_json TEXT NOT NULL,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(user_id,account_label,broker_position_id),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_account_positions_scope ON user_account_positions(user_id,account_label)",
    """CREATE TABLE IF NOT EXISTS user_account_trades (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        account_label TEXT NOT NULL, broker_trade_id TEXT, symbol TEXT NOT NULL,
        pnl NUMERIC NOT NULL DEFAULT 0, trade_json TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_account_trades_scope ON user_account_trades(user_id,account_label,created_at)",
    """CREATE TABLE IF NOT EXISTS user_account_equity_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        account_label TEXT NOT NULL, equity NUMERIC NOT NULL,
        recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_account_equity_scope ON user_account_equity_history(user_id,account_label,recorded_at)",
    """CREATE TABLE IF NOT EXISTS schema_migrations (
        migration_key TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""",
    """CREATE TABLE IF NOT EXISTS user_account_daily_risk (
        user_id INTEGER NOT NULL, account_label TEXT NOT NULL,
        trading_date TEXT NOT NULL, starting_equity NUMERIC NOT NULL,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(user_id,account_label,trading_date),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS user_account_management_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        account_label TEXT NOT NULL, broker_position_id TEXT, symbol TEXT NOT NULL,
        event_json TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    "CREATE INDEX IF NOT EXISTS idx_account_management_scope ON user_account_management_events(user_id,account_label,id)",
)

# Tables whose rows belong to one (user, account) and are removed with that account.
ACCOUNT_SCOPED_TABLES = (
    "user_account_settings", "user_account_positions", "user_account_trades",
    "user_account_equity_history", "user_account_daily_risk", "user_account_management_events",
    "account_controls", "order_intents", "learning_outcomes", "learning_decisions",
)


def _migrate_legacy_broker_unique(conn):
    """Older drafts allowed one broker account per user; rebuild so named accounts coexist."""
    legacy = named = False
    for index in conn.execute("PRAGMA index_list(broker_credentials)").fetchall():
        if not index["unique"]:
            continue
        cols = [r["name"] for r in conn.execute("PRAGMA index_info(" + str(index["name"]) + ")").fetchall()]
        legacy = legacy or cols == ["user_id", "broker"]
        named = named or cols == ["user_id", "broker", "account_label"]
    if legacy:
        conn.execute("DROP TABLE IF EXISTS broker_credentials_new")
        conn.execute("""CREATE TABLE broker_credentials_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            broker TEXT NOT NULL DEFAULT 'exness', account_label TEXT NOT NULL DEFAULT 'primary',
            encrypted_payload BLOB NOT NULL,
            account_mode TEXT NOT NULL DEFAULT 'unknown' CHECK(account_mode IN ('unknown','demo','live')),
            live_trading_enabled INTEGER NOT NULL DEFAULT 0 CHECK(live_trading_enabled IN (0,1)),
            live_confirmed_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id,broker,account_label),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)""")
        conn.execute("""INSERT INTO broker_credentials_new
            (id,user_id,broker,account_label,encrypted_payload,account_mode,live_trading_enabled,
             live_confirmed_at,created_at,updated_at)
            SELECT id,user_id,broker,account_label,encrypted_payload,account_mode,live_trading_enabled,
                   live_confirmed_at,created_at,updated_at FROM broker_credentials""")
        conn.execute("DROP TABLE broker_credentials")
        conn.execute("ALTER TABLE broker_credentials_new RENAME TO broker_credentials")
    elif not named:
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_broker_credentials_named "
                     "ON broker_credentials(user_id,broker,account_label)")


def _add_missing_columns(conn, table, columns):
    existing = _columns(conn, table)
    for name, definition in columns.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


def _mig_legacy_columns(conn):
    _add_missing_columns(conn, "users", {
        "password_hash": "TEXT NOT NULL DEFAULT ''", "email_verified_at": "TEXT",
        "failed_login_count": "INTEGER NOT NULL DEFAULT 0", "locked_until": "TEXT"})
    _add_missing_columns(conn, "broker_credentials", {
        "account_label": "TEXT NOT NULL DEFAULT 'primary'",
        "live_trading_enabled": "INTEGER NOT NULL DEFAULT 0", "live_confirmed_at": "TEXT"})
    _migrate_legacy_broker_unique(conn)


def _mig_account_scoped_storage_v1(conn):
    """Copy legacy user-level history into the 'primary' account namespace (copy, never move)."""
    conn.execute("""INSERT OR IGNORE INTO user_account_settings(user_id,account_label,settings_json,updated_at)
        SELECT user_id,'primary',settings_json,updated_at FROM user_settings""")
    conn.execute("""INSERT OR IGNORE INTO user_account_positions(user_id,account_label,broker_position_id,symbol,position_json,updated_at)
        SELECT user_id,'primary',broker_position_id,symbol,position_json,updated_at FROM user_positions""")
    conn.execute("""INSERT INTO user_account_trades(user_id,account_label,broker_trade_id,symbol,pnl,trade_json,created_at)
        SELECT user_id,'primary',broker_trade_id,symbol,pnl,trade_json,created_at FROM user_trades""")
    conn.execute("""INSERT INTO user_account_equity_history(user_id,account_label,equity,recorded_at)
        SELECT user_id,'primary',equity,recorded_at FROM user_equity_history""")
    conn.execute("""INSERT OR IGNORE INTO user_account_daily_risk(user_id,account_label,trading_date,starting_equity,updated_at)
        SELECT user_id,'primary',trading_date,starting_equity,updated_at FROM user_daily_risk""")


def _mig_v3_security_and_integrity(conn):
    _add_missing_columns(conn, "users", {
        "session_version": "INTEGER NOT NULL DEFAULT 1", "last_login_at": "TEXT"})
    _add_missing_columns(conn, "pending_registrations", {"attempts": "INTEGER NOT NULL DEFAULT 0"})
    _add_missing_columns(conn, "broker_credentials", {
        "account_fingerprint": "TEXT", "encryption_version": "INTEGER NOT NULL DEFAULT 1",
        "last_verified_mode": "TEXT", "last_verified_at": "TEXT"})
    conn.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_broker_unique_fingerprint
        ON broker_credentials(account_fingerprint) WHERE account_fingerprint IS NOT NULL""")
    _add_missing_columns(conn, "user_account_daily_risk", {
        "peak_equity": "NUMERIC", "halted": "INTEGER NOT NULL DEFAULT 0",
        "halt_reason": "TEXT", "halted_at": "TEXT"})
    # A unique trade id per account stops one close being recorded twice. Only create the
    # index when existing data has no duplicates; otherwise the application-level check in
    # append_trade() still enforces it and the legacy rows are left untouched.
    dup = conn.execute("""SELECT 1 FROM user_account_trades WHERE broker_trade_id IS NOT NULL
        GROUP BY user_id,account_label,broker_trade_id HAVING COUNT(*)>1 LIMIT 1""").fetchone()
    if not dup:
        conn.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_account_trades_unique_close
            ON user_account_trades(user_id,account_label,broker_trade_id) WHERE broker_trade_id IS NOT NULL""")


def _mig_v3_controls_orders_learning_audit(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS account_controls (
        user_id INTEGER NOT NULL, account_label TEXT NOT NULL,
        emergency_stopped INTEGER NOT NULL DEFAULT 0 CHECK(emergency_stopped IN (0,1)),
        emergency_reason TEXT, emergency_at TEXT,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(user_id,account_label),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS order_intents (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, account_label TEXT NOT NULL,
        intent_key TEXT NOT NULL, strategy TEXT, symbol TEXT NOT NULL, side TEXT NOT NULL,
        volume NUMERIC NOT NULL, status TEXT NOT NULL DEFAULT 'pending'
            CHECK(status IN ('pending','submitted','confirmed','rejected','failed','unknown','expired')),
        broker_operation_id TEXT, broker_position_id TEXT, detail TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(user_id,account_label,intent_key),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_order_intents_scope ON order_intents(user_id,account_label,status)")
    conn.execute("""CREATE TABLE IF NOT EXISTS learning_outcomes (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, account_label TEXT NOT NULL,
        strategy TEXT NOT NULL, symbol TEXT NOT NULL, side TEXT NOT NULL, session TEXT NOT NULL,
        setup_type TEXT NOT NULL, pnl NUMERIC NOT NULL, r_multiple REAL, reason TEXT,
        broker_trade_id TEXT, closed_at INTEGER NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)""")
    conn.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_learning_unique_close
        ON learning_outcomes(user_id,account_label,broker_trade_id) WHERE broker_trade_id IS NOT NULL""")
    conn.execute("""CREATE INDEX IF NOT EXISTS idx_learning_scope
        ON learning_outcomes(user_id,account_label,strategy,closed_at)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS learning_decisions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, account_label TEXT NOT NULL,
        strategy TEXT, decision_type TEXT NOT NULL, symbol TEXT, detail_json TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_learning_decisions_scope ON learning_decisions(user_id,account_label,id)")
    conn.execute("""CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, account_label TEXT,
        event TEXT NOT NULL, detail_json TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_scope ON audit_log(user_id,id)")


def _mig_v3_user_role_hygiene(conn):
    # Never keep an active account that has no verified e-mail, and never keep an owner
    # other than the configured identity. These only tighten access; no rows are removed.
    conn.execute("UPDATE users SET status='pending' WHERE status='active' AND email_verified_at IS NULL")
    conn.execute("UPDATE users SET role='user' WHERE role='owner' AND lower(email)<>?", (OWNER_EMAIL,))
    conn.execute("UPDATE users SET role='owner' WHERE lower(email)=? AND status<>'removed'", (OWNER_EMAIL,))



def _mig_v4_auth_flow(conn):
    """Registration profile, e-mail link tokens, password reset and platform controls (additive only)."""
    _add_missing_columns(conn, "users", {"full_name": "TEXT", "terms_accepted_at": "TEXT", "password_changed_at": "TEXT"})
    _add_missing_columns(conn, "pending_registrations", {"full_name": "TEXT", "token_hash": "TEXT", "terms_accepted_at": "TEXT"})
    _add_missing_columns(conn, "account_controls", {"emergency_source": "TEXT NOT NULL DEFAULT 'user'"})
    conn.execute("""CREATE TABLE IF NOT EXISTS password_resets (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        code_hash TEXT NOT NULL, token_hash TEXT NOT NULL, expires_at TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0, used_at TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets(user_id, used_at)")
    conn.execute("""CREATE TABLE IF NOT EXISTS platform_controls (
        name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_by INTEGER,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")


def _mig_v5_cash_strategy(conn):
    """Additive, account-scoped CASH strategy storage. Existing trading rows are untouched."""
    conn.execute("""CREATE TABLE IF NOT EXISTS cash_strategy_configs (
        user_id INTEGER NOT NULL, account_label TEXT NOT NULL, config_json TEXT NOT NULL,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(user_id,account_label),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS cash_baskets (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, account_label TEXT NOT NULL,
        basket_id TEXT NOT NULL, symbol TEXT NOT NULL, side TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open', basket_json TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(user_id,account_label,basket_id),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cash_baskets_scope ON cash_baskets(user_id,account_label,status)")
    conn.execute("""CREATE TABLE IF NOT EXISTS cash_learning_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, account_label TEXT NOT NULL,
        environment TEXT NOT NULL, record_type TEXT NOT NULL, symbol TEXT, basket_id TEXT,
        record_json TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cash_learning_scope ON cash_learning_records(user_id,account_label,environment,id)")
    conn.execute("""CREATE TABLE IF NOT EXISTS cash_performance_stats (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, account_label TEXT NOT NULL,
        trading_date TEXT NOT NULL, stats_json TEXT NOT NULL,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(user_id,account_label,trading_date),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)""")

# Ordered, idempotent, recorded in schema_migrations. Keys are permanent identifiers.
MIGRATIONS = (
    ("legacy_columns_v1", _mig_legacy_columns),
    ("account_scoped_storage_v1", _mig_account_scoped_storage_v1),
    ("v3_security_and_integrity", _mig_v3_security_and_integrity),
    ("v3_controls_orders_learning_audit", _mig_v3_controls_orders_learning_audit),
    ("v3_user_role_hygiene", _mig_v3_user_role_hygiene),
    ("v4_auth_flow", _mig_v4_auth_flow),
    ("v5_cash_strategy", _mig_v5_cash_strategy),
)


def _pending_migrations(conn):
    if not _table_exists(conn, "schema_migrations"):
        return [key for key, _ in MIGRATIONS]
    done = {r["migration_key"] for r in conn.execute("SELECT migration_key FROM schema_migrations")}
    return [key for key, _ in MIGRATIONS if key not in done]


def initialize_schema():
    """Create or upgrade the schema. Safe to run on every start; never deletes user rows."""
    path = _database_path()
    existed = path.exists() and path.stat().st_size > 0
    backup = None
    if existed:
        probe = get_connection()
        try:
            has_users = _table_exists(probe, "users")
            has_rows = has_users and probe.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None
            pending = _pending_migrations(probe) if has_users else []
        finally:
            probe.close()
        if has_rows and pending:
            backup = backup_database("pre-migration")
            with contextlib.suppress(Exception):
                _prune_backups(backup.parent, int(os.getenv("DB_BACKUP_KEEP", "5")))
    conn = get_connection()
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        for statement in _BASE_SCHEMA:
            conn.execute(statement)
    finally:
        conn.close()
    applied = []
    for key, fn in MIGRATIONS:
        with transaction() as tx:
            if tx.execute("SELECT 1 FROM schema_migrations WHERE migration_key=?", (key,)).fetchone():
                continue
            fn(tx)
            tx.execute("INSERT INTO schema_migrations(migration_key) VALUES(?)", (key,))
            applied.append(key)
    upgraded = backfill_credential_metadata() if credential_encryption_ready() else 0
    purge_expired_auth_records()
    with _reader() as r:
        tables = r.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchone()[0]
        users = r.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    return {"ok": True, "schema": "ready", "schema_version": SCHEMA_VERSION,
            "database": _database_path().name, "tables": int(tables), "users": int(users),
            "migrations_applied": applied, "backup": backup.name if backup else None,
            "credentials_upgraded": upgraded}


def backfill_credential_metadata():
    """Upgrade legacy credential rows (fingerprint + v2 encryption) without changing their contents."""
    upgraded = 0
    with _reader() as conn:
        rows = conn.execute("""SELECT user_id,account_label FROM broker_credentials
            WHERE account_fingerprint IS NULL OR encryption_version < 2""").fetchall()
    for row in rows:
        try:
            get_broker_credentials(row["user_id"], row["account_label"])
            upgraded += 1
        except Exception:
            continue  # unreadable rows are left exactly as they are
    return upgraded


# ----------------------------------------------------------------------------
# Audit log (never stores secrets)
# ----------------------------------------------------------------------------
_SECRET_KEY = re.compile(r"(?i)(pass|secret|token|private|api_?key|authorization|cookie|credential|code_hash)")


def _scrub(value, depth=0):
    if depth > 4:
        return "…"
    if isinstance(value, dict):
        return {str(k)[:48]: ("[REDACTED]" if _SECRET_KEY.search(str(k)) else _scrub(v, depth + 1))
                for k, v in list(value.items())[:40]}
    if isinstance(value, (list, tuple)):
        return [_scrub(v, depth + 1) for v in list(value)[:40]]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:300]


def audit(event, user_id=None, account_label=None, detail=None):
    """Append a security/lifecycle event. Failure to audit must never break trading."""
    try:
        payload = json.dumps(_scrub(detail or {}), separators=(",", ":"))[:2000]
        with transaction() as conn:
            conn.execute("INSERT INTO audit_log(user_id,account_label,event,detail_json) VALUES(?,?,?,?)",
                         (int(user_id) if user_id is not None else None,
                          str(account_label)[:48] if account_label else None, str(event)[:64], payload))
        return True
    except Exception:
        return False


def list_audit(user_id, limit=100):
    limit = max(1, min(int(limit), 500))
    with _reader() as conn:
        rows = conn.execute("SELECT event,account_label,detail_json,created_at FROM audit_log "
                            "WHERE user_id=? ORDER BY id DESC LIMIT ?", (int(user_id), limit)).fetchall()
    return [{"event": r["event"], "account_label": r["account_label"],
             "detail": json.loads(r["detail_json"]), "at": r["created_at"]} for r in rows]


# ----------------------------------------------------------------------------
# Accounts and authentication
# ----------------------------------------------------------------------------
def _clean_name(value):
    name = " ".join(str(value or "").split())[:80]
    return name or None


def _norm_email(email):
    value = str(email or "").strip().lower()
    if not value or len(value) > 254 or "@" not in value or "." not in value.rsplit("@", 1)[-1]:
        raise ValueError("A valid email address is required")
    return value


def create_user(email, password_hash, full_name=None):
    """Register a pending user; owner status is reserved for OWNER_EMAIL."""
    normalized = _norm_email(email)
    if not isinstance(password_hash, str) or not password_hash:
        raise ValueError("A password hash is required")
    with transaction() as conn:
        if conn.execute("SELECT 1 FROM users WHERE lower(email)=? LIMIT 1", (normalized,)).fetchone():
            raise ValueError("An account with this email already exists")
        role = "owner" if normalized == OWNER_EMAIL else "user"
        cur = conn.execute("INSERT INTO users (email,password_hash,role,status,email_verified_at,full_name) "
                           "VALUES (?,?,?,'pending',NULL,?)", (normalized, password_hash, role, _clean_name(full_name)))
        return {"id": cur.lastrowid, "email": normalized, "role": role, "status": "pending"}


def get_user_by_email(email):
    with _reader() as conn:
        row = conn.execute("""SELECT id,email,password_hash,role,status,email_verified_at,
            failed_login_count,locked_until,session_version,full_name FROM users WHERE email=? LIMIT 1""",
                           (str(email or "").strip().lower(),)).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id):
    """Minimum identity needed to validate a session (no password hash)."""
    try:
        uid = int(user_id)
    except (TypeError, ValueError, OverflowError):
        return None
    with _reader() as conn:
        row = conn.execute("SELECT id,email,role,status,session_version,full_name FROM users WHERE id=? LIMIT 1",
                           (uid,)).fetchone()
        return dict(row) if row else None


def save_pending_registration(email, password_hash, code_hash, expires_at, full_name=None,
                              token_hash=None, terms_accepted=False):
    normalized = _norm_email(email)
    if not isinstance(password_hash, str) or not password_hash:
        raise ValueError("A password hash is required")
    if not isinstance(code_hash, str) or len(code_hash) != 64:
        raise ValueError("Invalid verification code hash")
    if token_hash is not None and (not isinstance(token_hash, str) or len(token_hash) != 64):
        raise ValueError("Invalid verification token hash")
    with transaction() as conn:
        existing = conn.execute("SELECT status FROM users WHERE lower(email)=?", (normalized,)).fetchone()
        if existing and existing["status"] != "pending":
            raise ValueError("An account with this email already exists or is unavailable")
        conn.execute("""INSERT INTO pending_registrations(email,password_hash,code_hash,expires_at,attempts,full_name,
                token_hash,terms_accepted_at) VALUES(?,?,?,?,0,?,?,CASE WHEN ? THEN CURRENT_TIMESTAMP END)
            ON CONFLICT(email) DO UPDATE SET
            password_hash=excluded.password_hash,code_hash=excluded.code_hash,
            expires_at=excluded.expires_at,attempts=0,created_at=CURRENT_TIMESTAMP,
            full_name=COALESCE(excluded.full_name,pending_registrations.full_name),
            token_hash=excluded.token_hash,
            terms_accepted_at=COALESCE(excluded.terms_accepted_at,pending_registrations.terms_accepted_at)""",
                     (normalized, password_hash, code_hash, str(expires_at), _clean_name(full_name), token_hash,
                      1 if terms_accepted else 0))


def get_pending_registration(email):
    with _reader() as conn:
        row = conn.execute("""SELECT email,password_hash,code_hash,expires_at,full_name,created_at,
            CAST((julianday('now')-julianday(created_at))*86400 AS INTEGER) AS age_seconds
            FROM pending_registrations WHERE email=? AND expires_at > datetime('now')""",
                           (str(email or "").strip().lower(),)).fetchone()
        return dict(row) if row else None


MAX_VERIFICATION_ATTEMPTS = 5


def complete_pending_registration(email, code_hash=None, token_hash=None):
    """Activate an account when the e-mailed code OR link token matches. Single use: the pending
    record is deleted on success. Wrong guesses are counted per registration and the record is
    destroyed after MAX_VERIFICATION_ATTEMPTS."""
    normalized = str(email or "").strip().lower()
    if not code_hash and not token_hash:
        return None
    with transaction() as conn:
        pending = conn.execute("""SELECT password_hash,code_hash,token_hash,attempts,full_name,terms_accepted_at
            FROM pending_registrations WHERE email=? AND expires_at > datetime('now')""", (normalized,)).fetchone()
        if not pending:
            return None
        matched = bool(code_hash and hmac.compare_digest(str(pending["code_hash"]), str(code_hash)))
        if not matched and token_hash and pending["token_hash"]:
            matched = hmac.compare_digest(str(pending["token_hash"]), str(token_hash))
        if not matched:
            attempts = int(pending["attempts"] or 0) + 1
            if attempts >= MAX_VERIFICATION_ATTEMPTS:
                conn.execute("DELETE FROM pending_registrations WHERE email=?", (normalized,))
            else:
                conn.execute("UPDATE pending_registrations SET attempts=? WHERE email=?", (attempts, normalized))
            return None
        existing = conn.execute("SELECT id,status FROM users WHERE lower(email)=?", (normalized,)).fetchone()
        role = "owner" if normalized == OWNER_EMAIL else "user"
        if existing and existing["status"] != "pending":
            conn.execute("DELETE FROM pending_registrations WHERE email=?", (normalized,))
            return None
        if existing:
            conn.execute("""UPDATE users SET password_hash=?,role=?,status='active',
                email_verified_at=CURRENT_TIMESTAMP,failed_login_count=0,locked_until=NULL,
                full_name=COALESCE(?,full_name),terms_accepted_at=COALESCE(?,terms_accepted_at),
                updated_at=CURRENT_TIMESTAMP WHERE id=?""",
                         (pending["password_hash"], role, pending["full_name"], pending["terms_accepted_at"], existing["id"]))
            user_id = existing["id"]
        else:
            cur = conn.execute("""INSERT INTO users(email,password_hash,role,status,email_verified_at,full_name,terms_accepted_at)
                VALUES(?,?,?,'active',CURRENT_TIMESTAMP,?,?)""",
                               (normalized, pending["password_hash"], role, pending["full_name"], pending["terms_accepted_at"]))
            user_id = cur.lastrowid
        conn.execute("DELETE FROM pending_registrations WHERE email=?", (normalized,))
        return {"id": user_id, "email": normalized, "role": role, "status": "active", "full_name": pending["full_name"]}


def save_email_verification_code(user_id, code_hash, expires_at):
    if not isinstance(code_hash, str) or len(code_hash) != 64:
        raise ValueError("Invalid verification code hash")
    with transaction() as conn:
        conn.execute("DELETE FROM email_verification_codes WHERE user_id=? AND used_at IS NULL", (int(user_id),))
        conn.execute("INSERT INTO email_verification_codes(user_id,code_hash,expires_at) VALUES(?,?,?)",
                     (int(user_id), code_hash, str(expires_at)))


def verify_email_code(email, code_hash):
    normalized = str(email or "").strip().lower()
    with transaction() as conn:
        row = conn.execute("""SELECT u.id,u.email,u.role,u.status,c.id AS code_id
            FROM users u JOIN email_verification_codes c ON c.user_id=u.id
            WHERE lower(u.email)=? AND c.code_hash=? AND c.used_at IS NULL AND c.expires_at > datetime('now')
            ORDER BY c.id DESC LIMIT 1""", (normalized, code_hash)).fetchone()
        if not row or row["status"] in ("suspended", "removed"):
            return None
        conn.execute("UPDATE email_verification_codes SET used_at=CURRENT_TIMESTAMP WHERE id=?", (row["code_id"],))
        conn.execute("UPDATE users SET status='active',email_verified_at=CURRENT_TIMESTAMP,"
                     "updated_at=CURRENT_TIMESTAMP WHERE id=?", (row["id"],))
        return {"id": row["id"], "email": row["email"], "role": row["role"], "status": "active"}


LOGIN_LOCK_THRESHOLD = 5
LOGIN_LOCK_MINUTES = 15


def is_login_locked(user):
    """True while the account's lock window is open. Evaluated before any password check."""
    if not user or not user.get("locked_until"):
        return False
    try:
        until = datetime.fromisoformat(str(user["locked_until"]).replace("Z", ""))
    except ValueError:
        return True  # unreadable lock value: fail closed
    if until.tzinfo is not None:
        until = until.astimezone(timezone.utc).replace(tzinfo=None)
    return until > datetime.now(timezone.utc).replace(tzinfo=None)


def register_login_failure(user_id):
    """Atomically count a failed sign-in and lock the account at the threshold."""
    with transaction() as conn:
        row = conn.execute("SELECT failed_login_count FROM users WHERE id=?", (int(user_id),)).fetchone()
        if not row:
            return {"failed": 0, "locked": False}
        count = int(row["failed_login_count"] or 0) + 1
        if count >= LOGIN_LOCK_THRESHOLD:
            conn.execute("UPDATE users SET failed_login_count=0,locked_until=datetime('now',?),"
                         "updated_at=CURRENT_TIMESTAMP WHERE id=?", (f"+{LOGIN_LOCK_MINUTES} minutes", int(user_id)))
            return {"failed": count, "locked": True}
        conn.execute("UPDATE users SET failed_login_count=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
                     (count, int(user_id)))
        return {"failed": count, "locked": False}


def set_login_failure(user_id, count, lock_minutes=LOGIN_LOCK_MINUTES):
    with transaction() as conn:
        if count >= LOGIN_LOCK_THRESHOLD:
            conn.execute("UPDATE users SET failed_login_count=0,locked_until=datetime('now',?),"
                         "updated_at=CURRENT_TIMESTAMP WHERE id=?", (f"+{int(lock_minutes)} minutes", user_id))
        else:
            conn.execute("UPDATE users SET failed_login_count=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
                         (int(count), user_id))


def clear_login_failures(user_id):
    with transaction() as conn:
        conn.execute("UPDATE users SET failed_login_count=0,locked_until=NULL,last_login_at=CURRENT_TIMESTAMP,"
                     "updated_at=CURRENT_TIMESTAMP WHERE id=?", (user_id,))


def list_users():
    with _reader() as conn:
        return [dict(r) for r in conn.execute("""SELECT u.id,u.email,u.full_name,u.role,u.status,u.created_at,u.last_login_at,
            (SELECT COUNT(*) FROM broker_credentials b WHERE b.user_id=u.id) AS account_count
            FROM users u ORDER BY u.id ASC""").fetchall()]


def set_user_status(user_id, status):
    """Owner action. Suspension bumps session_version so existing sessions die immediately."""
    if status not in ("active", "suspended", "removed"):
        raise ValueError("Invalid account status")
    with transaction() as conn:
        cur = conn.execute("""UPDATE users SET status=?,
            email_verified_at=CASE WHEN ?='active' THEN COALESCE(email_verified_at,CURRENT_TIMESTAMP) ELSE email_verified_at END,
            session_version=session_version+1, updated_at=CURRENT_TIMESTAMP
            WHERE id=? AND role <> 'owner'""", (status, status, user_id))
        return cur.rowcount > 0


def bump_session_version(user_id):
    with transaction() as conn:
        conn.execute("UPDATE users SET session_version=session_version+1 WHERE id=?", (int(user_id),))



# ----------------------------------------------------------------------------
# Password reset (e-mailed one-time code and/or link token; single use; attempt-limited)
# ----------------------------------------------------------------------------
MAX_RESET_ATTEMPTS = 5


def create_password_reset(user_id, code_hash, token_hash, expires_at):
    """Start a reset for an ACTIVE user. Any earlier unused reset is invalidated first."""
    if len(str(code_hash)) != 64 or len(str(token_hash)) != 64:
        raise ValueError("Invalid reset hashes")
    with transaction() as conn:
        conn.execute("UPDATE password_resets SET used_at=CURRENT_TIMESTAMP WHERE user_id=? AND used_at IS NULL", (int(user_id),))
        conn.execute("INSERT INTO password_resets(user_id,code_hash,token_hash,expires_at) VALUES(?,?,?,?)",
                     (int(user_id), code_hash, token_hash, str(expires_at)))


def last_password_reset_age_seconds(user_id):
    with _reader() as conn:
        row = conn.execute("""SELECT CAST((julianday('now')-julianday(created_at))*86400 AS INTEGER) FROM password_resets
            WHERE user_id=? ORDER BY id DESC LIMIT 1""", (int(user_id),)).fetchone()
        return int(row[0]) if row and row[0] is not None else None


def consume_password_reset(email, new_password_hash, code_hash=None, token_hash=None):
    """Atomically verify a reset credential and set the new password. Returns the user or None.
    Success: marks the reset used, ends every existing session (session_version bump) and clears
    login lockouts. Failure: counts an attempt; the reset dies after MAX_RESET_ATTEMPTS."""
    if not (code_hash or token_hash) or not isinstance(new_password_hash, str) or not new_password_hash:
        return None
    with transaction() as conn:
        user = conn.execute("SELECT id,email,role,status FROM users WHERE lower(email)=?",
                            (str(email or "").strip().lower(),)).fetchone()
        if not user or user["status"] != "active":
            return None
        reset = conn.execute("""SELECT id,code_hash,token_hash,attempts FROM password_resets
            WHERE user_id=? AND used_at IS NULL AND expires_at > datetime('now') ORDER BY id DESC LIMIT 1""",
                             (user["id"],)).fetchone()
        if not reset:
            return None
        ok = bool(code_hash and hmac.compare_digest(str(reset["code_hash"]), str(code_hash)))
        if not ok and token_hash:
            ok = hmac.compare_digest(str(reset["token_hash"]), str(token_hash))
        if not ok:
            attempts = int(reset["attempts"] or 0) + 1
            if attempts >= MAX_RESET_ATTEMPTS:
                conn.execute("UPDATE password_resets SET used_at=CURRENT_TIMESTAMP,attempts=? WHERE id=?", (attempts, reset["id"]))
            else:
                conn.execute("UPDATE password_resets SET attempts=? WHERE id=?", (attempts, reset["id"]))
            return None
        conn.execute("UPDATE password_resets SET used_at=CURRENT_TIMESTAMP WHERE user_id=? AND used_at IS NULL", (user["id"],))
        conn.execute("""UPDATE users SET password_hash=?,failed_login_count=0,locked_until=NULL,
            session_version=session_version+1,password_changed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?""",
                     (new_password_hash, user["id"]))
        return {"id": user["id"], "email": user["email"], "role": user["role"], "status": user["status"]}


def purge_expired_auth_records():
    """Housekeeping: remove expired pending registrations, codes and resets (never users)."""
    with transaction() as conn:
        conn.execute("DELETE FROM pending_registrations WHERE expires_at <= datetime('now','-1 day')")
        conn.execute("DELETE FROM email_verification_codes WHERE expires_at <= datetime('now','-1 day')")
        conn.execute("DELETE FROM password_resets WHERE expires_at <= datetime('now','-7 day')")


# ----------------------------------------------------------------------------
# Platform-wide controls (owner only): registration switch, REAL-trading switch, trading halt
# ----------------------------------------------------------------------------
PLATFORM_CONTROLS = ("registration_enabled", "real_trading_enabled", "trading_halt")


def get_platform_control(name, default=None):
    if name not in PLATFORM_CONTROLS:
        raise ValueError("Unknown platform control")
    with _reader() as conn:
        row = conn.execute("SELECT value FROM platform_controls WHERE name=?", (name,)).fetchone()
    return default if row is None else json.loads(row["value"])


def set_platform_control(name, value, user_id=None):
    if name not in PLATFORM_CONTROLS:
        raise ValueError("Unknown platform control")
    if not isinstance(value, (bool, dict)):
        raise ValueError("Platform controls are booleans or small objects")
    with transaction() as conn:
        conn.execute("""INSERT INTO platform_controls(name,value,updated_by) VALUES(?,?,?)
            ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_by=excluded.updated_by,updated_at=CURRENT_TIMESTAMP""",
                     (name, json.dumps(value), int(user_id) if user_id is not None else None))
    audit("platform_control", user_id, detail={"name": name, "value": value})


def list_platform_controls():
    return {"registration_enabled": get_platform_control("registration_enabled", True) is True,
            "real_trading_enabled": get_platform_control("real_trading_enabled", True) is True,
            "trading_halt": get_platform_control("trading_halt", False) not in (False, None)}


def clear_owner_emergency_stops():
    """Owner resume: lift only the stops the platform owner imposed (user-imposed stops stay)."""
    with transaction() as conn:
        cur = conn.execute("""UPDATE account_controls SET emergency_stopped=0,emergency_reason=NULL,emergency_at=NULL,
            updated_at=CURRENT_TIMESTAMP WHERE emergency_stopped=1 AND emergency_source='owner'""")
        return cur.rowcount


def list_all_accounts():
    """Owner-only metadata for platform-wide actions. Never includes credentials."""
    with _reader() as conn:
        return [dict(r) for r in conn.execute("""SELECT b.user_id,u.email,b.account_label,b.account_mode,b.live_trading_enabled
            FROM broker_credentials b JOIN users u ON u.id=b.user_id ORDER BY b.user_id,b.account_label""").fetchall()]


# ----------------------------------------------------------------------------
# Broker accounts (encrypted, per-user, duplicate-proof)
# ----------------------------------------------------------------------------
def _account_label(value):
    label = str(value or "").strip()
    if not label or len(label) > 48 or not re.fullmatch(r"[A-Za-z0-9 _.-]+", label):
        raise ValueError("Account label must be 1-48 safe characters")
    return label


_REQUIRED_CREDENTIALS = ("api_key", "private_key", "account_id", "gateway_host")


def save_broker_credentials(user_id, credentials, account_mode, account_label="primary"):
    """Encrypt and store one user's named broker account; never stores plaintext.

    Raises AccountConflictError if this Exness account is already bound to another
    user/label, or if the slot holds a different account (remove it first).
    """
    if account_mode not in ("demo", "live"):
        raise ValueError("Account mode must be verified as demo or live")
    label = _account_label(account_label)
    if not isinstance(credentials, dict) or any(not str(credentials.get(k, "")).strip() for k in _REQUIRED_CREDENTIALS):
        raise ValueError("All broker credential fields are required")
    payload = {k: str(credentials[k]).strip() for k in _REQUIRED_CREDENTIALS}
    uid = int(user_id)
    fingerprint = account_fingerprint(payload["account_id"])
    blob = encrypt_secret(json.dumps(payload, separators=(",", ":")).encode("utf-8"), _aad(uid, label))
    with transaction() as conn:
        for other in conn.execute("""SELECT user_id,account_label,account_fingerprint FROM broker_credentials
                                     WHERE broker='exness'""").fetchall():
            same_slot = int(other["user_id"]) == uid and other["account_label"] == label
            other_fp = other["account_fingerprint"]
            if other_fp is None:
                # Legacy row: derive its fingerprint by decrypting it. If it cannot be read we
                # cannot prove it is not a duplicate, so refuse rather than risk a double binding.
                row = conn.execute("""SELECT encrypted_payload,encryption_version FROM broker_credentials
                    WHERE user_id=? AND broker='exness' AND account_label=?""",
                                   (other["user_id"], other["account_label"])).fetchone()
                try:
                    other_fp = account_fingerprint(_open_payload(row, other["user_id"], other["account_label"]).get("account_id", ""))
                except CredentialError as exc:
                    raise CredentialError("An existing broker account cannot be decrypted; "
                                          "refusing a potentially duplicate link") from exc
            if same_slot:
                if other_fp != fingerprint:
                    raise AccountConflictError("Remove this saved account before replacing it with a different Exness account")
            elif other_fp == fingerprint:
                raise AccountConflictError("This Exness account is already linked to another user or account name")
        conn.execute("""INSERT INTO broker_credentials
            (user_id,broker,account_label,encrypted_payload,account_mode,live_trading_enabled,live_confirmed_at,
             account_fingerprint,encryption_version,last_verified_mode,last_verified_at)
            VALUES (?,'exness',?,?,?,0,NULL,?,2,?,CURRENT_TIMESTAMP)
            ON CONFLICT(user_id,broker,account_label) DO UPDATE SET
              encrypted_payload=excluded.encrypted_payload, account_mode=excluded.account_mode,
              live_trading_enabled=0, live_confirmed_at=NULL, account_fingerprint=excluded.account_fingerprint,
              encryption_version=2, last_verified_mode=excluded.last_verified_mode,
              last_verified_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP""",
                     (uid, label, blob, account_mode, fingerprint, account_mode))
    audit("broker_account_saved", uid, label, {"mode": account_mode})


def list_broker_accounts(user_id):
    """Safe metadata only; never returns encrypted or plaintext keys."""
    with _reader() as conn:
        rows = conn.execute("""SELECT account_label,account_mode,live_trading_enabled,live_confirmed_at,
            created_at,updated_at,last_verified_mode,last_verified_at FROM broker_credentials
            WHERE user_id=? AND broker='exness' ORDER BY account_label""", (int(user_id),)).fetchall()
        return [dict(r) for r in rows]


def get_broker_account_meta(user_id, account_label="primary"):
    """Authorization/mode flags without decrypting anything (used on hot paths)."""
    label = _account_label(account_label)
    with _reader() as conn:
        row = conn.execute("""SELECT account_mode,live_trading_enabled,live_confirmed_at FROM broker_credentials
            WHERE user_id=? AND broker='exness' AND account_label=?""", (int(user_id), label)).fetchone()
        if not row:
            return None
        return {"account_mode": row["account_mode"],
                "live_trading_enabled": bool(row["live_trading_enabled"]),
                "live_confirmed_at": row["live_confirmed_at"]}


def get_broker_credentials(user_id, account_label="primary"):
    """Decrypted credentials, only for the owning user and account."""
    label = _account_label(account_label)
    uid = int(user_id)
    with _reader() as conn:
        row = conn.execute("""SELECT encrypted_payload,encryption_version,account_fingerprint,account_mode,
            live_trading_enabled,live_confirmed_at FROM broker_credentials
            WHERE user_id=? AND broker='exness' AND account_label=? LIMIT 1""", (uid, label)).fetchone()
    if not row:
        return None
    payload = _open_payload(row, uid, label)
    if int(row["encryption_version"] or 1) < 2 or row["account_fingerprint"] is None:
        _upgrade_credential_row(uid, label, payload)
    return {"credentials": payload, "account_mode": row["account_mode"],
            "live_trading_enabled": bool(row["live_trading_enabled"]),
            "live_confirmed_at": row["live_confirmed_at"]}


def _upgrade_credential_row(uid, label, payload):
    """Re-encrypt identical plaintext with the v2 format and add the fingerprint."""
    try:
        blob = encrypt_secret(json.dumps(payload, separators=(",", ":")).encode("utf-8"), _aad(uid, label))
        if json.loads(decrypt_secret(blob, _aad(uid, label)).decode("utf-8")) != payload:
            return False  # verification failed; keep the original row untouched
        fingerprint = account_fingerprint(payload.get("account_id", ""))
        with transaction() as conn:
            clash = conn.execute("""SELECT 1 FROM broker_credentials WHERE account_fingerprint=?
                AND NOT (user_id=? AND account_label=?)""", (fingerprint, uid, label)).fetchone()
            if clash:
                return False
            conn.execute("""UPDATE broker_credentials SET encrypted_payload=?,encryption_version=2,
                account_fingerprint=? WHERE user_id=? AND broker='exness' AND account_label=?""",
                         (blob, fingerprint, uid, label))
        return True
    except Exception:
        return False


def record_broker_verification(user_id, account_label, verified_mode):
    if verified_mode not in ("demo", "live"):
        raise ValueError("verified_mode must be demo or live")
    label = _account_label(account_label)
    with transaction() as conn:
        conn.execute("""UPDATE broker_credentials SET last_verified_mode=?,last_verified_at=CURRENT_TIMESTAMP
            WHERE user_id=? AND broker='exness' AND account_label=?""", (verified_mode, int(user_id), label))


def authorize_live_trading(user_id, confirmed, account_label="primary"):
    """Record explicit live authorization for one named REAL account only.

    Necessary but never sufficient: the engine independently re-verifies the broker
    mode, account status and every risk gate before each start and each order.
    """
    if confirmed is not True:
        raise ValueError("Explicit live-trading confirmation is required")
    label = _account_label(account_label)
    with transaction() as conn:
        cur = conn.execute("""UPDATE broker_credentials SET live_trading_enabled=1,live_confirmed_at=CURRENT_TIMESTAMP,
            updated_at=CURRENT_TIMESTAMP WHERE user_id=? AND broker='exness' AND account_label=?
            AND account_mode='live'""", (int(user_id), label))
        ok = cur.rowcount > 0
    if ok:
        audit("live_authorized", user_id, label)
    return ok


def disable_live_trading(user_id, account_label="primary"):
    label = _account_label(account_label)
    with transaction() as conn:
        conn.execute("""UPDATE broker_credentials SET live_trading_enabled=0,live_confirmed_at=NULL,
            updated_at=CURRENT_TIMESTAMP WHERE user_id=? AND broker='exness' AND account_label=?""",
                     (int(user_id), label))
    audit("live_revoked", user_id, label)


def delete_broker_credentials(user_id, account_label="primary"):
    """Remove the credentials and that account's scoped data in one transaction."""
    label = _account_label(account_label)
    uid = int(user_id)
    with transaction() as conn:
        conn.execute("DELETE FROM broker_credentials WHERE user_id=? AND broker='exness' AND account_label=?",
                     (uid, label))
        for table in ACCOUNT_SCOPED_TABLES:
            conn.execute(f"DELETE FROM {table} WHERE user_id=? AND account_label=?", (uid, label))
    audit("broker_account_removed", uid, label)



# ----------------------------------------------------------------------------
# CASH strategy persistence (all records are scoped to authenticated user + broker account)
# ----------------------------------------------------------------------------
def get_cash_config(user_id, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    with _reader() as conn:
        row = conn.execute("SELECT config_json FROM cash_strategy_configs WHERE user_id=? AND account_label=?",
                           (uid, label)).fetchone()
    return _loads(row["config_json"]) if row else {}

def save_cash_config(user_id, config, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    if not isinstance(config, dict):
        raise ValueError("CASH config must be an object")
    payload = _json(config)
    with transaction() as conn:
        conn.execute("""INSERT INTO cash_strategy_configs(user_id,account_label,config_json)
            VALUES(?,?,?) ON CONFLICT(user_id,account_label) DO UPDATE SET
            config_json=excluded.config_json,updated_at=CURRENT_TIMESTAMP""", (uid, label, payload))
    return config

def upsert_cash_basket(user_id, basket, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    if not isinstance(basket, dict) or not basket.get("basket_id") or not basket.get("symbol"):
        raise ValueError("CASH basket requires basket_id and symbol")
    basket_id = str(basket["basket_id"])[:160]
    symbol = str(basket["symbol"]).upper()[:32]
    side = str(basket.get("side", "")).lower()
    if side not in ("buy", "sell"):
        raise ValueError("CASH basket side must be buy or sell")
    payload = _json(basket)
    with transaction() as conn:
        conn.execute("""INSERT INTO cash_baskets(user_id,account_label,basket_id,symbol,side,status,basket_json)
            VALUES(?,?,?,?,?,?,?) ON CONFLICT(user_id,account_label,basket_id) DO UPDATE SET
            symbol=excluded.symbol,side=excluded.side,status=excluded.status,basket_json=excluded.basket_json,
            updated_at=CURRENT_TIMESTAMP""",
            (uid, label, basket_id, symbol, side, str(basket.get("status", "open"))[:24], payload))
    return basket

def list_cash_baskets(user_id, account_label="primary", status=None):
    uid, label = _scope(user_id, account_label)
    with _reader() as conn:
        if status:
            rows = conn.execute("""SELECT basket_json FROM cash_baskets
                WHERE user_id=? AND account_label=? AND status=? ORDER BY id DESC""",
                (uid, label, str(status))).fetchall()
        else:
            rows = conn.execute("""SELECT basket_json FROM cash_baskets
                WHERE user_id=? AND account_label=? ORDER BY id DESC""", (uid, label)).fetchall()
    return [_loads(row["basket_json"]) for row in rows]

def record_cash_learning(user_id, account_label, environment, record_type, record):
    uid, label = _scope(user_id, account_label)
    if not isinstance(record, dict):
        raise ValueError("CASH learning record must be an object")
    env = str(environment or "").lower()
    if env not in ("demo", "live"):
        raise ValueError("CASH learning environment must be demo or live")
    kind = str(record_type or "observation")[:48]
    with transaction() as conn:
        conn.execute("""INSERT INTO cash_learning_records
            (user_id,account_label,environment,record_type,symbol,basket_id,record_json)
            VALUES(?,?,?,?,?,?,?)""",
            (uid, label, env, kind, str(record.get("symbol") or "")[:32] or None,
             str(record.get("basket_id") or "")[:160] or None, _json(record)))

def list_cash_learning(user_id, account_label="primary", environment=None, limit=200):
    uid, label = _scope(user_id, account_label)
    limit = max(1, min(int(limit), 2000))
    with _reader() as conn:
        if environment:
            rows = conn.execute("""SELECT record_json FROM cash_learning_records
                WHERE user_id=? AND account_label=? AND environment=? ORDER BY id DESC LIMIT ?""",
                (uid, label, str(environment).lower(), limit)).fetchall()
        else:
            rows = conn.execute("""SELECT record_json FROM cash_learning_records
                WHERE user_id=? AND account_label=? ORDER BY id DESC LIMIT ?""",
                (uid, label, limit)).fetchall()
    return [_loads(row["record_json"]) for row in rows]

def save_cash_performance(user_id, account_label, trading_date, stats):
    uid, label = _scope(user_id, account_label)
    if not isinstance(stats, dict):
        raise ValueError("CASH performance stats must be an object")
    with transaction() as conn:
        conn.execute("""INSERT INTO cash_performance_stats(user_id,account_label,trading_date,stats_json)
            VALUES(?,?,?,?) ON CONFLICT(user_id,account_label,trading_date) DO UPDATE SET
            stats_json=excluded.stats_json,updated_at=CURRENT_TIMESTAMP""",
            (uid, label, str(trading_date)[:10], _json(stats)))

def list_cash_performance(user_id, account_label="primary", limit=90):
    uid, label = _scope(user_id, account_label)
    limit = max(1, min(int(limit), 365))
    with _reader() as conn:
        rows = conn.execute("""SELECT trading_date,stats_json FROM cash_performance_stats
            WHERE user_id=? AND account_label=? ORDER BY trading_date DESC LIMIT ?""",
            (uid, label, limit)).fetchall()
    return [{"trading_date": row["trading_date"], "stats": _loads(row["stats_json"])} for row in rows]

# ----------------------------------------------------------------------------
# Account-scoped trading data
# ----------------------------------------------------------------------------
def _scope(user_id, account_label="primary"):
    try:
        uid = int(user_id)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("A valid authenticated user_id is required") from exc
    label = str(account_label or "").strip()
    if uid <= 0:
        raise ValueError("A valid authenticated user_id is required")
    if not label or len(label) > 48:
        raise ValueError("A valid account label is required")
    return uid, label


def _json(value):
    return json.dumps(value, separators=(",", ":"), default=str, allow_nan=False)


def _loads(value):
    return json.loads(value) if isinstance(value, str) else value


def _finite(value, name, positive=False):
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{name} must be numeric") from exc
    if not math.isfinite(number) or (positive and number <= 0):
        raise ValueError(f"{name} must be a{' positive' if positive else ''} finite number")
    return number


def get_settings(user_id, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    with _reader() as conn:
        row = conn.execute("SELECT settings_json FROM user_account_settings WHERE user_id=? AND account_label=?",
                           (uid, label)).fetchone()
        return _loads(row["settings_json"]) if row else {}


def save_settings(user_id, settings, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    if not isinstance(settings, dict):
        raise ValueError("Settings must be an object")
    payload = _json(settings)
    with transaction() as conn:
        conn.execute("""INSERT INTO user_account_settings(user_id,account_label,settings_json) VALUES(?,?,?)
            ON CONFLICT(user_id,account_label) DO UPDATE SET settings_json=excluded.settings_json,
            updated_at=CURRENT_TIMESTAMP""", (uid, label, payload))


def list_positions(user_id, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    with _reader() as conn:
        rows = conn.execute("SELECT position_json FROM user_account_positions WHERE user_id=? AND account_label=? "
                            "ORDER BY id", (uid, label)).fetchall()
        return [_loads(r["position_json"]) for r in rows]


def replace_positions(user_id, positions, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    if not isinstance(positions, list):
        raise ValueError("Positions must be a list")
    with transaction() as conn:
        conn.execute("DELETE FROM user_account_positions WHERE user_id=? AND account_label=?", (uid, label))
        seen = set()
        for position in positions:
            if not isinstance(position, dict):
                raise ValueError("Each position must be an object")
            broker_id = str(position.get("id") or position.get("broker_position_id") or "")
            symbol = str(position.get("symbol") or "")
            if not broker_id or not symbol:
                raise ValueError("Every persisted position needs a broker id and symbol")
            if broker_id in seen:
                raise ValueError("Duplicate broker position id in snapshot")
            seen.add(broker_id)
            conn.execute("""INSERT INTO user_account_positions
                (user_id,account_label,broker_position_id,symbol,position_json) VALUES(?,?,?,?,?)""",
                         (uid, label, broker_id, symbol, _json(position)))


def append_trade(user_id, trade, account_label="primary"):
    """Record a closed trade once. Returns False (and stores nothing) for a repeated broker id."""
    uid, label = _scope(user_id, account_label)
    if not isinstance(trade, dict) or not trade.get("symbol"):
        raise ValueError("Trade must include a symbol")
    pnl = _finite(trade.get("pnl", 0), "Trade PnL")
    broker_id = trade.get("id") or trade.get("broker_trade_id")
    broker_id = str(broker_id) if broker_id is not None else None
    with transaction() as conn:
        if broker_id is not None and conn.execute(
                "SELECT 1 FROM user_account_trades WHERE user_id=? AND account_label=? AND broker_trade_id=?",
                (uid, label, broker_id)).fetchone():
            return False
        conn.execute("""INSERT INTO user_account_trades(user_id,account_label,broker_trade_id,symbol,pnl,trade_json)
            VALUES(?,?,?,?,?,?)""", (uid, label, broker_id, str(trade["symbol"]), repr(pnl), _json(trade)))
        return True


def list_trades(user_id, limit=200, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    limit = max(1, min(int(limit), 5000))
    with _reader() as conn:
        rows = conn.execute("""SELECT trade_json FROM user_account_trades WHERE user_id=? AND account_label=?
            ORDER BY id DESC LIMIT ?""", (uid, label, limit)).fetchall()
        return [_loads(r["trade_json"]) for r in rows]


def record_equity(user_id, equity, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    value = _finite(equity, "Equity", positive=True)
    with transaction() as conn:
        conn.execute("INSERT INTO user_account_equity_history(user_id,account_label,equity) VALUES(?,?,?)",
                     (uid, label, repr(value)))


def list_equity(user_id, limit=500, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    limit = max(1, min(int(limit), 5000))
    with _reader() as conn:
        rows = conn.execute("""SELECT equity,recorded_at FROM user_account_equity_history
            WHERE user_id=? AND account_label=? ORDER BY id DESC LIMIT ?""", (uid, label, limit)).fetchall()
        return [{"equity": str(r["equity"]), "recorded_at": r["recorded_at"]} for r in rows]


def get_daily_risk(user_id, trading_date, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    with _reader() as conn:
        row = conn.execute("""SELECT starting_equity,peak_equity,halted,halt_reason,halted_at
            FROM user_account_daily_risk WHERE user_id=? AND account_label=? AND trading_date=?""",
                           (uid, label, str(trading_date))).fetchone()
    if not row:
        return None
    return {"starting_equity": float(row["starting_equity"]),
            "peak_equity": float(row["peak_equity"]) if row["peak_equity"] is not None else None,
            "halted": bool(row["halted"]), "halt_reason": row["halt_reason"], "halted_at": row["halted_at"]}


def get_daily_start_equity(user_id, trading_date, account_label="primary"):
    row = get_daily_risk(user_id, trading_date, account_label)
    return str(row["starting_equity"]) if row else None


def set_daily_start_equity(user_id, trading_date, equity, account_label="primary", overwrite=False):
    """Record the day's starting equity once. A later call never silently changes it
    (changing the baseline mid-day would reset the daily-loss limit); pass overwrite=True
    only for an explicit administrative correction."""
    uid, label = _scope(user_id, account_label)
    value = _finite(equity, "Starting equity", positive=True)
    with transaction() as conn:
        if overwrite:
            conn.execute("""INSERT INTO user_account_daily_risk(user_id,account_label,trading_date,starting_equity,peak_equity)
                VALUES(?,?,?,?,?) ON CONFLICT(user_id,account_label,trading_date) DO UPDATE SET
                starting_equity=excluded.starting_equity,updated_at=CURRENT_TIMESTAMP""",
                         (uid, label, str(trading_date), repr(value), repr(value)))
        else:
            conn.execute("""INSERT OR IGNORE INTO user_account_daily_risk
                (user_id,account_label,trading_date,starting_equity,peak_equity) VALUES(?,?,?,?,?)""",
                         (uid, label, str(trading_date), repr(value), repr(value)))


def update_daily_peak(user_id, trading_date, equity, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    value = _finite(equity, "Equity", positive=True)
    with transaction() as conn:
        conn.execute("""UPDATE user_account_daily_risk SET peak_equity=?,updated_at=CURRENT_TIMESTAMP
            WHERE user_id=? AND account_label=? AND trading_date=? AND (peak_equity IS NULL OR peak_equity<?)""",
                     (repr(value), uid, label, str(trading_date), value))


def mark_daily_halt(user_id, trading_date, reason, account_label="primary"):
    """Make the daily-loss halt sticky: no new entries for the rest of the trading date."""
    uid, label = _scope(user_id, account_label)
    with transaction() as conn:
        conn.execute("""UPDATE user_account_daily_risk SET halted=1,halt_reason=?,halted_at=COALESCE(halted_at,CURRENT_TIMESTAMP),
            updated_at=CURRENT_TIMESTAMP WHERE user_id=? AND account_label=? AND trading_date=?""",
                     (str(reason)[:200], uid, label, str(trading_date)))
    audit("daily_loss_halt", uid, label, {"date": str(trading_date), "reason": str(reason)[:120]})


def append_management_event(user_id, event, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    if not isinstance(event, dict) or not event.get("symbol"):
        raise ValueError("Management event must include a symbol")
    with transaction() as conn:
        conn.execute("""INSERT INTO user_account_management_events(user_id,account_label,broker_position_id,symbol,event_json)
            VALUES(?,?,?,?,?)""", (uid, label, str(event.get("position_id") or "") or None,
                                   str(event["symbol"]), _json(event)))


def list_management_events(user_id, limit=100, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    limit = max(1, min(int(limit), 500))
    with _reader() as conn:
        rows = conn.execute("""SELECT event_json FROM user_account_management_events
            WHERE user_id=? AND account_label=? ORDER BY id DESC LIMIT ?""", (uid, label, limit)).fetchall()
        return [_loads(r["event_json"]) for r in rows]


# ---------------------------- emergency stop --------------------------------
def get_account_control(user_id, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    with _reader() as conn:
        row = conn.execute("""SELECT emergency_stopped,emergency_reason,emergency_at,emergency_source FROM account_controls
            WHERE user_id=? AND account_label=?""", (uid, label)).fetchone()
    if not row:
        return {"emergency_stopped": False, "emergency_reason": None, "emergency_at": None, "emergency_source": None}
    return {"emergency_stopped": bool(row["emergency_stopped"]),
            "emergency_reason": row["emergency_reason"], "emergency_at": row["emergency_at"],
            "emergency_source": row["emergency_source"] if row["emergency_stopped"] else None}


def set_emergency_stop(user_id, reason, account_label="primary", source="user"):
    """Persist an emergency stop so it survives restarts. Only an explicit clear lifts it.
    source='owner' marks a platform-imposed stop that the account holder cannot clear."""
    uid, label = _scope(user_id, account_label)
    source = "owner" if source == "owner" else "user"
    with transaction() as conn:
        conn.execute("""INSERT INTO account_controls(user_id,account_label,emergency_stopped,emergency_reason,emergency_at,emergency_source)
            VALUES(?,?,1,?,CURRENT_TIMESTAMP,?) ON CONFLICT(user_id,account_label) DO UPDATE SET
            emergency_stopped=1,emergency_reason=excluded.emergency_reason,emergency_at=CURRENT_TIMESTAMP,
            emergency_source=CASE WHEN account_controls.emergency_stopped=1 AND account_controls.emergency_source='owner'
                                  THEN 'owner' ELSE excluded.emergency_source END,
            updated_at=CURRENT_TIMESTAMP""", (uid, label, str(reason)[:200], source))
    audit("emergency_stop", uid, label, {"reason": str(reason)[:120], "source": source})


def clear_emergency_stop(user_id, account_label="primary"):
    uid, label = _scope(user_id, account_label)
    with transaction() as conn:
        conn.execute("""UPDATE account_controls SET emergency_stopped=0,emergency_reason=NULL,emergency_at=NULL,
            updated_at=CURRENT_TIMESTAMP WHERE user_id=? AND account_label=?""", (uid, label))
    audit("emergency_cleared", uid, label)


# ---------------------------- order intents ---------------------------------
ACTIVE_INTENT_STATES = ("pending", "submitted", "unknown")


def create_order_intent(user_id, account_label, intent_key, strategy, symbol, side, volume):
    """Reserve an order slot. Returns (created, row). created is False when the key already
    exists, which is how duplicate submissions are detected before reaching the broker."""
    uid, label = _scope(user_id, account_label)
    key = str(intent_key)[:80]
    volume = _finite(volume, "Order volume", positive=True)
    with transaction() as conn:
        existing = conn.execute("SELECT * FROM order_intents WHERE user_id=? AND account_label=? AND intent_key=?",
                                (uid, label, key)).fetchone()
        if existing:
            return False, dict(existing)
        cur = conn.execute("""INSERT INTO order_intents(user_id,account_label,intent_key,strategy,symbol,side,volume,status)
            VALUES(?,?,?,?,?,?,?,'pending')""", (uid, label, key, strategy, str(symbol).upper(), side, repr(volume)))
        row = conn.execute("SELECT * FROM order_intents WHERE id=?", (cur.lastrowid,)).fetchone()
        return True, dict(row)


def update_order_intent(user_id, account_label, intent_key, status, **fields):
    uid, label = _scope(user_id, account_label)
    if status not in ("pending", "submitted", "confirmed", "rejected", "failed", "unknown", "expired"):
        raise ValueError("Invalid order intent status")
    with transaction() as conn:
        conn.execute("""UPDATE order_intents SET status=?,broker_operation_id=COALESCE(?,broker_operation_id),
            broker_position_id=COALESCE(?,broker_position_id),detail=COALESCE(?,detail),updated_at=CURRENT_TIMESTAMP
            WHERE user_id=? AND account_label=? AND intent_key=?""",
                     (status, fields.get("operation_id"), fields.get("position_id"),
                      (str(fields["detail"])[:4000] if fields.get("detail") else None), uid, label, str(intent_key)[:80]))


def list_order_intents(user_id, account_label, active_only=False, limit=100):
    uid, label = _scope(user_id, account_label)
    sql = "SELECT * FROM order_intents WHERE user_id=? AND account_label=?"
    args = [uid, label]
    if active_only:
        sql += " AND status IN ('pending','submitted','unknown')"
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(max(1, min(int(limit), 500)))
    with _reader() as conn:
        return [dict(r) for r in conn.execute(sql, args).fetchall()]


# ---------------------------- learning --------------------------------------
_SESSIONS = ("asia", "london", "new_york", "rollover", "unknown")



def migrate_user_learning_outcomes_to_shared(user_id, shared_label="__user_shared_learning__"):
    """Idempotently copy this user's historical account-scoped learning outcomes into
    the shared namespace. Source rows remain untouched; deterministic broker IDs prevent
    duplicate imports on subsequent starts."""
    uid, target = _scope(user_id, shared_label)
    with transaction() as conn:
        cur = conn.execute("""INSERT OR IGNORE INTO learning_outcomes(
            user_id,account_label,strategy,symbol,side,session,setup_type,pnl,r_multiple,
            reason,broker_trade_id,closed_at)
            SELECT user_id, ?, strategy, symbol, side, session, setup_type, pnl, r_multiple,
                   reason,
                   'migrated:' || account_label || ':' ||
                     COALESCE(broker_trade_id, CAST(id AS TEXT)),
                   closed_at
            FROM learning_outcomes
            WHERE user_id=? AND account_label<>?""", (target, uid, target))
        return max(0, int(cur.rowcount or 0))


def record_learning_outcome(user_id, account_label, row):
    """Store one broker-realised closed trade for learning. Anything not verified as
    'broker_realized_net' is refused here, so estimates can never reach the learner."""
    uid, label = _scope(user_id, account_label)
    if not isinstance(row, dict) or row.get("pnl_status") != VERIFIED_PNL_STATUS:
        return False
    strategy = str(row.get("strategy", "")).lower()
    if strategy not in STRATEGIES:
        return False
    try:
        pnl = _finite(row.get("pnl"), "pnl")
    except ValueError:
        return False
    r_multiple = row.get("r_multiple")
    try:
        r_multiple = float(r_multiple) if r_multiple is not None and math.isfinite(float(r_multiple)) else None
    except (TypeError, ValueError):
        r_multiple = None
    side = str(row.get("side", "unknown")).lower()
    side = side if side in ("buy", "sell") else "unknown"
    session = str(row.get("session", "unknown")).lower()
    session = session if session in _SESSIONS else "unknown"
    broker_id = row.get("id") or row.get("broker_trade_id")
    broker_id = str(broker_id) if broker_id is not None else None
    closed_at = int(float(row.get("time") or time.time()))
    with transaction() as conn:
        if broker_id and conn.execute("SELECT 1 FROM learning_outcomes WHERE user_id=? AND account_label=? "
                                      "AND broker_trade_id=?", (uid, label, broker_id)).fetchone():
            return False
        conn.execute("""INSERT INTO learning_outcomes(user_id,account_label,strategy,symbol,side,session,setup_type,
            pnl,r_multiple,reason,broker_trade_id,closed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                     (uid, label, strategy, str(row.get("symbol", "UNKNOWN")).strip().upper()[:32] or "UNKNOWN",
                      side, session, str(row.get("setup_type", "general")).lower()[:32], repr(pnl), r_multiple,
                      str(row.get("reason", ""))[:60], broker_id, closed_at))
    return True


def list_learning_outcomes(user_id, account_label, strategy=None, limit=2000):
    uid, label = _scope(user_id, account_label)
    limit = max(1, min(int(limit), 5000))
    sql = ("SELECT strategy,symbol,side,session,setup_type,pnl,r_multiple,reason,closed_at FROM learning_outcomes "
           "WHERE user_id=? AND account_label=?")
    args = [uid, label]
    if strategy:
        sql += " AND strategy=?"
        args.append(str(strategy).lower())
    sql += " ORDER BY closed_at DESC, id DESC LIMIT ?"
    args.append(limit)
    with _reader() as conn:
        rows = conn.execute(sql, args).fetchall()
    return [{"time": r["closed_at"], "strategy": r["strategy"], "symbol": r["symbol"], "side": r["side"],
             "session": r["session"], "setup_type": r["setup_type"], "pnl": float(r["pnl"]),
             "r_multiple": r["r_multiple"], "reason": r["reason"] or ""} for r in reversed(rows)]


def record_learning_decision(user_id, account_label, decision_type, strategy=None, symbol=None, detail=None):
    uid, label = _scope(user_id, account_label)
    payload = json.dumps(_scrub(detail or {}), separators=(",", ":"), default=str)[:4000]
    with transaction() as conn:
        conn.execute("""INSERT INTO learning_decisions(user_id,account_label,strategy,decision_type,symbol,detail_json)
            VALUES(?,?,?,?,?,?)""", (uid, label, strategy, str(decision_type)[:48],
                                     str(symbol).upper() if symbol else None, payload))


def list_learning_decisions(user_id, account_label, limit=100):
    uid, label = _scope(user_id, account_label)
    limit = max(1, min(int(limit), 500))
    with _reader() as conn:
        rows = conn.execute("""SELECT strategy,decision_type,symbol,detail_json,created_at FROM learning_decisions
            WHERE user_id=? AND account_label=? ORDER BY id DESC LIMIT ?""", (uid, label, limit)).fetchall()
    return [{"strategy": r["strategy"], "decision": r["decision_type"], "symbol": r["symbol"],
             "detail": json.loads(r["detail_json"]), "at": r["created_at"]} for r in rows]


# ---------------------------- performance -----------------------------------
def account_performance(user_id, account_label="primary"):
    """Statistics computed only from broker-verified closes. Undefined values are None,
    never zero-filled; unverified estimates are counted separately and excluded."""
    uid, label = _scope(user_id, account_label)
    trades = list(reversed(list_trades(uid, limit=5000, account_label=label)))
    verified = [t for t in trades if t.get("pnl_status") == VERIFIED_PNL_STATUS]
    excluded = len(trades) - len(verified)

    def summarize(rows):
        pnls = []
        for t in rows:
            try:
                value = float(t.get("pnl"))
            except (TypeError, ValueError):
                continue
            if math.isfinite(value):
                pnls.append(value)
        wins = [p for p in pnls if p > 0]
        losses = [-p for p in pnls if p < 0]
        peak = cum = drawdown = 0.0
        for p in pnls:
            cum += p
            peak = max(peak, cum)
            drawdown = max(drawdown, peak - cum)
        n = len(pnls)
        return {"trades": n, "wins": len(wins), "losses": len(losses),
                "win_rate_pct": round(100.0 * len(wins) / n, 2) if n else None,
                "profit_factor": round(sum(wins) / sum(losses), 3) if losses else (None if not wins else float("inf")),
                "expectancy": round(sum(pnls) / n, 4) if n else None,
                "net_pnl": round(sum(pnls), 4) if n else None,
                "avg_win": round(sum(wins) / len(wins), 4) if wins else None,
                "avg_loss": round(-sum(losses) / len(losses), 4) if losses else None,
                "max_drawdown": round(drawdown, 4) if n else None}

    by_strategy = {}
    for name in STRATEGIES:
        rows = [t for t in verified if str(t.get("strategy", "")).lower() == name]
        if rows:
            by_strategy[name] = summarize(rows)
    result = summarize(verified)
    if result["profit_factor"] == float("inf"):
        result["profit_factor"] = None
        result["profit_factor_note"] = "no losing trades yet"
    for item in by_strategy.values():
        if item["profit_factor"] == float("inf"):
            item["profit_factor"] = None
            item["profit_factor_note"] = "no losing trades yet"

    # Account equity history is recorded by the account supervisor from broker equity,
    # not reconstructed from estimated/unverified trade P&L.
    equity_curve = []
    for point in reversed(list_equity(uid, limit=5000, account_label=label)):
        try:
            value = float(point.get("equity"))
        except (TypeError, ValueError, OverflowError):
            continue
        if math.isfinite(value) and value > 0:
            equity_curve.append({"equity": value, "time": point.get("recorded_at")})
    return {"verified": result, "by_strategy": by_strategy,
            "excluded_unverified_trades": excluded,
            "realized_pnl": result["net_pnl"], "total_pnl": result["net_pnl"],
            "trades": result["trades"], "trade_count": result["trades"],
            "wins": result["wins"], "losses": result["losses"],
            "win_rate": result["win_rate_pct"], "win_rate_pct": result["win_rate_pct"],
            "profit_factor": result["profit_factor"], "max_drawdown": result["max_drawdown"],
            "equity_curve": equity_curve}
