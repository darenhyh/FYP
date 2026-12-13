import re
import mysql.connector
from mysql.connector import errorcode


def _setting(config, key):
    if isinstance(config, dict):
        return config[key]
    return getattr(config, key)


def _connection_args(config, database=True):
    args = {"host": _setting(config, "DB_HOST"), "port": _setting(config, "DB_PORT"),
            "user": _setting(config, "DB_USER"), "password": _setting(config, "DB_PASSWORD"),
            "connection_timeout": 8}
    if database:
        args["database"] = _setting(config, "DB_NAME")
    return args


def get_db(config):
    return mysql.connector.connect(**_connection_args(config))


def init_database(config):
    db_name = _setting(config, "DB_NAME")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", db_name):
        raise ValueError("DB_NAME must be a simple MySQL database identifier.")
    conn = mysql.connector.connect(**_connection_args(config, database=False))
    cur = conn.cursor()
    cur.execute(f"CREATE DATABASE IF NOT EXISTS `{db_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
    conn.database = db_name
    statements = [
        """CREATE TABLE IF NOT EXISTS users (
            id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(100) NOT NULL,
            email VARCHAR(254) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB""",
        """CREATE TABLE IF NOT EXISTS password_reset_otps (
            id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            user_id BIGINT UNSIGNED NOT NULL,
            code_hash VARCHAR(255) NOT NULL,
            attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
            expires_at DATETIME NOT NULL,
            verified_at DATETIME NULL,
            consumed_at DATETIME NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            KEY ix_reset_user_created (user_id, created_at),
            CONSTRAINT fk_password_reset_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB""",
        """CREATE TABLE IF NOT EXISTS targets (
            id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            user_id BIGINT UNSIGNED NOT NULL,
            display_url VARCHAR(2048) NOT NULL,
            hostname VARCHAR(253) NOT NULL,
            authorised TINYINT(1) NOT NULL DEFAULT 1,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE KEY uq_target_user_host_url (user_id, hostname, display_url(191)),
            CONSTRAINT fk_targets_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB""",
        """CREATE TABLE IF NOT EXISTS assessments (
            id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            user_id BIGINT UNSIGNED NOT NULL,
            target_id BIGINT UNSIGNED NOT NULL,
            display_url VARCHAR(2048) NOT NULL,
            status_code SMALLINT NULL,
            https_available TINYINT(1) NULL,
            https_enforced TINYINT(1) NULL,
            tls_version VARCHAR(32) NULL,
            certificate_subject VARCHAR(512) NULL,
            certificate_expiry VARCHAR(64) NULL,
            risk_score SMALLINT UNSIGNED NOT NULL,
            risk_level ENUM('Low','Medium','High') NOT NULL,
            request_count TINYINT UNSIGNED NOT NULL,
            checks_saved TINYINT(1) NOT NULL DEFAULT 0,
            redirect_chain TEXT NOT NULL,
            authorization_confirmed_at DATETIME NOT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            KEY ix_assessment_user_date (user_id, created_at),
            CONSTRAINT fk_assessments_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            CONSTRAINT fk_assessments_target FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
        ) ENGINE=InnoDB""",
        """CREATE TABLE IF NOT EXISTS findings (
            id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            assessment_id BIGINT UNSIGNED NOT NULL,
            rule_key VARCHAR(80) NOT NULL,
            title VARCHAR(180) NOT NULL,
            severity ENUM('Low','Medium','High') NOT NULL,
            weight SMALLINT UNSIGNED NOT NULL,
            observed TEXT NOT NULL,
            explanation TEXT NOT NULL,
            recommendation TEXT NOT NULL,
            passed TINYINT(1) NOT NULL DEFAULT 0,
            CONSTRAINT fk_findings_assessment FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
        ) ENGINE=InnoDB""",
    ]
    for statement in statements:
        cur.execute(statement)
    cur.execute("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=%s AND TABLE_NAME='findings' AND COLUMN_NAME='passed'", (db_name,))
    if cur.fetchone()[0] == 0:
        cur.execute("ALTER TABLE findings ADD COLUMN passed TINYINT(1) NOT NULL DEFAULT 0")
    cur.execute("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=%s AND TABLE_NAME='assessments' AND COLUMN_NAME='checks_saved'", (db_name,))
    if cur.fetchone()[0] == 0:
        cur.execute("ALTER TABLE assessments ADD COLUMN checks_saved TINYINT(1) NOT NULL DEFAULT 0")
    conn.commit()
    cur.close()
    conn.close()
