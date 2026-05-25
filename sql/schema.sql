-- ============================================================
-- Business School of Nepal
-- Secure Authentication System -- Database Schema
-- ============================================================

CREATE DATABASE IF NOT EXISTS secure_auth
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE secure_auth;

-- -------------------------------------------------------
-- Users table
-- -------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id                  INT AUTO_INCREMENT PRIMARY KEY,
    username            VARCHAR(50)          NOT NULL UNIQUE,
    email               VARCHAR(150)         NOT NULL UNIQUE,
    password_hash       VARCHAR(255)         NOT NULL,
    role                ENUM('user','admin') NOT NULL DEFAULT 'user',
    is_active           TINYINT(1)           NOT NULL DEFAULT 1,
    failed_attempts     TINYINT              NOT NULL DEFAULT 0,
    locked_until        DATETIME             DEFAULT NULL,
    password_changed_at DATETIME             NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login          DATETIME             DEFAULT NULL,
    created_at          DATETIME             NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME             NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- -------------------------------------------------------
-- Password history (prevents reuse of last 5 passwords)
-- -------------------------------------------------------
CREATE TABLE IF NOT EXISTS password_history (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    user_id       INT          NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    changed_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- -------------------------------------------------------
-- OTP tokens (email verification for registration,
--             password reset, and password change)
-- -------------------------------------------------------
CREATE TABLE IF NOT EXISTS otp_tokens (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    email      VARCHAR(150) NOT NULL,
    otp_hash   VARCHAR(255) NOT NULL,
    purpose    VARCHAR(50)  NOT NULL,   -- 'register', 'forgot_password', 'password_change'
    expires_at DATETIME     NOT NULL,
    created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_email_purpose (email, purpose)
) ENGINE=InnoDB;

-- -------------------------------------------------------
-- Sessions (server-side session tracking)
-- -------------------------------------------------------
CREATE TABLE IF NOT EXISTS sessions (
    session_id VARCHAR(128) PRIMARY KEY,
    user_id    INT          NOT NULL,
    ip_address VARCHAR(45)  DEFAULT NULL,
    user_agent VARCHAR(255) DEFAULT NULL,
    created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME     NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- -------------------------------------------------------
-- Audit log (records every authentication event)
-- -------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    user_id    INT          DEFAULT NULL,
    event      VARCHAR(100) NOT NULL,
    detail     TEXT         DEFAULT NULL,
    ip_address VARCHAR(45)  DEFAULT NULL,
    created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- -------------------------------------------------------
-- Default admin account
-- Username : admin
-- Password : Admin@1234
-- Run create_admin.php to regenerate if login fails.
-- Change this password immediately after first login.
-- -------------------------------------------------------
INSERT IGNORE INTO users (username, email, password_hash, role)
VALUES (
    'admin',
    'admin@bsn.local',
    '$2y$12$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi',
    'admin'
);