-- ============================================================
-- Secure Authentication System with RBAC and Audit Logging
-- MySQL Schema
-- ============================================================

CREATE DATABASE IF NOT EXISTS secure_auth_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE secure_auth_db;

-- ============================================================
-- USERS TABLE
-- Data Protection:
--   full_name        -> AES-256-GCM encrypted (PII)
--   email            -> AES-256-CBC deterministic encrypted (must be searchable)
--   password_hash    -> bcrypt hash (irreversible)
--   contact_number   -> AES-256-GCM encrypted (PII)
--   address          -> AES-256-GCM encrypted (PII)
--   birthdate        -> AES-256-GCM encrypted (PII)
--   security_question-> Plaintext (not sensitive)
--   security_answer  -> bcrypt hash (treated like a password)
--   role             -> Plaintext (operational data)
-- ============================================================
CREATE TABLE IF NOT EXISTS users (
  id                    INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  full_name             TEXT NOT NULL,           -- AES-256-GCM encrypted
  email                 VARCHAR(512) NOT NULL,   -- AES-256-CBC deterministic encrypted
  password_hash         VARCHAR(255) NOT NULL,   -- bcrypt hash
  contact_number        TEXT NOT NULL,           -- AES-256-GCM encrypted
  address               TEXT NOT NULL,           -- AES-256-GCM encrypted
  birthdate             TEXT NOT NULL,           -- AES-256-GCM encrypted
  security_question     VARCHAR(255) NOT NULL,   -- plaintext
  security_answer_hash  VARCHAR(255) NOT NULL,   -- bcrypt hash
  role                  ENUM('admin', 'user') NOT NULL DEFAULT 'user',
  is_active             TINYINT(1) NOT NULL DEFAULT 1,
  created_at            TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at            TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_email (email(255))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ============================================================
-- AUDIT LOGS TABLE
-- Immutable — no UPDATE or DELETE privileges should be granted
-- on this table in production.
-- ============================================================
CREATE TABLE IF NOT EXISTS audit_logs (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id     INT UNSIGNED NULL,
  user_email  VARCHAR(255) NULL,           -- stored as plaintext for readability
  action      ENUM(
                'REGISTER',
                'LOGIN_SUCCESS',
                'LOGIN_FAILED',
                'LOGOUT',
                'UPDATE_PROFILE',
                'DELETE_ACCOUNT',
                'VIEW_LOGS',
                'ADMIN_ACTION'
              ) NOT NULL,
  status      ENUM('SUCCESS', 'FAILED') NOT NULL,
  details     TEXT NULL,
  ip_address  VARCHAR(45) NULL,
  user_agent  VARCHAR(500) NULL,
  created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ============================================================
-- DEFAULT ADMIN ACCOUNT
-- Password: Admin@123456  (change immediately after first login)
-- Password hash generated with bcrypt cost 12
-- ============================================================
-- We insert the admin after the application generates the correct
-- encrypted email and hashed values via the /api/admin/seed endpoint.
-- ============================================================

-- Prevent UPDATE/DELETE on audit_logs in production:
-- CREATE USER 'app_user'@'localhost' IDENTIFIED BY 'strong_password';
-- GRANT SELECT, INSERT ON secure_auth_db.audit_logs TO 'app_user'@'localhost';
-- GRANT SELECT, INSERT, UPDATE, DELETE ON secure_auth_db.users TO 'app_user'@'localhost';
-- FLUSH PRIVILEGES;
