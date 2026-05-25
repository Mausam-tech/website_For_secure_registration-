<?php
/**
 * config.php  – Central configuration
 * Business School of Nepal – Secure Auth System
 */

// ── Database ────────────────────────────────────────────────
define('DB_HOST',     'localhost');
define('DB_NAME',     'secure_auth');
define('DB_USER',     'root');
define('DB_PASS',     '');
define('DB_CHARSET',  'utf8mb4');

// ── Google reCAPTCHA v3 ──────────────────────────────────────
// Registered under: Business School of Nepal
// Domain: localhost
define('RECAPTCHA_SITE_KEY',   '6LchhpwsAAAAAMJqWTAn9z3jsb3zJksCm1uNizd6');    // ← paste new Site Key
define('RECAPTCHA_SECRET_KEY', '6LchhpwsAAAAAK5D7KXwetTEaElK1XjaDYHZZIpM');  // ← paste new Secret Key
define('RECAPTCHA_THRESHOLD',  0.5);

// ── Security ─────────────────────────────────────────────────
define('BCRYPT_COST',            12);
define('SESSION_LIFETIME',     1800);
define('MAX_FAILED_ATTEMPTS',     3);
define('LOCKOUT_MINUTES',        15);
define('PASSWORD_MAX_AGE_DAYS',  90);
define('PASSWORD_HISTORY_LIMIT',  5);

// ── App ──────────────────────────────────────────────────────
define('APP_NAME',  'Business School of Nepal');
define('APP_SHORT', 'BSN');
define('BASE_URL',  'http://localhost/secure_register');
define('TIMEZONE',  'UTC');

date_default_timezone_set(TIMEZONE);

// ── Initialise session ────────────────────────────────────────
if (session_status() === PHP_SESSION_NONE) {
    session_set_cookie_params([
        'lifetime' => SESSION_LIFETIME,
        'path'     => '/',
        'secure'   => false,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();
    if (!isset($_SESSION['initiated'])) {
        session_regenerate_id(true);
        $_SESSION['initiated'] = true;
    }
}