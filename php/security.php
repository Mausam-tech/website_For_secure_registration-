<?php
/**
 * security.php – CSRF token, input sanitisation, security headers
 */
require_once __DIR__ . '/config.php';

/** Emit security HTTP headers on every response */
function sendSecurityHeaders(): void {
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('X-XSS-Protection: 1; mode=block');
    header('Referrer-Policy: strict-origin-when-cross-origin');

    // 'unsafe-inline' is required for the inline reCAPTCHA v3 script blocks
    header(
        "Content-Security-Policy: " .
        "default-src 'self'; " .
        "script-src 'self' 'unsafe-inline' https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/; " .
        "frame-src https://www.google.com/recaptcha/ https://recaptcha.google.com/; " .
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " .
        "font-src 'self' https://fonts.gstatic.com; " .
        "img-src 'self' data:; " .
        "connect-src 'self';"
    );
}

/** Generate (or retrieve) a CSRF token for the session */
function csrfToken(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/** Validate submitted CSRF token */
function validateCsrf(string $submitted): bool {
    return isset($_SESSION['csrf_token'])
        && hash_equals($_SESSION['csrf_token'], $submitted);
}

/** HTML-encode a value for safe output */
function e(mixed $value): string {
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
}

/** Sanitise a plain text input: strip tags, trim */
function sanitiseInput(string $value): string {
    return trim(strip_tags($value));
}

/** Validate email format */
function isValidEmail(string $email): bool {
    return (bool) filter_var($email, FILTER_VALIDATE_EMAIL);
}

/** Validate username: 3-50 chars, alphanumeric + underscore */
function isValidUsername(string $username): bool {
    return (bool) preg_match('/^[a-zA-Z0-9_]{3,50}$/', $username);
}