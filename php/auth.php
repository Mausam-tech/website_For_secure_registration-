<?php
/**
 * auth.php – Authentication helpers
 */
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/password_utils.php';
require_once __DIR__ . '/audit.php';

/**
 * Attempt to log in a user.
 * Returns ['success'=>bool, 'user'=>array|null, 'error'=>string]
 */
function attemptLogin(string $username, string $plainPassword): array {
    $db   = getDB();
    $stmt = $db->prepare('SELECT * FROM users WHERE username = :u LIMIT 1');
    $stmt->execute([':u' => $username]);
    $user = $stmt->fetch();

    if (!$user) {
        auditLog('LOGIN_FAIL', "Unknown username: $username");
        return ['success' => false, 'user' => null, 'error' => 'Invalid username or password.'];
    }

    // Check if account is active
    if (!$user['is_active']) {
        auditLog('LOGIN_FAIL', "Disabled account: $username", $user['id']);
        return ['success' => false, 'user' => null, 'error' => 'Your account has been disabled. Contact support.'];
    }

    // Check lockout
    if (!empty($user['locked_until'])) {
        $lockedUntil = new DateTime($user['locked_until']);
        $now         = new DateTime();
        if ($now < $lockedUntil) {
            $remaining = $now->diff($lockedUntil);
            $mins      = $remaining->i + ($remaining->h * 60);
            auditLog('LOGIN_LOCKED', "Account locked: $username", $user['id']);
            return [
                'success' => false,
                'user'    => null,
                'error'   => "Account locked. Try again in {$mins} minute(s).",
            ];
        }
    }

    // Verify password
    if (!verifyPassword($plainPassword, $user['password_hash'])) {
        $attempts = $user['failed_attempts'] + 1;
        $lockedUntil = null;
        if ($attempts >= MAX_FAILED_ATTEMPTS) {
            $lockedUntil = (new DateTime())->modify('+' . LOCKOUT_MINUTES . ' minutes')
                            ->format('Y-m-d H:i:s');
        }
        $db->prepare(
            'UPDATE users SET failed_attempts=:a, locked_until=:l WHERE id=:id'
        )->execute([':a' => $attempts, ':l' => $lockedUntil, ':id' => $user['id']]);

        auditLog('LOGIN_FAIL', "Wrong password (attempt $attempts): $username", $user['id']);

        $msg = 'Invalid username or password.';
        if ($attempts >= MAX_FAILED_ATTEMPTS) {
            $msg = 'Too many failed attempts. Account locked for ' . LOCKOUT_MINUTES . ' minutes.';
        }
        return ['success' => false, 'user' => null, 'error' => $msg];
    }

    // Successful login – reset counters
    $db->prepare(
        'UPDATE users SET failed_attempts=0, locked_until=NULL, last_login=NOW() WHERE id=:id'
    )->execute([':id' => $user['id']]);

    // Regenerate session to prevent fixation
    session_regenerate_id(true);

    $_SESSION['user_id']   = $user['id'];
    $_SESSION['username']  = $user['username'];
    $_SESSION['role']      = $user['role'];
    $_SESSION['logged_in'] = true;
    $_SESSION['login_time']= time();

    auditLog('LOGIN_SUCCESS', "User logged in: $username", $user['id']);

    return ['success' => true, 'user' => $user, 'error' => ''];
}

/**
 * Register a new user.
 * Returns ['success'=>bool, 'error'=>string, 'user_id'=>int|null]
 */
function registerUser(string $username, string $email, string $plainPassword): array {
    $db = getDB();

    // Check uniqueness
    $stmt = $db->prepare('SELECT id FROM users WHERE username=:u OR email=:e LIMIT 1');
    $stmt->execute([':u' => $username, ':e' => $email]);
    if ($stmt->fetch()) {
        return ['success' => false, 'error' => 'Username or email already registered.', 'user_id' => null];
    }

    $hash = hashPassword($plainPassword);

    $stmt = $db->prepare(
        'INSERT INTO users (username, email, password_hash) VALUES (:u, :e, :h)'
    );
    $stmt->execute([':u' => $username, ':e' => $email, ':h' => $hash]);
    $userId = (int)$db->lastInsertId();

    // Save to history so it cannot be reused immediately
    savePasswordHistory($userId, $hash);

    auditLog('REGISTER', "New user registered: $username", $userId);

    return ['success' => true, 'error' => '', 'user_id' => $userId];
}

/**
 * Destroy session and log out.
 */
function logoutUser(): void {
    $userId   = $_SESSION['user_id']   ?? null;
    $username = $_SESSION['username']  ?? 'unknown';

    auditLog('LOGOUT', "User logged out: $username", $userId);

    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000,
            $p['path'], $p['domain'], $p['secure'], $p['httponly']);
    }
    session_destroy();
}

/**
 * Check if the current session is authenticated.
 * Also enforces session timeout.
 */
function isAuthenticated(): bool {
    if (empty($_SESSION['logged_in'])) return false;

    // Timeout check
    if (isset($_SESSION['login_time']) && (time() - $_SESSION['login_time']) > SESSION_LIFETIME) {
        logoutUser();
        return false;
    }

    // Refresh timeout on activity
    $_SESSION['login_time'] = time();
    return true;
}

/**
 * Require authentication; redirect to login if not.
 */
function requireAuth(): void {
    if (!isAuthenticated()) {
        header('Location: ' . BASE_URL . '/login.php?reason=timeout');
        exit;
    }
}

/**
 * Require admin role.
 */
function requireAdmin(): void {
    requireAuth();
    if (($_SESSION['role'] ?? '') !== 'admin') {
        header('Location: ' . BASE_URL . '/dashboard.php');
        exit;
    }
}
