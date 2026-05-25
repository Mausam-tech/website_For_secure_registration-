<?php
/**
 * password_utils.php – Password strength, hashing, history
 */
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/db.php';

/**
 * Analyse password strength.
 * Returns an array:
 *   score    : 0-100
 *   strength : 'Very Weak' | 'Weak' | 'Fair' | 'Strong' | 'Very Strong'
 *   feedback : string[]   – improvement suggestions
 *   passed   : bool       – meets minimum policy
 */
function analysePassword(string $password): array {
    $score    = 0;
    $feedback = [];

    $len         = mb_strlen($password);
    $hasLower    = (bool) preg_match('/[a-z]/', $password);
    $hasUpper    = (bool) preg_match('/[A-Z]/', $password);
    $hasDigit    = (bool) preg_match('/\d/',    $password);
    $hasSpecial  = (bool) preg_match('/[\W_]/', $password);

    // ── Length scoring ────────────────────────────────────────
    if ($len >= 8)  { $score += 10; }
    if ($len >= 10) { $score += 10; }
    if ($len >= 12) { $score += 10; }
    if ($len >= 16) { $score += 10; }

    if ($len < 8) {
        $feedback[] = 'Use at least 8 characters.';
    } elseif ($len < 12) {
        $feedback[] = 'Consider using 12+ characters for better security.';
    }

    // ── Character-class scoring ───────────────────────────────
    if ($hasLower)   { $score += 10; } else { $feedback[] = 'Add lowercase letters (a-z).'; }
    if ($hasUpper)   { $score += 15; } else { $feedback[] = 'Add uppercase letters (A-Z).'; }
    if ($hasDigit)   { $score += 15; } else { $feedback[] = 'Add at least one number (0-9).'; }
    if ($hasSpecial) { $score += 20; } else { $feedback[] = 'Add special characters (e.g. !@#$%).'; }

    // ── Bonus: variety ────────────────────────────────────────
    $classes = (int)$hasLower + (int)$hasUpper + (int)$hasDigit + (int)$hasSpecial;
    if ($classes === 4) $score += 10;

    // ── Penalty: common patterns ──────────────────────────────
    $commonPatterns = [
        '/(.)\1{2,}/',         // repeated chars: aaa
        '/^[a-zA-Z]+\d{1,2}$/', // word + 1-2 digits
        '/^(password|pass|qwerty|letmein|123456|abc123)/i',
    ];
    foreach ($commonPatterns as $p) {
        if (preg_match($p, $password)) {
            $score -= 15;
            $feedback[] = 'Avoid predictable patterns (repeated chars, dictionary words).';
            break;
        }
    }

    // ── Shannon entropy bonus ─────────────────────────────────
    $entropy = shannonEntropy($password);
    if ($entropy >= 3.5) $score += 5;

    $score = max(0, min(100, $score));

    // ── Strength label ────────────────────────────────────────
    $label = match(true) {
        $score >= 80 => 'Very Strong',
        $score >= 60 => 'Strong',
        $score >= 40 => 'Fair',
        $score >= 20 => 'Weak',
        default      => 'Very Weak',
    };

    // Minimum policy: ≥8 chars, upper+lower+digit+special
    $passed = ($len >= 8 && $hasLower && $hasUpper && $hasDigit && $hasSpecial);

    return [
        'score'    => $score,
        'strength' => $label,
        'feedback' => array_unique($feedback),
        'passed'   => $passed,
    ];
}

/** Shannon entropy (bits per character) */
function shannonEntropy(string $str): float {
    if ($str === '') return 0.0;
    $len   = strlen($str);
    $freq  = array_count_values(str_split($str));
    $entropy = 0.0;
    foreach ($freq as $count) {
        $p = $count / $len;
        $entropy -= $p * log($p, 2);
    }
    return $entropy;
}

/**
 * Hash a password using bcrypt.
 */
function hashPassword(string $plain): string {
    return password_hash($plain, PASSWORD_BCRYPT, ['cost' => BCRYPT_COST]);
}

/**
 * Verify plain password against hash.
 */
function verifyPassword(string $plain, string $hash): bool {
    return password_verify($plain, $hash);
}

/**
 * Check if password was used in the last N passwords for this user.
 * Returns true if the password is in history (should be rejected).
 */
function isPasswordInHistory(int $userId, string $plain): bool {
    $db   = getDB();
    $stmt = $db->prepare(
        'SELECT password_hash FROM password_history
          WHERE user_id = :uid
          ORDER BY changed_at DESC
          LIMIT :limit'
    );
    $stmt->bindValue(':uid',   $userId, PDO::PARAM_INT);
    $stmt->bindValue(':limit', PASSWORD_HISTORY_LIMIT, PDO::PARAM_INT);
    $stmt->execute();
    $rows = $stmt->fetchAll();
    foreach ($rows as $row) {
        if (password_verify($plain, $row['password_hash'])) {
            return true;
        }
    }
    return false;
}

/**
 * Save current password hash to history.
 */
function savePasswordHistory(int $userId, string $hash): void {
    $db   = getDB();
    $stmt = $db->prepare(
        'INSERT INTO password_history (user_id, password_hash) VALUES (:uid, :hash)'
    );
    $stmt->execute([':uid' => $userId, ':hash' => $hash]);

    // Prune old entries beyond history limit
    $db->prepare(
        'DELETE FROM password_history
          WHERE user_id = :uid
            AND id NOT IN (
                SELECT id FROM (
                    SELECT id FROM password_history
                     WHERE user_id = :uid2
                     ORDER BY changed_at DESC
                     LIMIT :limit
                ) AS sub
            )'
    )->execute([
        ':uid'   => $userId,
        ':uid2'  => $userId,
        ':limit' => PASSWORD_HISTORY_LIMIT,
    ]);
}

/**
 * Returns true if the user's password has expired.
 */
function isPasswordExpired(array $user): bool {
    if (empty($user['password_changed_at'])) return false;
    $changed = new DateTime($user['password_changed_at']);
    $now     = new DateTime();
    $diff    = $now->diff($changed)->days;
    return $diff >= PASSWORD_MAX_AGE_DAYS;
}
