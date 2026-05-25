<?php
/**
 * change_password.php – Authenticated password change
 * Enforces: strength, history, old-password confirmation
 */
require_once __DIR__ . '/php/config.php';
require_once __DIR__ . '/php/security.php';
require_once __DIR__ . '/php/auth.php';
require_once __DIR__ . '/php/password_utils.php';
require_once __DIR__ . '/php/db.php';
require_once __DIR__ . '/php/audit.php';

sendSecurityHeaders();
requireAuth();

$errors  = [];
$success = '';
$forced  = (($_GET['reason'] ?? '') === 'expired') || !empty($_SESSION['force_pw_change']);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!validateCsrf($_POST['csrf_token'] ?? '')) {
        $errors[] = 'Invalid request.';
    } else {

        $oldPw  = $_POST['old_password']     ?? '';
        $newPw  = $_POST['new_password']      ?? '';
        $confirm= $_POST['confirm_password']  ?? '';

        // Verify old password
        $db   = getDB();
        $stmt = $db->prepare('SELECT * FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $user = $stmt->fetch();

        if (!verifyPassword($oldPw, $user['password_hash'])) {
            $errors[] = 'Current password is incorrect.';
        }

        // Check strength
        $analysis = analysePassword($newPw);
        if (!$analysis['passed']) {
            $errors[] = 'New password does not meet minimum requirements.';
        }

        if ($newPw !== $confirm) {
            $errors[] = 'Passwords do not match.';
        }

        // History check
        if (empty($errors) && isPasswordInHistory($_SESSION['user_id'], $newPw)) {
            $errors[] = 'You cannot reuse one of your last ' . PASSWORD_HISTORY_LIMIT . ' passwords.';
        }

        if (empty($errors)) {
            $hash = hashPassword($newPw);
            // Save old hash to history first
            savePasswordHistory($_SESSION['user_id'], $user['password_hash']);
            // Update user
            $db->prepare(
                'UPDATE users SET password_hash=:h, password_changed_at=NOW() WHERE id=:id'
            )->execute([':h' => $hash, ':id' => $_SESSION['user_id']]);

            auditLog('PW_CHANGE', 'Password changed successfully', $_SESSION['user_id']);
            unset($_SESSION['force_pw_change']);
            $_SESSION['flash_success'] = 'Password updated successfully.';
            header('Location: ' . BASE_URL . '/dashboard.php');
            exit;
        }
    }
}

$csrf = csrfToken();
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Change Password – <?= e(APP_NAME) ?></title>
  <link rel="stylesheet" href="<?= BASE_URL ?>/css/style.css">
</head>
<body>
<div class="page-wrap">

  <a href="<?= BASE_URL ?>/dashboard.php" class="brand">
    <div class="brand-icon">🔒</div>
    <span class="brand-name">Secure<span>Auth</span></span>
  </a>

  <div class="card">
    <h1 class="card-title">
      <?= $forced ? '⚠ Password Expired' : 'Change Password' ?>
    </h1>
    <p class="card-subtitle">
      <?= $forced
          ? 'Your password has expired. You must set a new password to continue.'
          : 'Update your account password below.' ?>
    </p>

    <?php if (!empty($errors)): ?>
      <div class="alert alert-error">
        <span>⚠</span>
        <ul style="margin:0;padding-left:1rem;">
          <?php foreach ($errors as $err): ?>
            <li><?= e($err) ?></li>
          <?php endforeach; ?>
        </ul>
      </div>
    <?php endif; ?>

    <div class="policy-box">
      <strong>Rules:</strong> Must meet strength requirements ·
      Cannot reuse last <strong><?= PASSWORD_HISTORY_LIMIT ?></strong> passwords ·
      Expires every <strong><?= PASSWORD_MAX_AGE_DAYS ?></strong> days
    </div>

    <form method="POST" action="<?= BASE_URL ?>/change_password.php" novalidate>
      <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">

      <div class="form-group">
        <label class="form-label" for="old_password">Current Password</label>
        <div class="input-wrap">
          <input class="form-control" type="password" id="old_password" name="old_password"
                 autocomplete="current-password" maxlength="128"
                 placeholder="Your current password" required>
          <span class="input-icon toggle-pw" data-target="old_password">👁</span>
        </div>
      </div>

      <div class="form-group">
        <label class="form-label" for="password">New Password</label>
        <div class="input-wrap">
          <input class="form-control" type="password" id="password" name="new_password"
                 autocomplete="new-password" maxlength="128"
                 placeholder="Strong new password" required>
          <span class="input-icon toggle-pw" data-target="password">👁</span>
        </div>
        <!-- Strength metre -->
        <div class="strength-wrap" id="strength-wrap">
          <div class="strength-label">
            <span>Strength: <strong id="strength-label">—</strong></span>
            <span id="strength-score" class="score-badge">0/100</span>
          </div>
          <div class="strength-bar-track">
            <div class="strength-bar-fill" id="strength-bar"></div>
          </div>
          <ul class="strength-feedback" id="strength-feedback"></ul>
        </div>
        <ul class="req-list mt-1">
          <li id="req-len">   <span class="req-icon">✗</span> At least 8 characters</li>
          <li id="req-upper"> <span class="req-icon">✗</span> One uppercase letter</li>
          <li id="req-lower"> <span class="req-icon">✗</span> One lowercase letter</li>
          <li id="req-digit"> <span class="req-icon">✗</span> One number</li>
          <li id="req-special"><span class="req-icon">✗</span> One special character</li>
        </ul>
      </div>

      <div class="form-group">
        <label class="form-label" for="confirm_password">Confirm New Password</label>
        <div class="input-wrap">
          <input class="form-control" type="password" id="confirm_password" name="confirm_password"
                 autocomplete="new-password" maxlength="128"
                 placeholder="Repeat new password" required>
          <span class="input-icon toggle-pw" data-target="confirm_password">👁</span>
        </div>
        <p class="field-error"></p>
      </div>

      <button type="submit" class="btn btn-primary">Update Password</button>

      <?php if (!$forced): ?>
        <a href="<?= BASE_URL ?>/dashboard.php" class="btn btn-ghost mt-1">Cancel</a>
      <?php endif; ?>
    </form>
  </div>
</div>
<script src="<?= BASE_URL ?>/js/app.js"></script>
</body>
</html>
