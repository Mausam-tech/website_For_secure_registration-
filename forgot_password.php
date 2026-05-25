<?php
require_once __DIR__ . '/php/config.php';
require_once __DIR__ . '/php/security.php';
require_once __DIR__ . '/php/auth.php';
require_once __DIR__ . '/php/password_utils.php';
require_once __DIR__ . '/php/db.php';
require_once __DIR__ . '/php/audit.php';
require_once __DIR__ . '/php/otp.php';

sendSecurityHeaders();

if (isAuthenticated()) {
    header('Location: ' . BASE_URL . '/dashboard.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    unset(
        $_SESSION['fp_step'],
        $_SESSION['fp_email'],
        $_SESSION['fp_username'],
        $_SESSION['fp_user_id'],
        $_SESSION['fp_verified']
    );
}


$errors  = [];
$success = '';
$step    = $_SESSION['fp_step'] ?? 1;

// ── STEP 1: User submits email ────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['step1_submit'])) {

    if (!validateCsrf($_POST['csrf_token'] ?? '')) {
        $errors[] = 'Invalid request.';
    } else {
        $email = sanitiseInput($_POST['email'] ?? '');

        if (!isValidEmail($email)) {
            $errors[] = 'Please enter a valid email address.';
        } else {
            $db   = getDB();
            $stmt = $db->prepare(
                'SELECT id, username, is_active FROM users WHERE email = :e LIMIT 1'
            );
            $stmt->execute([':e' => $email]);
            $user = $stmt->fetch();

            if (!$user) {
                $errors[] = 'This email address is not registered. Please check and try again or <a href="' . BASE_URL . '/register.php" style="color:var(--danger);text-decoration:underline">create an account</a>.';
            } elseif (!$user['is_active']) {
                $errors[] = 'This account has been disabled. Please contact support.';
            } else {
                $sent = generateAndSendOTP($email, 'forgot_password');
                if ($sent) {
                    $_SESSION['fp_email']    = $email;
                    $_SESSION['fp_username'] = $user['username'];
                    $_SESSION['fp_user_id']  = $user['id'];
                    $_SESSION['fp_step']     = 2;
                    $step    = 2;
                    $success = 'A 6-digit verification code has been sent to <strong>' . htmlspecialchars($email) . '</strong>. Please check your inbox.';
                    auditLog('FORGOT_PW_OTP_SENT', "OTP sent to: $email", $user['id']);
                } else {
                    $errors[] = 'Failed to send email. Please try again in a moment.';
                }
            }
        }
    }
}

// STEP 2: User submits OTP 
elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['step2_submit'])) {

    if (!validateCsrf($_POST['csrf_token'] ?? '')) {
        $errors[] = 'Invalid request.';
    } else {
        $otp   = trim($_POST['otp'] ?? '');
        $email = $_SESSION['fp_email'] ?? '';

        if (empty($email)) {
            $errors[] = 'Session expired. Please start again.';
            unset($_SESSION['fp_step'], $_SESSION['fp_email'],
                  $_SESSION['fp_username'], $_SESSION['fp_user_id']);
            header('Location: ' . BASE_URL . '/forgot_password.php');
            exit;
        }

        if (empty($otp) || strlen($otp) !== 6 || !ctype_digit($otp)) {
            $errors[] = 'Please enter the complete 6-digit code.';
            $step = 2;
        } elseif (!verifyOTP($email, $otp, 'forgot_password')) {
            $errors[] = 'Invalid or expired code. Please try again or request a new code.';
            $step = 2;
        } else {
            $_SESSION['fp_step']     = 3;
            $_SESSION['fp_verified'] = true;
            $step    = 3;
            $success = 'Code verified! Please set your new password.';
            auditLog('FORGOT_PW_OTP_VERIFIED', "OTP verified for: $email", $_SESSION['fp_user_id'] ?? null);
        }
    }
}

// STEP 3: User sets new password 
elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['step3_submit'])) {

    if (!validateCsrf($_POST['csrf_token'] ?? '')) {
        $errors[] = 'Invalid request.';
    } elseif (empty($_SESSION['fp_verified'])) {
        $errors[] = 'Unauthorized. Please start again.';
        unset($_SESSION['fp_step'], $_SESSION['fp_email'],
              $_SESSION['fp_username'], $_SESSION['fp_user_id'], $_SESSION['fp_verified']);
        header('Location: ' . BASE_URL . '/forgot_password.php');
        exit;
    } else {
        $newPw   = $_POST['new_password']     ?? '';
        $confirm = $_POST['confirm_password'] ?? '';
        $email   = $_SESSION['fp_email']      ?? '';

        $analysis = analysePassword($newPw);
        if (!$analysis['passed']) {
            $errors[] = 'Password does not meet the minimum requirements.';
            $step = 3;
        } elseif ($newPw !== $confirm) {
            $errors[] = 'Passwords do not match.';
            $step = 3;
        } else {
            $db   = getDB();
            $stmt = $db->prepare('SELECT * FROM users WHERE email = :e LIMIT 1');
            $stmt->execute([':e' => $email]);
            $user = $stmt->fetch();

            if (!$user) {
                $errors[] = 'User not found. Please start again.';
                unset($_SESSION['fp_step'], $_SESSION['fp_email'],
                      $_SESSION['fp_username'], $_SESSION['fp_user_id'], $_SESSION['fp_verified']);
                $step = 1;
            } elseif (isPasswordInHistory($user['id'], $newPw)) {
                $errors[] = 'You cannot reuse one of your last ' . PASSWORD_HISTORY_LIMIT . ' passwords.';
                $step = 3;
            } else {
                $hash = hashPassword($newPw);
                savePasswordHistory($user['id'], $user['password_hash']);

                $db->prepare(
                    'UPDATE users
                        SET password_hash       = :h,
                            password_changed_at = NOW(),
                            failed_attempts     = 0,
                            locked_until        = NULL
                      WHERE id = :id'
                )->execute([':h' => $hash, ':id' => $user['id']]);

                auditLog('FORGOT_PW_RESET', 'Password reset via email OTP', $user['id']);

                unset($_SESSION['fp_step'], $_SESSION['fp_email'],
                      $_SESSION['fp_username'], $_SESSION['fp_user_id'], $_SESSION['fp_verified']);

                $_SESSION['flash_success'] = 'Password reset successfully! Please log in with your new password.';
                header('Location: ' . BASE_URL . '/login.php');
                exit;
            }
        }
    }
}

// Resend OTP 
elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['resend_otp'])) {
    $email = $_SESSION['fp_email'] ?? '';
    if ($email) {
        generateAndSendOTP($email, 'forgot_password');
        $success = 'A new code has been sent to <strong>' . htmlspecialchars($email) . '</strong>.';
        auditLog('FORGOT_PW_OTP_RESENT', "OTP resent to: $email", $_SESSION['fp_user_id'] ?? null);
    }
    $step = $_SESSION['fp_step'] = 2;
}

$csrf = csrfToken();
$step = $_SESSION['fp_step'] ?? $step;
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Forgot Password – <?= e(APP_NAME) ?></title>
  <link rel="stylesheet" href="<?= BASE_URL ?>/css/style.css">
</head>
<body>
<div class="page-wrap">

  <a href="<?= BASE_URL ?>/login.php" class="brand">
    <div class="brand-icon">🎓</div>
    <span class="brand-name"><?= e(APP_NAME) ?></span>
  </a>

  <div class="card">

    <!-- Progress bar -->
    <div style="display:flex;gap:.5rem;margin-bottom:1.25rem;">
      <?php for ($i = 1; $i <= 3; $i++): ?>
        <div style="flex:1;height:4px;border-radius:99px;
                    background:<?= $i <= $step ? 'var(--accent)' : 'var(--border)' ?>"></div>
      <?php endfor; ?>
    </div>
    <p style="font-size:.75rem;color:var(--text-muted);margin-bottom:1.25rem;font-family:var(--font-mono)">
      Step <?= $step ?> of 3 —
      <?= ['', 'Enter Email', 'Verify Code', 'New Password'][$step] ?>
    </p>

    <?php if (!empty($errors)): ?>
      <div class="alert alert-error">
        <span>⚠</span>
        <ul style="margin:0;padding-left:1rem">
          <?php foreach ($errors as $err): ?><li><?= $err ?></li><?php endforeach; ?>
        </ul>
      </div>
    <?php endif; ?>

    <?php if (!empty($success)): ?>
      <div class="alert alert-success"><span>✓</span> <?= $success ?></div>
    <?php endif; ?>


    <?php if ($step === 1): ?>
    <!-- STEP 1 -->
    <h1 class="card-title">Forgot Password?</h1>
    <p class="card-subtitle">Enter your registered email. We will check if it exists and send you a code.</p>

    <form method="POST" action="">
      <input type="hidden" name="csrf_token"  value="<?= e($csrf) ?>">
      <input type="hidden" name="step1_submit" value="1">

      <div class="form-group">
        <label class="form-label" for="email">Registered Email Address</label>
        <input class="form-control" type="email" id="email" name="email"
               autocomplete="email" maxlength="150"
               placeholder="you@example.com" required autofocus>
      </div>

      <button type="submit" class="btn btn-primary">📧 Check &amp; Send Code</button>
    </form>


    <?php elseif ($step === 2): ?>
    <!-- STEP 2 -->
    <h1 class="card-title">Enter Verification Code</h1>
    <p class="card-subtitle">
      We sent a 6-digit code to
      <strong style="color:var(--accent)"><?= e($_SESSION['fp_email'] ?? '') ?></strong>.
      It expires in <?= OTP_EXPIRY_MINUTES ?> minutes.
    </p>

    <form method="POST" action="" id="otp-form">
      <input type="hidden" name="csrf_token"  value="<?= e($csrf) ?>">
      <input type="hidden" name="step2_submit" value="1">
      <input type="hidden" name="otp"          id="otp-hidden" value="">

      <div class="mfa-code-wrap" style="margin:1.5rem 0;">
        <input class="mfa-input" type="text" maxlength="1" inputmode="numeric" pattern="[0-9]" autofocus>
        <input class="mfa-input" type="text" maxlength="1" inputmode="numeric" pattern="[0-9]">
        <input class="mfa-input" type="text" maxlength="1" inputmode="numeric" pattern="[0-9]">
        <input class="mfa-input" type="text" maxlength="1" inputmode="numeric" pattern="[0-9]">
        <input class="mfa-input" type="text" maxlength="1" inputmode="numeric" pattern="[0-9]">
        <input class="mfa-input" type="text" maxlength="1" inputmode="numeric" pattern="[0-9]">
      </div>

      <button type="submit" class="btn btn-primary" id="otp-btn">✓ Verify Code</button>
    </form>

    <form method="POST" action="" style="margin-top:.75rem;text-align:center">
      <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
      <input type="hidden" name="resend_otp"  value="1">
      <button type="submit" class="btn btn-ghost" style="width:auto;font-size:.82rem">
        📧 Resend Code
      </button>
    </form>

    <div class="policy-box" style="margin-top:1rem;font-size:.75rem">
      💡 Check your <strong>spam/junk folder</strong> if you don't see the email.
    </div>


    <?php elseif ($step === 3): ?>
    <!-- STEP 3 -->
    <h1 class="card-title">Set New Password</h1>
    <p class="card-subtitle">
      Choose a strong new password for
      <strong style="color:var(--accent)"><?= e($_SESSION['fp_username'] ?? '') ?></strong>.
    </p>

    <div class="policy-box">
      <strong>Requirements:</strong> Min 8 chars · Uppercase · Lowercase
      · Number · Special char · Cannot reuse last <?= PASSWORD_HISTORY_LIMIT ?> passwords.
    </div>

    <form method="POST" action="" novalidate>
      <input type="hidden" name="csrf_token"  value="<?= e($csrf) ?>">
      <input type="hidden" name="step3_submit" value="1">

      <div class="form-group">
        <label class="form-label" for="password">New Password</label>
        <div class="input-wrap">
          <input class="form-control" type="password" id="password" name="new_password"
                 autocomplete="new-password" maxlength="128"
                 placeholder="Create a strong password" required autofocus>
          <span class="input-icon toggle-pw" data-target="password">👁</span>
        </div>
        <p class="field-error"></p>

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

        <ul class="req-list mt-1" style="margin-top:.6rem">
          <li id="req-len">    <span class="req-icon">✗</span> At least 8 characters</li>
          <li id="req-upper">  <span class="req-icon">✗</span> One uppercase letter</li>
          <li id="req-lower">  <span class="req-icon">✗</span> One lowercase letter</li>
          <li id="req-digit">  <span class="req-icon">✗</span> One number</li>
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

      <button type="submit" class="btn btn-primary">🔑 Reset Password</button>
    </form>
    <?php endif; ?>

    <div class="divider">or</div>
    <p class="text-center text-sm">
      Remember your password? <a href="<?= BASE_URL ?>/login.php">Sign in</a>
    </p>

  </div>
</div>

<script src="<?= BASE_URL ?>/js/app.js"></script>
<?php if ($step === 2): ?>
<script>
document.addEventListener('DOMContentLoaded', function () {
  var inputs = document.querySelectorAll('.mfa-input');
  var hidden = document.getElementById('otp-hidden');
  var btn    = document.getElementById('otp-btn');

  function syncOTP() {
    var val = '';
    inputs.forEach(function(i) { val += i.value; });
    hidden.value = val;
  }

  inputs.forEach(function (input, i) {
    input.addEventListener('input', function () {
      this.value = this.value.replace(/\D/g, '').slice(-1);
      if (this.value && inputs[i + 1]) inputs[i + 1].focus();
      syncOTP();
      if (hidden.value.length === 6) {
        btn.innerHTML = '<span class="spinner"></span> Verifying…';
        btn.disabled  = true;
        setTimeout(function () {
          HTMLFormElement.prototype.submit.call(document.getElementById('otp-form'));
        }, 300);
      }
    });
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Backspace' && !this.value && inputs[i - 1]) inputs[i - 1].focus();
    });
    input.addEventListener('paste', function (e) {
      e.preventDefault();
      var digits = (e.clipboardData.getData('text') || '').replace(/\D/g,'').slice(0, 6);
      digits.split('').forEach(function(d, j) { if (inputs[j]) inputs[j].value = d; });
      syncOTP();
    });
  });
});
</script>
<?php endif; ?>
</body>
</html>