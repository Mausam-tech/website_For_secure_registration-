<?php
require_once __DIR__ . '/php/config.php';
require_once __DIR__ . '/php/security.php';
require_once __DIR__ . '/php/auth.php';
require_once __DIR__ . '/php/password_utils.php';
require_once __DIR__ . '/php/recaptcha.php';
require_once __DIR__ . '/php/otp.php';

sendSecurityHeaders();

if (isAuthenticated()) {
    header('Location: ' . BASE_URL . '/dashboard.php');
    exit;
}

$errors  = [];
$success = '';

// Read step directly from session every time
$step = isset($_SESSION['register_step']) ? (int)$_SESSION['register_step'] : 1;

// ── STEP 2: Verify OTP ────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['otp_submit'])) {

    if (!validateCsrf($_POST['csrf_token'] ?? '')) {
        $errors[] = 'Invalid request.';
        $step = 2;
    } else {
        $otp = trim($_POST['otp'] ?? '');

        // Read pending data directly from session
        $pendingUsername = $_SESSION['pending_username'] ?? '';
        $pendingEmail    = $_SESSION['pending_email']    ?? '';
        $pendingPassword = $_SESSION['pending_password'] ?? '';

        // check session has data
        if (empty($pendingEmail)) {
            $errors[] = 'Session expired. Please start registration again.';
            unset(
                $_SESSION['register_step'],
                $_SESSION['pending_username'],
                $_SESSION['pending_email'],
                $_SESSION['pending_password']
            );
            $step = 1;
        } elseif (empty($otp) || strlen($otp) !== 6 || !ctype_digit($otp)) {
            $errors[] = 'Please enter the complete 6-digit code.';
            $step = 2;
        } elseif (!verifyOTP($pendingEmail, $otp, 'register')) {
            $errors[] = 'Invalid or expired code. Please try again.';
            $step = 2;
        } else {
            // OTP verified — create the account now
            $result = registerUser($pendingUsername, $pendingEmail, $pendingPassword);

            if ($result['success']) {
                unset(
                    $_SESSION['register_step'],
                    $_SESSION['pending_username'],
                    $_SESSION['pending_email'],
                    $_SESSION['pending_password']
                );
                $_SESSION['flash_success'] = 'Account created successfully! Please log in.';
                header('Location: ' . BASE_URL . '/login.php');
                exit;
            } else {
                $errors[] = 'Account creation failed: ' . $result['error'];
                $step = 2;
            }
        }
    }
}

// ── STEP 1: Submit registration form ─────────────────────
elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['register_submit'])) {

    if (!validateCsrf($_POST['csrf_token'] ?? '')) {
        $errors[] = 'Invalid request.';
        $step = 1;
    } else {
        $username = sanitiseInput($_POST['username'] ?? '');
        $email    = sanitiseInput($_POST['email']    ?? '');
        $password = $_POST['password']         ?? '';
        $confirm  = $_POST['password_confirm'] ?? '';
        $token    = $_POST['recaptcha_token']  ?? '';

        // reCAPTCHA
        $captcha = verifyRecaptcha($token, 'register');
        if (!$captcha['success']) {
            $errors[] = 'reCAPTCHA verification failed. Please refresh and try again.';
        }

        if (!isValidUsername($username)) {
            $errors[] = 'Username must be 3-50 characters (letters, numbers, underscore).';
        }
        if (!isValidEmail($email)) {
            $errors[] = 'Please enter a valid email address.';
        }
        $strength = analysePassword($password);
        if (!$strength['passed']) {
            $errors[] = 'Password does not meet minimum requirements.';
        }
        if ($password !== $confirm) {
            $errors[] = 'Passwords do not match.';
        }

        // Check not already taken
        if (empty($errors)) {
            $db   = getDB();
            $stmt = $db->prepare('SELECT id FROM users WHERE username=:u OR email=:e LIMIT 1');
            $stmt->execute([':u' => $username, ':e' => $email]);
            if ($stmt->fetch()) {
                $errors[] = 'Username or email is already registered.';
            }
        }

        // Send OTP and save data to session
        if (empty($errors)) {
            $sent = generateAndSendOTP($email, 'register');

            if ($sent) {
                $_SESSION['register_step']    = 2;
                $_SESSION['pending_username'] = $username;
                $_SESSION['pending_email']    = $email;
                $_SESSION['pending_password'] = $password;

                // Force session write immediately
                session_write_close();
                session_start();

                $step    = 2;
                $success = 'A 6-digit verification code has been sent to <strong>'
                         . htmlspecialchars($email) . '</strong>. Please check your inbox.';
            } else {
                $errors[] = 'Failed to send OTP to your email. Please try again.';
                $step = 1;
            }
        } else {
            $step = 1;
        }
    }
}

// ── Resend OTP ────────────────────────────────────────────
elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['resend_otp'])) {
    $email = $_SESSION['pending_email'] ?? '';
    if ($email) {
        generateAndSendOTP($email, 'register');
        $success = 'A new code has been sent to <strong>' . htmlspecialchars($email) . '</strong>.';
    }
    $step = 2;
}

// ── GET request ───────────────────────────────────────────
elseif ($_SERVER['REQUEST_METHOD'] === 'GET') {
    // "Start over" link sends ?reset=1 — clear session and go to step 1
    if (isset($_GET['reset'])) {
        unset(
            $_SESSION['register_step'],
            $_SESSION['pending_username'],
            $_SESSION['pending_email'],
            $_SESSION['pending_password']
        );
        $step = 1;
    } elseif (empty($_SESSION['register_step'])) {
        $step = 1;
    }
}

$csrf = csrfToken();
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Register – <?= e(APP_NAME) ?></title>
  <link rel="stylesheet" href="<?= BASE_URL ?>/css/style.css">
  <?php if ($step === 1): ?>
  <script src="https://www.google.com/recaptcha/api.js?render=6LchhpwsAAAAAMJqWTAn9z3jsb3zJksCm1uNizd6"></script>
  <?php endif; ?>
</head>
<body>
<div class="page-wrap">

  <a href="<?= BASE_URL ?>/login.php" class="brand">
    <div class="brand-icon">🎓</div>
    <span class="brand-name"><?= e(APP_NAME) ?></span>
  </a>

  <div class="card">

    <?php if ($step === 1): ?>
    <!-- ── STEP 1: Registration Form ─────────────────────── -->
    <h1 class="card-title">Create an account</h1>
    <p class="card-subtitle">Register to access the <?= e(APP_NAME) ?> portal.</p>

    <?php if (!empty($errors)): ?>
      <div class="alert alert-error">
        <span>⚠</span>
        <ul style="margin:0;padding-left:1rem;">
          <?php foreach ($errors as $err): ?><li><?= e($err) ?></li><?php endforeach; ?>
        </ul>
      </div>
    <?php endif; ?>

    <div class="policy-box">
      <strong>Password Policy:</strong> Min 8 chars · Uppercase · Lowercase
      · Number · Special char · Max age <?= PASSWORD_MAX_AGE_DAYS ?> days
      · No reuse of last <?= PASSWORD_HISTORY_LIMIT ?> passwords.
    </div>

    <form id="register-form" method="POST" action="" novalidate>
      <input type="hidden" name="csrf_token"     value="<?= e($csrf) ?>">
      <input type="hidden" name="register_submit" value="1">
      <input type="hidden" name="recaptcha_token" id="recaptcha_token" value="">

      <div class="form-group">
        <label class="form-label" for="username">Username</label>
        <input class="form-control" type="text" id="username" name="username"
               autocomplete="username" maxlength="50"
               placeholder="e.g. john_doe" required>
        <p class="field-error"></p>
      </div>

      <div class="form-group">
        <label class="form-label" for="email">Email Address</label>
        <input class="form-control" type="email" id="email" name="email"
               autocomplete="email" maxlength="150"
               placeholder="you@example.com" required>
        <p class="field-error"></p>
        <p style="font-size:.75rem;color:var(--text-muted);margin-top:.3rem">
          📧 A 6-digit verification code will be sent to this email.
        </p>
      </div>

      <div class="form-group">
        <label class="form-label" for="password">Password</label>
        <div class="input-wrap">
          <input class="form-control" type="password" id="password" name="password"
                 autocomplete="new-password" maxlength="128"
                 placeholder="Create a strong password" required>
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
        <label class="form-label" for="password_confirm">Confirm Password</label>
        <div class="input-wrap">
          <input class="form-control" type="password" id="password_confirm" name="password_confirm"
                 autocomplete="new-password" maxlength="128"
                 placeholder="Repeat your password" required>
          <span class="input-icon toggle-pw" data-target="password_confirm">👁</span>
        </div>
        <p class="field-error"></p>
      </div>

      <button type="submit" class="btn btn-primary" id="submit-btn">
        📧 Send Verification Code
      </button>
    </form>

    <p class="recaptcha-notice">
      Protected by reCAPTCHA ·
      <a href="https://policies.google.com/privacy" target="_blank">Privacy</a> ·
      <a href="https://policies.google.com/terms" target="_blank">Terms</a>
    </p>

    <div class="divider">or</div>
    <p class="text-center text-sm">
      Already have an account? <a href="<?= BASE_URL ?>/login.php">Sign in</a>
    </p>

    <?php else: ?>
    <!-- ── STEP 2: OTP Verification ───────────────────────── -->
    <h1 class="card-title">Check your email</h1>
    <p class="card-subtitle">
      We sent a 6-digit code to
      <strong style="color:var(--accent)"><?= e($_SESSION['pending_email'] ?? '') ?></strong>.
      Enter it below to complete registration.
    </p>

    <?php if (!empty($success)): ?>
      <div class="alert alert-success"><span>✓</span> <?= $success ?></div>
    <?php endif; ?>

    <?php if (!empty($errors)): ?>
      <div class="alert alert-error">
        <span>⚠</span>
        <ul style="margin:0;padding-left:1rem;">
          <?php foreach ($errors as $err): ?><li><?= e($err) ?></li><?php endforeach; ?>
        </ul>
      </div>
    <?php endif; ?>

    <form method="POST" action="" id="otp-form">
      <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
      <input type="hidden" name="otp_submit"  value="1">
      <input type="hidden" name="otp"         id="otp-hidden" value="">

      <div class="mfa-code-wrap" style="margin:1.5rem 0;">
        <input class="mfa-input" type="text" maxlength="1" inputmode="numeric" pattern="[0-9]" autofocus>
        <input class="mfa-input" type="text" maxlength="1" inputmode="numeric" pattern="[0-9]">
        <input class="mfa-input" type="text" maxlength="1" inputmode="numeric" pattern="[0-9]">
        <input class="mfa-input" type="text" maxlength="1" inputmode="numeric" pattern="[0-9]">
        <input class="mfa-input" type="text" maxlength="1" inputmode="numeric" pattern="[0-9]">
        <input class="mfa-input" type="text" maxlength="1" inputmode="numeric" pattern="[0-9]">
      </div>

      <button type="submit" class="btn btn-primary" id="otp-btn">
        ✓ Verify &amp; Create Account
      </button>
    </form>

    <form method="POST" action="" style="margin-top:.75rem;text-align:center">
      <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
      <input type="hidden" name="resend_otp"  value="1">
      <button type="submit" class="btn btn-ghost" style="width:auto;font-size:.82rem">
        📧 Resend Code
      </button>
    </form>

    <!-- ── FIX: Start over clears session via ?reset=1 ───── -->
    <p class="text-center text-sm mt-2">
      Wrong email? <a href="<?= BASE_URL ?>/register.php?reset=1">Start over</a>
    </p>

    <div class="policy-box" style="margin-top:1rem;font-size:.75rem">
      ⏱ Code expires in <strong><?= OTP_EXPIRY_MINUTES ?> minutes</strong>.
      Check your spam folder if you don't see it.
    </div>

    <?php endif; ?>
  </div>
</div>

<script src="<?= BASE_URL ?>/js/app.js"></script>

<?php if ($step === 1): ?>
<script>
var SITE_KEY = '6LchhpwsAAAAAMJqWTAn9z3jsb3zJksCm1uNizd6';
(function () {
  var form = document.getElementById('register-form');
  var btn  = document.getElementById('submit-btn');
  var submitting = false;

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    if (submitting) return;

    var valid = true;

    var uname = form.querySelector('[name="username"]');
    clearError(uname);
    if (!/^[a-zA-Z0-9_]{3,50}$/.test(uname.value.trim())) {
      showError(uname, 'Username: 3-50 chars, letters/numbers/underscore only.');
      valid = false;
    }

    var email = form.querySelector('[name="email"]');
    clearError(email);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.value.trim())) {
      showError(email, 'Please enter a valid email address.');
      valid = false;
    }

    var pw = form.querySelector('[name="password"]');
    clearError(pw);
    if (!analysePasswordStrength(pw.value).passed) {
      showError(pw, 'Password must meet all requirements listed below.');
      valid = false;
    }

    var pw2 = form.querySelector('[name="password_confirm"]');
    clearError(pw2);
    if (pw.value !== pw2.value) {
      showError(pw2, 'Passwords do not match.');
      valid = false;
    }

    if (!valid) return;

    submitting = true;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Sending code…';

    grecaptcha.ready(function () {
      grecaptcha.execute(SITE_KEY, { action: 'register' })
        .then(function (token) {
          document.getElementById('recaptcha_token').value = token;
          HTMLFormElement.prototype.submit.call(form);
        })
        .catch(function () {
          HTMLFormElement.prototype.submit.call(form);
        });
    });
  });
})();
</script>

<?php else: ?>
<script>
document.addEventListener('DOMContentLoaded', function () {
  var inputs = document.querySelectorAll('.mfa-input');
  var hidden = document.getElementById('otp-hidden');
  var btn    = document.getElementById('otp-btn');
  var form   = document.getElementById('otp-form');

  if (inputs[0]) inputs[0].focus();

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
        btn.disabled  = true;
        btn.innerHTML = '<span class="spinner"></span> Verifying…';
        setTimeout(function () {
          HTMLFormElement.prototype.submit.call(form);
        }, 400);
      }
    });
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Backspace' && !this.value && inputs[i - 1]) inputs[i - 1].focus();
    });
    input.addEventListener('paste', function (e) {
      e.preventDefault();
      var digits = (e.clipboardData.getData('text') || '').replace(/\D/g,'').slice(0,6);
      digits.split('').forEach(function(d, j) { if (inputs[j]) inputs[j].value = d; });
      syncOTP();
    });
  });
});
</script>
<?php endif; ?>

</body>
</html>