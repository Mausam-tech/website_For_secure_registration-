<?php
require_once __DIR__ . '/php/config.php';
require_once __DIR__ . '/php/security.php';
require_once __DIR__ . '/php/auth.php';
require_once __DIR__ . '/php/recaptcha.php';

sendSecurityHeaders();

if (isAuthenticated()) {
    header('Location: ' . BASE_URL . '/dashboard.php');
    exit;
}

$errors  = [];
$success = '';

if (!empty($_SESSION['flash_success'])) {
    $success = $_SESSION['flash_success'];
    unset($_SESSION['flash_success']);
}
if (!empty($_SESSION['flash_error'])) {
    $errors[] = $_SESSION['flash_error'];
    unset($_SESSION['flash_error']);
}
if (($_GET['reason'] ?? '') === 'timeout') {
    $errors[] = 'Your session expired. Please log in again.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!validateCsrf($_POST['csrf_token'] ?? '')) {
        $errors[] = 'Invalid request. Please try again.';
    } else {

        $username = sanitiseInput($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';
        $token    = $_POST['recaptcha_token'] ?? '';

        $captcha = verifyRecaptcha($token, 'login');
        if (!$captcha['success']) {
            $errors[] = 'reCAPTCHA failed. Please refresh and try again.';
        }

        if (empty($errors)) {
            $result = attemptLogin($username, $password);
            if ($result['success']) {
                if (isPasswordExpired($result['user'])) {
                    $_SESSION['force_pw_change'] = true;
                    header('Location: ' . BASE_URL . '/change_password.php?reason=expired');
                    exit;
                }
                header('Location: ' . BASE_URL . '/dashboard.php');
                exit;
            } else {
                $errors[] = $result['error'];
            }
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
  <title>Login – <?= e(APP_NAME) ?></title>
  <link rel="stylesheet" href="<?= BASE_URL ?>/css/style.css">
  <script src="https://www.google.com/recaptcha/api.js?render=6LchhpwsAAAAAMJqWTAn9z3jsb3zJksCm1uNizd6"></script>
</head>
<body>
<div class="page-wrap">

  <a href="<?= BASE_URL ?>/login.php" class="brand">
    <div class="brand-icon">🎓</div>
    <span class="brand-name"><?= e(APP_NAME) ?></span>
  </a>

  <div class="card">
    <h1 class="card-title">Sign in</h1>
    <p class="card-subtitle">Welcome back to <?= e(APP_NAME) ?>.</p>

    <?php if (!empty($success)): ?>
      <div class="alert alert-success"><span>✓</span> <?= e($success) ?></div>
    <?php endif; ?>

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

    <form id="login-form" method="POST" action="">
      <input type="hidden" name="csrf_token"     value="<?= e($csrf) ?>">
      <input type="hidden" name="recaptcha_token" id="recaptcha_token" value="">

      <div class="form-group">
        <label class="form-label" for="username">Username</label>
        <input class="form-control" type="text" id="username" name="username"
               autocomplete="username" maxlength="50"
               placeholder="Your username" required autofocus>
      </div>

      <div class="form-group">
        <label class="form-label" for="password">Password</label>
        <div class="input-wrap">
          <input class="form-control" type="password" id="password" name="password"
                 autocomplete="current-password" maxlength="128"
                 placeholder="Your password" required>
          <span class="input-icon toggle-pw" data-target="password" title="Show / hide">👁</span>
        </div>
        <!-- Forgot password link sits right below password field -->
        <p style="margin-top:.4rem;text-align:right;font-size:.8rem;">
          <a href="<?= BASE_URL ?>/forgot_password.php">Forgot password?</a>
        </p>
      </div>

      <div class="policy-box" style="font-size:.75rem">
        ⚠ Account locks for <strong><?= LOCKOUT_MINUTES ?> min</strong> after
        <strong><?= MAX_FAILED_ATTEMPTS ?></strong> failed attempts.
        Session expires after <strong><?= SESSION_LIFETIME / 60 ?> min</strong> of inactivity.
      </div>

      <button type="submit" class="btn btn-primary" id="submit-btn">Sign In</button>
    </form>

    <p class="recaptcha-notice">
      Protected by reCAPTCHA ·
      <a href="https://policies.google.com/privacy" target="_blank">Privacy</a> ·
      <a href="https://policies.google.com/terms" target="_blank">Terms</a>
    </p>

    <div class="divider">or</div>
    <p class="text-center text-sm">
      No account? <a href="<?= BASE_URL ?>/register.php">Create one</a>
    </p>
  </div>
</div>

<script src="<?= BASE_URL ?>/js/app.js"></script>
<script>
var SITE_KEY = '6LchhpwsAAAAAMJqWTAn9z3jsb3zJksCm1uNizd6';
(function () {
  var form       = document.getElementById('login-form');
  var btn        = document.getElementById('submit-btn');
  var submitting = false;

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    if (submitting) return;
    submitting = true;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Signing in…';

    grecaptcha.ready(function () {
      grecaptcha.execute(SITE_KEY, { action: 'login' })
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
</body>
</html>