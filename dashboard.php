<?php
require_once __DIR__ . '/php/config.php';
require_once __DIR__ . '/php/security.php';
require_once __DIR__ . '/php/auth.php';
require_once __DIR__ . '/php/db.php';

sendSecurityHeaders();
requireAuth();

$db   = getDB();
$stmt = $db->prepare('SELECT * FROM users WHERE id = :id LIMIT 1');
$stmt->execute([':id' => $_SESSION['user_id']]);
$user = $stmt->fetch();

$pwChanged  = new DateTime($user['password_changed_at']);
$now        = new DateTime();
$daysOld    = $now->diff($pwChanged)->days;
$daysLeft   = PASSWORD_MAX_AGE_DAYS - $daysOld;
$pwExpiring = $daysLeft <= 10;
$pwExpired  = $daysLeft <= 0;

$logs = $db->prepare(
    'SELECT event, detail, ip_address, created_at FROM audit_log
      WHERE user_id = :uid ORDER BY created_at DESC LIMIT 8'
);
$logs->execute([':uid' => $_SESSION['user_id']]);
$events = $logs->fetchAll();
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Dashboard – <?= e(APP_NAME) ?></title>
  <link rel="stylesheet" href="<?= BASE_URL ?>/css/style.css">
  <script>
    const SESSION_SECONDS = <?= SESSION_LIFETIME ?>;
    let timer;
    function resetTimer() {
      clearTimeout(timer);
      timer = setTimeout(() => {
        alert('Session expired due to inactivity. You will be logged out.');
        window.location.href = '<?= BASE_URL ?>/logout.php';
      }, SESSION_SECONDS * 1000);
    }
    ['click','mousemove','keydown','scroll','touchstart'].forEach(e =>
      document.addEventListener(e, resetTimer, { passive: true })
    );
    resetTimer();
  </script>
</head>
<body style="background:var(--bg);">
<div class="dashboard-wrap">

  <!-- Top bar -->
  <div class="topbar">
    <div class="topbar-left">
      <div class="brand-icon" style="width:30px;height:30px;font-size:.9rem;border-radius:6px;">🎓</div>
      <span class="brand-name" style="font-size:1rem;"><?= e(APP_NAME) ?></span>
    </div>
    <div class="topbar-right">
      <div class="avatar"><?= strtoupper(substr($user['username'], 0, 1)) ?></div>
      <span style="font-size:.85rem;color:var(--text-muted)"><?= e($user['username']) ?></span>
      <?php if ($user['role'] === 'admin'): ?>
        <a href="<?= BASE_URL ?>/admin.php" class="btn btn-sm btn-ghost">Admin Panel</a>
      <?php endif; ?>
      <a href="<?= BASE_URL ?>/logout.php" class="btn btn-sm btn-ghost">Sign Out</a>
    </div>
  </div>

  <div class="page-title" style="margin-bottom:1.5rem;">
    Welcome, <span><?= e($user['username']) ?></span> 👋
  </div>

  <?php if (!empty($_SESSION['flash_success'])): ?>
    <div class="alert alert-success"><span>✓</span> <?= e($_SESSION['flash_success']) ?></div>
    <?php unset($_SESSION['flash_success']); ?>
  <?php endif; ?>

  <?php if ($pwExpired): ?>
    <div class="alert alert-error">
      <span>⛔</span>
      Your password has expired. <a href="<?= BASE_URL ?>/change_password.php" style="color:inherit;text-decoration:underline">Change it now</a>.
    </div>
  <?php elseif ($pwExpiring): ?>
    <div class="alert alert-warning">
      <span>⚠</span>
      Your password expires in <strong><?= (int)$daysLeft ?> day(s)</strong>.
      <a href="<?= BASE_URL ?>/change_password.php" style="color:inherit;text-decoration:underline">Change it</a>.
    </div>
  <?php endif; ?>

  <div class="stats-grid">
    <div class="stat-card">
      <div class="stat-value"><?= max(0, (int)$daysLeft) ?></div>
      <div class="stat-label">Days until password expiry</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="font-size:1.4rem"><?= $user['is_active'] ? '✓' : '✗' ?></div>
      <div class="stat-label">Account status</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="font-size:1rem">
        <?= $user['last_login'] ? date('d M', strtotime($user['last_login'])) : '—' ?>
      </div>
      <div class="stat-label">Last login</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="font-size:1rem;text-transform:capitalize">
        <?= e($user['role']) ?>
      </div>
      <div class="stat-label">Account role</div>
    </div>
  </div>

  <div style="display:flex;gap:1rem;margin-bottom:2rem;flex-wrap:wrap">
    <a href="<?= BASE_URL ?>/change_password.php" class="btn btn-ghost" style="width:auto">🔑 Change Password</a>
    <a href="<?= BASE_URL ?>/logout.php"           class="btn btn-ghost" style="width:auto">🚪 Sign Out</a>
  </div>

  <div class="table-wrap">
    <div class="table-header">
      <span>Recent Activity</span>
      <span style="font-size:.75rem;color:var(--text-muted)">Last 8 events</span>
    </div>
    <?php if (!empty($events)): ?>
    <table>
      <thead>
        <tr><th>Event</th><th>Detail</th><th>IP</th><th>When</th></tr>
      </thead>
      <tbody>
        <?php foreach ($events as $ev): ?>
        <tr>
          <td>
            <span class="badge <?= str_contains($ev['event'],'FAIL')||str_contains($ev['event'],'LOCK') ? 'badge-red' : (str_contains($ev['event'],'SUCCESS')||str_contains($ev['event'],'REGISTER') ? 'badge-green' : 'badge-amber') ?>">
              <?= e($ev['event']) ?>
            </span>
          </td>
          <td style="color:var(--text-muted)"><?= e($ev['detail']) ?></td>
          <td style="font-family:var(--font-mono);font-size:.78rem;color:var(--text-muted)"><?= e($ev['ip_address']) ?></td>
          <td style="font-size:.78rem;color:var(--text-muted)"><?= e(date('d M H:i', strtotime($ev['created_at']))) ?></td>
        </tr>
        <?php endforeach; ?>
      </tbody>
    </table>
    <?php else: ?>
      <p style="padding:1.25rem;color:var(--text-muted);font-size:.85rem">No activity yet.</p>
    <?php endif; ?>
  </div>

  <div class="table-wrap">
    <div class="table-header">Account Information</div>
    <table>
      <tbody>
        <tr><th width="180">Username</th>        <td><?= e($user['username']) ?></td></tr>
        <tr><th>Email</th>                        <td><?= e($user['email']) ?></td></tr>
        <tr><th>Role</th>                         <td><span class="badge badge-blue"><?= e($user['role']) ?></span></td></tr>
        <tr><th>Registered</th>                   <td><?= e(date('d M Y', strtotime($user['created_at']))) ?></td></tr>
        <tr><th>Password last changed</th>        <td><?= e(date('d M Y', strtotime($user['password_changed_at']))) ?></td></tr>
        <tr><th>Status</th>                       <td><span class="badge <?= $user['is_active'] ? 'badge-green' : 'badge-red' ?>"><?= $user['is_active'] ? 'Active' : 'Disabled' ?></span></td></tr>
      </tbody>
    </table>
  </div>

</div>
<script src="<?= BASE_URL ?>/js/app.js"></script>
</body>
</html>