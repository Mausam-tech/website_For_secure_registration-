<?php

require_once __DIR__ . '/php/config.php';
require_once __DIR__ . '/php/security.php';
require_once __DIR__ . '/php/auth.php';
require_once __DIR__ . '/php/db.php';
require_once __DIR__ . '/php/audit.php';

sendSecurityHeaders();
requireAdmin();

$db     = getDB();
$msg    = '';
$error  = '';
$tab    = $_GET['tab'] ?? 'users'; // users | logs | stats

// ── Handle POST actions ───────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!validateCsrf($_POST['csrf_token'] ?? '')) {
        $error = 'Invalid CSRF token. Please try again.';
    } else {
        $action   = sanitiseInput($_POST['action']  ?? '');
        $targetId = (int)($_POST['user_id'] ?? 0);

        // Prevent admin from modifying their own account
        if ($targetId === (int)$_SESSION['user_id'] && in_array($action, ['delete','disable'])) {
            $error = 'You cannot delete or disable your own account.';
        } else {
            switch ($action) {

                case 'enable':
                    $db->prepare('UPDATE users SET is_active=1, failed_attempts=0, locked_until=NULL WHERE id=:id')
                       ->execute([':id' => $targetId]);
                    auditLog('ADMIN_ENABLE', "Admin enabled user #$targetId", $_SESSION['user_id']);
                    $msg = 'User account enabled successfully.';
                    break;

                case 'disable':
                    $db->prepare('UPDATE users SET is_active=0 WHERE id=:id')
                       ->execute([':id' => $targetId]);
                    auditLog('ADMIN_DISABLE', "Admin disabled user #$targetId", $_SESSION['user_id']);
                    $msg = 'User account disabled successfully.';
                    break;

                case 'delete':
                    // Get username before deleting for audit
                    $stmt = $db->prepare('SELECT username FROM users WHERE id=:id');
                    $stmt->execute([':id' => $targetId]);
                    $target = $stmt->fetch();
                    $targetName = $target['username'] ?? "ID#$targetId";

                    // Delete user (cascades to password_history, sessions via FK)
                    $db->prepare('DELETE FROM users WHERE id=:id')
                       ->execute([':id' => $targetId]);

                    // Clean up audit log entries for this user
                    $db->prepare('DELETE FROM otp_tokens WHERE email = (SELECT email FROM users WHERE id=:id)')
                       ->execute([':id' => $targetId]);

                    auditLog('ADMIN_DELETE', "Admin deleted user: $targetName (#$targetId)", $_SESSION['user_id']);
                    $msg = "User \"$targetName\" has been permanently deleted.";
                    break;

                case 'unlock':
                    $db->prepare('UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=:id')
                       ->execute([':id' => $targetId]);
                    auditLog('ADMIN_UNLOCK', "Admin unlocked account #$targetId", $_SESSION['user_id']);
                    $msg = 'Account unlocked successfully.';
                    break;

                case 'set_role':
                    $role = ($_POST['role'] ?? 'user') === 'admin' ? 'admin' : 'user';
                    $db->prepare('UPDATE users SET role=:r WHERE id=:id')
                       ->execute([':r' => $role, ':id' => $targetId]);
                    auditLog('ADMIN_ROLE', "Admin set role=$role for user #$targetId", $_SESSION['user_id']);
                    $msg = "User role updated to \"$role\".";
                    break;

                case 'reset_password':
                    // Force user to reset password on next login
                    $db->prepare('UPDATE users SET password_changed_at = DATE_SUB(NOW(), INTERVAL 91 DAY) WHERE id=:id')
                       ->execute([':id' => $targetId]);
                    auditLog('ADMIN_FORCE_PW', "Admin forced password reset for user #$targetId", $_SESSION['user_id']);
                    $msg = 'User will be forced to change password on next login.';
                    break;
            }
        }
    }
}

// ── Fetch all users ───────────────────────────────────────
$users = $db->query(
    'SELECT u.*,
            (SELECT COUNT(*) FROM password_history ph WHERE ph.user_id = u.id) AS pw_history_count
       FROM users u
      ORDER BY u.created_at DESC'
)->fetchAll();

// ── Stats ─────────────────────────────────────────────────
$stats = [
    'total'    => $db->query('SELECT COUNT(*) FROM users')->fetchColumn(),
    'active'   => $db->query('SELECT COUNT(*) FROM users WHERE is_active=1')->fetchColumn(),
    'disabled' => $db->query('SELECT COUNT(*) FROM users WHERE is_active=0')->fetchColumn(),
    'locked'   => $db->query('SELECT COUNT(*) FROM users WHERE locked_until > NOW()')->fetchColumn(),
    'admins'   => $db->query("SELECT COUNT(*) FROM users WHERE role='admin'")->fetchColumn(),
    'today'    => $db->query("SELECT COUNT(*) FROM users WHERE DATE(created_at)=CURDATE()")->fetchColumn(),
];

// ── Audit log ─────────────────────────────────────────────
$logsPerPage = 20;
$logPage     = max(1, (int)($_GET['logpage'] ?? 1));
$logOffset   = ($logPage - 1) * $logsPerPage;
$totalLogs   = $db->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
$totalLogPages = ceil($totalLogs / $logsPerPage);

$logStmt = $db->prepare(
    'SELECT al.*, u.username FROM audit_log al
     LEFT JOIN users u ON al.user_id = u.id
     ORDER BY al.created_at DESC
     LIMIT :limit OFFSET :offset'
);
$logStmt->bindValue(':limit',  $logsPerPage, PDO::PARAM_INT);
$logStmt->bindValue(':offset', $logOffset,   PDO::PARAM_INT);
$logStmt->execute();
$logs = $logStmt->fetchAll();

$csrf = csrfToken();

// ── Helper: status badge ──────────────────────────────────
function userStatusBadge(array $u): string {
    if (!$u['is_active']) {
        return '<span class="badge badge-red">Disabled</span>';
    }
    if (!empty($u['locked_until']) && strtotime($u['locked_until']) > time()) {
        $mins = ceil((strtotime($u['locked_until']) - time()) / 60);
        return '<span class="badge badge-amber">Locked ' . $mins . 'm</span>';
    }
    return '<span class="badge badge-green">Active</span>';
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Admin Panel – <?= e(APP_NAME) ?></title>
  <link rel="stylesheet" href="<?= BASE_URL ?>/css/style.css">
  <style>
    .admin-wrap   { max-width:1200px; margin:0 auto; padding:1.5rem 1rem; }
    .tab-bar      { display:flex; gap:.5rem; margin-bottom:1.5rem; flex-wrap:wrap; }
    .tab-btn      { padding:.5rem 1.2rem; border-radius:var(--radius); font-family:var(--font-mono);
                    font-size:.82rem; cursor:pointer; border:1px solid var(--border);
                    background:var(--bg-card); color:var(--text-muted); text-decoration:none; }
    .tab-btn.active { background:var(--accent); color:#000; border-color:var(--accent); font-weight:600; }
    .tab-btn:hover:not(.active) { color:var(--text); border-color:var(--text-muted); }

    .user-card    { background:var(--bg-card); border:1px solid var(--border);
                    border-radius:var(--radius); margin-bottom:1rem; overflow:hidden; }
    .user-header  { display:flex; align-items:center; gap:1rem; padding:.85rem 1.25rem;
                    border-bottom:1px solid var(--border); flex-wrap:wrap; }
    .user-avatar  { width:38px; height:38px; border-radius:50%; background:var(--accent);
                    display:flex; align-items:center; justify-content:center;
                    color:#000; font-weight:700; font-size:.95rem; flex-shrink:0; }
    .user-meta    { flex:1; min-width:0; }
    .user-name    { font-family:var(--font-mono); font-size:.95rem; font-weight:600; }
    .user-email   { font-size:.78rem; color:var(--text-muted); margin-top:.15rem; }
    .user-body    { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr));
                    gap:.75rem; padding:.85rem 1.25rem; }
    .user-field   { font-size:.78rem; }
    .user-field-label { color:var(--text-muted); font-family:var(--font-mono);
                        font-size:.7rem; text-transform:uppercase; letter-spacing:.05em; margin-bottom:.2rem; }
    .user-actions { display:flex; gap:.4rem; padding:.75rem 1.25rem;
                    border-top:1px solid var(--border); flex-wrap:wrap; align-items:center; }

    .btn-enable   { background:#22c55e; color:#000; }
    .btn-disable  { background:#f59e0b; color:#000; }
    .btn-delete   { background:#ef4444; color:#fff; }
    .btn-unlock   { background:#3b82f6; color:#fff; }
    .btn-reset    { background:#8b5cf6; color:#fff; }

    .confirm-del  { display:none; }

    .log-table    { font-size:.8rem; }
    .search-box   { background:var(--bg-input); border:1px solid var(--border); border-radius:var(--radius);
                    color:var(--text); padding:.5rem .85rem; font-size:.88rem; width:100%;
                    max-width:320px; outline:none; margin-bottom:1rem; }
    .search-box:focus { border-color:var(--border-focus); }
    .pagination   { display:flex; gap:.4rem; margin-top:1rem; flex-wrap:wrap; }
    .page-btn     { padding:.35rem .7rem; border-radius:4px; font-size:.78rem; font-family:var(--font-mono);
                    background:var(--bg-card); border:1px solid var(--border); color:var(--text-muted);
                    text-decoration:none; }
    .page-btn.active { background:var(--accent); color:#000; border-color:var(--accent); }
    .page-btn:hover:not(.active) { color:var(--text); }
    .empty-state  { text-align:center; padding:3rem; color:var(--text-muted); font-size:.9rem; }
  </style>
</head>
<body style="background:var(--bg)">
<div class="admin-wrap">

  <!-- ── Top bar ────────────────────────────────────────── -->
  <div class="topbar" style="margin-bottom:1.5rem">
    <div class="topbar-left">
      <div class="brand-icon" style="width:30px;height:30px;font-size:.9rem;border-radius:6px">🎓</div>
      <span class="brand-name" style="font-size:1rem"><?= e(APP_NAME) ?> <span style="color:var(--accent)">· Admin</span></span>
    </div>
    <div class="topbar-right">
      <div class="avatar"><?= strtoupper(substr($_SESSION['username'], 0, 1)) ?></div>
      <span style="font-size:.82rem;color:var(--text-muted)"><?= e($_SESSION['username']) ?></span>
      <a href="<?= BASE_URL ?>/dashboard.php" class="btn btn-sm btn-ghost">Dashboard</a>
      <a href="<?= BASE_URL ?>/logout.php"    class="btn btn-sm btn-ghost">Sign Out</a>
    </div>
  </div>

  <!-- ── Page title ─────────────────────────────────────── -->
  <div class="page-title" style="margin-bottom:1.5rem">
    Admin <span>Panel</span>
  </div>

  <!-- ── Alerts ─────────────────────────────────────────── -->
  <?php if ($msg):   echo '<div class="alert alert-success"><span>✓</span> ' . e($msg)   . '</div>'; endif; ?>
  <?php if ($error): echo '<div class="alert alert-error"><span>⚠</span> '  . e($error) . '</div>'; endif; ?>

  <!-- ── Stats grid ─────────────────────────────────────── -->
  <div class="stats-grid" style="margin-bottom:1.5rem">
    <div class="stat-card">
      <div class="stat-value"><?= $stats['total'] ?></div>
      <div class="stat-label">Total Users</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="color:var(--success)"><?= $stats['active'] ?></div>
      <div class="stat-label">Active</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="color:var(--danger)"><?= $stats['disabled'] ?></div>
      <div class="stat-label">Disabled</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="color:var(--warning)"><?= $stats['locked'] ?></div>
      <div class="stat-label">Locked</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="color:var(--accent)"><?= $stats['admins'] ?></div>
      <div class="stat-label">Admins</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="font-size:1.4rem;color:var(--info)"><?= $stats['today'] ?></div>
      <div class="stat-label">Registered Today</div>
    </div>
  </div>

  <!-- ── Tab navigation ─────────────────────────────────── -->
  <div class="tab-bar">
    <a href="?tab=users" class="tab-btn <?= $tab==='users'?'active':'' ?>">
      👥 Users (<?= $stats['total'] ?>)
    </a>
    <a href="?tab=logs" class="tab-btn <?= $tab==='logs'?'active':'' ?>">
      📋 Audit Log (<?= $totalLogs ?>)
    </a>
  </div>


  <?php if ($tab === 'users'): ?>
  <!-- ════════════════════════════════════════════════════
       TAB: USER MANAGEMENT
  ════════════════════════════════════════════════════ -->

  <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:1rem;flex-wrap:wrap;gap:.75rem">
    <span style="font-size:.85rem;color:var(--text-muted)"><?= count($users) ?> registered users</span>
    <input type="text" class="search-box" id="user-search" placeholder="🔍 Search by username or email…">
  </div>

  <?php if (empty($users)): ?>
    <div class="empty-state">No users registered yet.</div>
  <?php else: ?>

  <div id="users-list">
  <?php foreach ($users as $u): ?>
  <?php
    $isLocked   = !empty($u['locked_until']) && strtotime($u['locked_until']) > time();
    $pwChanged  = new DateTime($u['password_changed_at']);
    $daysOld    = (new DateTime())->diff($pwChanged)->days;
    $pwExpired  = $daysOld >= PASSWORD_MAX_AGE_DAYS;
    $isSelf     = (int)$u['id'] === (int)$_SESSION['user_id'];
  ?>
  <div class="user-card" data-search="<?= strtolower(e($u['username']) . ' ' . e($u['email'])) ?>">

    <!-- User header -->
    <div class="user-header">
      <div class="user-avatar"><?= strtoupper(substr($u['username'], 0, 1)) ?></div>
      <div class="user-meta">
        <div class="user-name">
          <?= e($u['username']) ?>
          <?php if ($isSelf): ?>
            <span style="font-size:.7rem;color:var(--accent);margin-left:.4rem">(You)</span>
          <?php endif; ?>
        </div>
        <div class="user-email"><?= e($u['email']) ?></div>
      </div>
      <div style="display:flex;gap:.4rem;align-items:center;flex-wrap:wrap">
        <?= userStatusBadge($u) ?>
        <span class="badge <?= $u['role']==='admin'?'badge-amber':'badge-blue' ?>">
          <?= e($u['role']) ?>
        </span>
        <?php if ($pwExpired): ?>
          <span class="badge badge-red">PW Expired</span>
        <?php endif; ?>
      </div>
    </div>

    <!-- User details -->
    <div class="user-body">
      <div class="user-field">
        <div class="user-field-label">User ID</div>
        <div style="font-family:var(--font-mono)">#<?= $u['id'] ?></div>
      </div>
      <div class="user-field">
        <div class="user-field-label">Registered</div>
        <div><?= date('d M Y', strtotime($u['created_at'])) ?></div>
      </div>
      <div class="user-field">
        <div class="user-field-label">Last Login</div>
        <div><?= $u['last_login'] ? date('d M Y H:i', strtotime($u['last_login'])) : '—' ?></div>
      </div>
      <div class="user-field">
        <div class="user-field-label">Password Changed</div>
        <div style="color:<?= $pwExpired?'var(--danger)':'inherit' ?>">
          <?= date('d M Y', strtotime($u['password_changed_at'])) ?>
          <?php if ($pwExpired): ?><br><small style="color:var(--danger)">Expired</small><?php endif; ?>
        </div>
      </div>
      <div class="user-field">
        <div class="user-field-label">Failed Attempts</div>
        <div style="color:<?= $u['failed_attempts']>0?'var(--warning)':'inherit' ?>">
          <?= (int)$u['failed_attempts'] ?> / <?= MAX_FAILED_ATTEMPTS ?>
        </div>
      </div>
      <div class="user-field">
        <div class="user-field-label">PW History Count</div>
        <div><?= (int)$u['pw_history_count'] ?> saved</div>
      </div>
      <?php if ($isLocked): ?>
      <div class="user-field">
        <div class="user-field-label">Locked Until</div>
        <div style="color:var(--warning)"><?= date('H:i d M', strtotime($u['locked_until'])) ?></div>
      </div>
      <?php endif; ?>
    </div>

    <!-- Actions -->
    <?php if (!$isSelf): ?>
    <div class="user-actions">

      <!-- Enable / Disable -->
      <form method="POST" style="display:inline">
        <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
        <input type="hidden" name="user_id"    value="<?= $u['id'] ?>">
        <?php if ($u['is_active']): ?>
          <button name="action" value="disable"
                  class="btn btn-sm btn-disable"
                  title="Disable this account">
            ⛔ Disable
          </button>
        <?php else: ?>
          <button name="action" value="enable"
                  class="btn btn-sm btn-enable"
                  title="Enable this account">
            ✅ Enable
          </button>
        <?php endif; ?>
      </form>

      <!-- Unlock (only if locked) -->
      <?php if ($isLocked): ?>
      <form method="POST" style="display:inline">
        <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
        <input type="hidden" name="user_id"    value="<?= $u['id'] ?>">
        <button name="action" value="unlock"
                class="btn btn-sm btn-unlock">
          🔓 Unlock
        </button>
      </form>
      <?php endif; ?>

      <!-- Force password reset -->
      <form method="POST" style="display:inline">
        <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
        <input type="hidden" name="user_id"    value="<?= $u['id'] ?>">
        <button name="action" value="reset_password"
                class="btn btn-sm btn-reset"
                title="Force user to change password on next login">
          🔑 Force PW Reset
        </button>
      </form>

      <!-- Change Role -->
      <form method="POST" style="display:inline-flex;gap:.3rem;align-items:center">
        <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
        <input type="hidden" name="user_id"    value="<?= $u['id'] ?>">
        <select name="role"
                style="background:var(--bg-input);border:1px solid var(--border);
                       color:var(--text);border-radius:4px;font-size:.78rem;
                       padding:.35rem .5rem;font-family:var(--font-mono)">
          <option value="user"  <?= $u['role']==='user'  ?'selected':'' ?>>user</option>
          <option value="admin" <?= $u['role']==='admin' ?'selected':'' ?>>admin</option>
        </select>
        <button name="action" value="set_role"
                class="btn btn-sm btn-ghost">
          Set Role
        </button>
      </form>

      <!-- Delete (with confirmation) -->
      <span style="flex:1"></span>
      <form method="POST" style="display:inline"
            onsubmit="return confirm('DELETE user \'<?= e($u['username']) ?>\'?\n\nThis is permanent and cannot be undone.\n\nAll their data, password history, and sessions will be removed.')">
        <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
        <input type="hidden" name="user_id"    value="<?= $u['id'] ?>">
        <button name="action" value="delete"
                class="btn btn-sm btn-delete"
                title="Permanently delete this user">
          🗑 Delete User
        </button>
      </form>

    </div>
    <?php else: ?>
    <div class="user-actions" style="color:var(--text-muted);font-size:.78rem">
      Your own account — actions disabled for security.
    </div>
    <?php endif; ?>

  </div>
  <?php endforeach; ?>
  </div>

  <?php endif; ?>


  <?php elseif ($tab === 'logs'): ?>
  <!-- ════════════════════════════════════════════════════
       TAB: AUDIT LOG
  ════════════════════════════════════════════════════ -->

  <div style="margin-bottom:1rem">
    <input type="text" class="search-box" id="log-search"
           placeholder="🔍 Filter by event, user or IP…">
  </div>

  <div class="table-wrap">
    <div class="table-header">
      <span>Audit Log</span>
      <span style="font-size:.75rem;color:var(--text-muted)">
        Page <?= $logPage ?> of <?= $totalLogPages ?> · <?= $totalLogs ?> total events
      </span>
    </div>
    <?php if (empty($logs)): ?>
      <div class="empty-state">No audit events yet.</div>
    <?php else: ?>
    <table class="log-table">
      <thead>
        <tr>
          <th>Time</th>
          <th>User</th>
          <th>Event</th>
          <th>Detail</th>
          <th>IP Address</th>
        </tr>
      </thead>
      <tbody id="log-tbody">
        <?php foreach ($logs as $log): ?>
        <?php
          $evClass = 'badge-amber';
          if (str_contains($log['event'], 'FAIL') || str_contains($log['event'], 'LOCK') || str_contains($log['event'], 'DELETE')) {
            $evClass = 'badge-red';
          } elseif (str_contains($log['event'], 'SUCCESS') || str_contains($log['event'], 'REGISTER') || str_contains($log['event'], 'ENABLE')) {
            $evClass = 'badge-green';
          } elseif (str_contains($log['event'], 'ADMIN')) {
            $evClass = 'badge-blue';
          }
        ?>
        <tr data-search="<?= strtolower(e($log['event']) . ' ' . e($log['username'] ?? '') . ' ' . e($log['ip_address'] ?? '')) ?>">
          <td style="white-space:nowrap;color:var(--text-muted)">
            <?= e(date('d M Y', strtotime($log['created_at']))) ?><br>
            <span style="font-family:var(--font-mono);font-size:.72rem">
              <?= e(date('H:i:s', strtotime($log['created_at']))) ?>
            </span>
          </td>
          <td style="font-family:var(--font-mono);font-size:.8rem">
            <?= $log['username'] ? e($log['username']) : '<span style="color:var(--text-muted)">—</span>' ?>
          </td>
          <td><span class="badge <?= $evClass ?>"><?= e($log['event']) ?></span></td>
          <td style="color:var(--text-muted);max-width:300px;word-break:break-word">
            <?= e($log['detail'] ?? '') ?>
          </td>
          <td style="font-family:var(--font-mono);font-size:.75rem;color:var(--text-muted)">
            <?= e($log['ip_address'] ?? '—') ?>
          </td>
        </tr>
        <?php endforeach; ?>
      </tbody>
    </table>
    <?php endif; ?>
  </div>

  <!-- Pagination -->
  <?php if ($totalLogPages > 1): ?>
  <div class="pagination">
    <?php for ($i = 1; $i <= $totalLogPages; $i++): ?>
      <a href="?tab=logs&logpage=<?= $i ?>"
         class="page-btn <?= $i===$logPage?'active':'' ?>">
        <?= $i ?>
      </a>
    <?php endfor; ?>
  </div>
  <?php endif; ?>

  <?php endif; ?>

</div><!-- .admin-wrap -->

<script src="<?= BASE_URL ?>/js/app.js"></script>
<script>
// ── Live search for users ────────────────────────────────
var userSearch = document.getElementById('user-search');
if (userSearch) {
  userSearch.addEventListener('input', function () {
    var q = this.value.toLowerCase().trim();
    document.querySelectorAll('#users-list .user-card').forEach(function (card) {
      var text = card.getAttribute('data-search') || '';
      card.style.display = (!q || text.includes(q)) ? '' : 'none';
    });
  });
}

// ── Live filter for audit log ────────────────────────────
var logSearch = document.getElementById('log-search');
if (logSearch) {
  logSearch.addEventListener('input', function () {
    var q = this.value.toLowerCase().trim();
    document.querySelectorAll('#log-tbody tr').forEach(function (row) {
      var text = row.getAttribute('data-search') || '';
      row.style.display = (!q || text.includes(q)) ? '' : 'none';
    });
  });
}
</script>
</body>
</html>