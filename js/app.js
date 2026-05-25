/**
 * app.js  – Business School of Nepal
 * Password strength, live validation, show/hide, username check
 */

const $ = (sel, ctx = document) => ctx.querySelector(sel);
const $$ = (sel, ctx = document) => [...ctx.querySelectorAll(sel)];

document.addEventListener('DOMContentLoaded', () => {
  $$('.toggle-pw').forEach(btn => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.dataset.target);
      if (!target) return;
      const isText = target.type === 'text';
      target.type = isText ? 'password' : 'text';
      btn.textContent = isText ? '👁' : '🙈';
    });
  });

  initPasswordStrength();
  initMfaInputs();
  initFormValidation();

  // ── Only run username check on the REGISTER page ──────────
  // Check if register-form exists — if yes, we are on register page
  if (document.getElementById('register-form')) {
    initUsernameCheck();
  }
});

/* ── Password Strength Metre ────────────────────────────── */
function initPasswordStrength() {
  const pwField  = document.getElementById('password');
  const wrap     = document.getElementById('strength-wrap');
  const bar      = document.getElementById('strength-bar');
  const label    = document.getElementById('strength-label');
  const scoreEl  = document.getElementById('strength-score');
  const feedback = document.getElementById('strength-feedback');

  if (!pwField || !wrap) return;

  pwField.addEventListener('input', () => {
    const val = pwField.value;
    if (!val) { wrap.style.display = 'none'; return; }
    wrap.style.display = 'block';
    const result = analysePasswordStrength(val);
    renderStrength(result, bar, label, scoreEl, feedback);
    updateRequirements(val);
  });
}

function analysePasswordStrength(pw) {
  let score     = 0;
  const len     = pw.length;
  const lower   = /[a-z]/.test(pw);
  const upper   = /[A-Z]/.test(pw);
  const digit   = /\d/.test(pw);
  const special = /[\W_]/.test(pw);
  const feedback = [];

  if (len >= 8)  score += 10;
  if (len >= 10) score += 10;
  if (len >= 12) score += 10;
  if (len >= 16) score += 10;
  if (len < 8)   feedback.push('Use at least 8 characters.');
  else if (len < 12) feedback.push('Consider 12+ characters for stronger security.');

  if (lower)   score += 10; else feedback.push('Add lowercase letters (a-z).');
  if (upper)   score += 15; else feedback.push('Add uppercase letters (A-Z).');
  if (digit)   score += 15; else feedback.push('Add at least one number (0-9).');
  if (special) score += 20; else feedback.push('Add special characters (!@#$%…).');

  const classes = [lower, upper, digit, special].filter(Boolean).length;
  if (classes === 4) score += 10;

  if (/(.)\1{2,}/.test(pw) || /^(password|pass|qwerty|letmein|123456|abc123)/i.test(pw)) {
    score -= 15;
    feedback.push('Avoid predictable patterns / dictionary words.');
  }

  score = Math.max(0, Math.min(100, score));

  let strength, cls;
  if (score >= 80)      { strength = 'Very Strong'; cls = 's-very-strong'; }
  else if (score >= 60) { strength = 'Strong';      cls = 's-strong'; }
  else if (score >= 40) { strength = 'Fair';        cls = 's-fair'; }
  else if (score >= 20) { strength = 'Weak';        cls = 's-weak'; }
  else                  { strength = 'Very Weak';   cls = 's-very-weak'; }

  const passed = len >= 8 && lower && upper && digit && special;
  return { score, strength, cls, feedback, passed };
}

const STRENGTH_BADGE_CLS = {
  'Very Weak'  : 'score-vw',
  'Weak'       : 'score-w',
  'Fair'       : 'score-f',
  'Strong'     : 'score-s',
  'Very Strong': 'score-vs'
};

function renderStrength(result, bar, label, scoreEl, feedback) {
  bar.style.width = result.score + '%';
  bar.className   = 'strength-bar-fill ' + result.cls;
  if (label)   label.textContent = result.strength;
  if (scoreEl) {
    scoreEl.textContent = result.score + '/100';
    scoreEl.className   = 'score-badge ' + (STRENGTH_BADGE_CLS[result.strength] || '');
  }
  if (feedback) {
    if (result.feedback.length === 0) {
      feedback.innerHTML   = '<li>✓ Excellent password!</li>';
      feedback.style.color = 'var(--success)';
    } else {
      feedback.style.color = '';
      feedback.innerHTML   = result.feedback.map(f => `<li>${f}</li>`).join('');
    }
  }
}

/* ── Live requirement checklist ─────────────────────────── */
function updateRequirements(pw) {
  const checks = {
    'req-len'    : pw.length >= 8,
    'req-upper'  : /[A-Z]/.test(pw),
    'req-lower'  : /[a-z]/.test(pw),
    'req-digit'  : /\d/.test(pw),
    'req-special': /[\W_]/.test(pw),
  };
  for (const [id, ok] of Object.entries(checks)) {
    const el = document.getElementById(id);
    if (!el) continue;
    el.classList.toggle('ok',   ok);
    el.classList.toggle('fail', !ok);
    const icon = el.querySelector('.req-icon');
    if (icon) icon.textContent = ok ? '✓' : '✗';
  }
}

/* ── MFA 6-digit input: auto-advance ────────────────────── */
function initMfaInputs() {
  const inputs = $$('.mfa-input');
  if (!inputs.length) return;
  inputs.forEach((input, i) => {
    input.addEventListener('input', () => {
      input.value = input.value.replace(/\D/g, '').slice(-1);
      if (input.value && inputs[i + 1]) inputs[i + 1].focus();
      syncMfaHidden();
    });
    input.addEventListener('keydown', e => {
      if (e.key === 'Backspace' && !input.value && inputs[i - 1]) inputs[i - 1].focus();
    });
  });
}

function syncMfaHidden() {
  const inputs = $$('.mfa-input');
  const hidden = document.getElementById('mfa_code');
  if (hidden) hidden.value = inputs.map(i => i.value).join('');
}

/* ── Register form: real-time confirm match ─────────────── */
function initFormValidation() {
  const form = document.getElementById('register-form');
  if (!form) return;
  const pw  = form.querySelector('[name="password"]');
  const pw2 = form.querySelector('[name="password_confirm"]');
  if (pw && pw2) {
    pw2.addEventListener('input', () => {
      if (pw2.value && pw2.value !== pw.value) {
        showError(pw2, 'Passwords do not match.');
      } else {
        clearError(pw2);
      }
    });
  }
}

/* ── Username availability check (REGISTER page only) ───── */
function initUsernameCheck() {
  const uname = document.getElementById('username');
  if (!uname) return;

  let debounce;
  uname.addEventListener('input', () => {
    clearTimeout(debounce);
    debounce = setTimeout(async () => {
      const val = uname.value.trim();
      if (val.length < 3) return;
      try {
        const res  = await fetch(`api/check_username.php?username=${encodeURIComponent(val)}`);
        const data = await res.json();
        if (data.available) {
          uname.classList.remove('error');
          uname.classList.add('success');
          clearError(uname);
        } else {
          uname.classList.add('error');
          uname.classList.remove('success');
          showError(uname, 'That username is already taken.');
        }
      } catch (_) { /* network error – ignore */ }
    }, 400);
  });
}

/* ── Shared error helpers ───────────────────────────────── */
function showError(input, message) {
  input.classList.add('error');
  const group = input.closest('.form-group') || input.parentElement;
  let errEl   = group.querySelector('.field-error');
  if (!errEl) {
    errEl = document.createElement('p');
    errEl.className = 'field-error';
    input.parentElement.appendChild(errEl);
  }
  errEl.textContent = message;
  errEl.classList.add('visible');
}

function clearError(input) {
  input.classList.remove('error');
  const group = input.closest('.form-group') || input.parentElement;
  const errEl = group.querySelector('.field-error');
  if (errEl) errEl.classList.remove('visible');
}