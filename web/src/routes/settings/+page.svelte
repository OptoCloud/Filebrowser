<script lang="ts">
  import { goto, invalidate, invalidateAll } from '$app/navigation';
  import { page } from '$app/state';
  import { resolve } from '$app/paths';
  import { del, errorMessage, post } from '#lib/api.js';
  import { formatDate, formatSize } from '#lib/format.js';
  import { describeRevoked } from '#lib/recovery.js';
  import type { Revoked, Session } from '#lib/types.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import TokensCard from '#lib/components/TokensCard.svelte';
  import WebhooksCard from '#lib/components/WebhooksCard.svelte';

  let { data } = $props();

  const me = $derived(page.data.me);
  const notices: Record<string, string> = {
    oidc_already_linked: 'That single sign-on account is already linked to another user.',
    reauth_required:
      'For your security, log out and log in again to link a single sign-on account.',
  };
  let notice = $state(
    page.url.searchParams.get('linked')
      ? 'Account linked.'
      : page.url.searchParams.get('totp')
        ? 'Authenticator app enabled.'
        : page.url.searchParams.get('key')
          ? 'Security key added.'
          : ''
  );
  // Disabling the authenticator app must leave a second factor on accounts that require one.
  const canDisableTOTP = $derived(
    !!me && me.totp_enabled && (!me.totp_required || me.webauthn_count > 0)
  );
  let pageErr = $state(notices[page.url.searchParams.get('error') ?? ''] ?? '');

  // Password
  let current = $state('');
  let pwCode = $state('');
  let pw1 = $state('');
  let pw2 = $state('');
  let pwMsg = $state('');
  let pwErr = $state('');
  // Unlinking the single sign-on accounts with the password change (or with
  // "log out everywhere") is for when someone else may have had the account.
  let pwUnlink = $state(false);
  // A new password revokes the API tokens. The tokens card loads its own
  // list, which no reload of the page data reaches: it is made anew.
  let tokensEpoch = $state(0);

  // Linking starts with a request of ours, which answers with the provider's
  // sign-in page to go to.
  async function linkProvider(provider: string) {
    pageErr = '';
    try {
      const r = await post<{ url: string }>('/api/me/oidc/link', { provider });
      location.assign(r.url);
    } catch (x) {
      pageErr = errorMessage(x);
    }
  }

  async function setBinding(enabled: boolean) {
    revokeErr = '';
    try {
      await post('/api/me/session-binding', { enabled });
    } catch (x) {
      revokeErr = errorMessage(x);
    }
    await invalidate('app:me');
  }

  async function changePassword(e: Event) {
    e.preventDefault();
    pwErr = pwMsg = '';
    if (pw1 !== pw2) {
      pwErr = 'Passwords do not match.';
      return;
    }
    try {
      const r = await post<{ revoked: Revoked }>('/api/me/password', {
        current,
        code: pwCode.replace(/\s/g, ''),
        new: pw1,
        unlink_oidc: pwUnlink,
      });
      current = pwCode = pw1 = pw2 = '';
      pwUnlink = false;
      // This session was replaced, not ended.
      pwMsg = `Password changed. ${describeRevoked(r.revoked, 1)}`.trim();
      tokensEpoch++;
      // Reloads the account and the session list.
      await invalidateAll();
    } catch (x) {
      pwErr = errorMessage(x);
    }
  }

  // 2FA disable
  let disableOpen = $state(false);
  let dPassword = $state('');
  let dCode = $state('');
  let dErr = $state('');

  async function disableTOTP(e: Event) {
    e.preventDefault();
    dErr = '';
    try {
      await post('/api/auth/totp/disable', { password: dPassword, code: dCode.replace(/\s/g, '') });
      disableOpen = false;
      dPassword = dCode = '';
      notice = 'Authenticator app disabled.';
      await invalidateAll();
    } catch (x) {
      dErr = errorMessage(x);
    }
  }

  // Sessions (loaded by +page.ts)
  const sessions = $derived(data.sessions);
  let revokeErr = $state('');
  const sessErr = $derived(revokeErr || data.sessionsError);

  async function revoke(s: Session) {
    revokeErr = '';
    try {
      await del('/api/me/sessions/' + s.id);
      if (s.current) {
        await goto(resolve('/login'), { invalidateAll: true });
        return;
      }
    } catch (x) {
      revokeErr = errorMessage(x);
    }
    void invalidate('app:sessions');
  }

  // "Log out everywhere" ends more than the sessions (see the dialog).
  let logoutOpen = $state(false);
  let logoutUnlink = $state(false);

  async function logoutEverywhere() {
    logoutOpen = false;
    revokeErr = '';
    try {
      await post('/api/auth/logout-all', { unlink_oidc: logoutUnlink });
    } catch (x) {
      revokeErr = errorMessage(x);
      return;
    }
    await goto(resolve('/login'), { invalidateAll: true });
  }

  async function unlink(issuer: string, subject: string) {
    pageErr = '';
    try {
      await post('/api/me/oidc/unlink', { issuer, subject });
      notice = 'Account unlinked.';
      await invalidateAll();
    } catch (x) {
      pageErr = errorMessage(x);
    }
  }

  function shortUA(ua: string): string {
    const m = ua.match(/(Firefox|Edg|Chrome|Safari|curl|VLC)\/[\d.]+/);
    const os = ua.match(/(Windows|Android|iPhone|iPad|Mac OS X|Linux)/);
    return [m?.[0].replace('Edg', 'Edge'), os?.[0]].filter(Boolean).join(' on ') || ua.slice(0, 60);
  }
</script>

<svelte:head><title>Settings</title></svelte:head>

{#if me}
  <div class="page narrow">
    <h1>Settings</h1>
    {#if notice}<div class="notice">{notice}</div>{/if}
    {#if pageErr}<div class="error" role="alert">{pageErr}</div>{/if}
    {#if me.must_change_password}
      <div class="notice" role="status">
        Your password was set by an administrator. Choose a new one to continue.
      </div>
    {/if}

    <div class="card">
      <h2 class="first">Account</h2>
      <p>
        <strong>{me.user.username}</strong> <span class="badge">{me.user.role}</span>
        {#if me.user.quota_bytes > 0}
          <span class="muted small">
            · {formatSize(me.usage_bytes ?? 0)} of {formatSize(me.user.quota_bytes)} used
          </span>
        {/if}
      </p>
      {#if me.grants?.length}
        <p class="small muted">
          Access:
          {#each me.grants as g, i (g.path)}{i ? ', ' : ''}/{g.path} ({g.permission}){/each}
        </p>
      {/if}
    </div>

    <div class="card">
      <h2 class="first">{me.has_password ? 'Change password' : 'Set a password'}</h2>
      <form onsubmit={changePassword}>
        {#if me.has_password}
          <label class="field">
            Current password<input
              type="password"
              bind:value={current}
              autocomplete="current-password"
              required
            />
          </label>
          {#if me.totp_enabled}
            <label class="field">
              Authenticator code (needed unless you logged in within the last 15 minutes)<input
                bind:value={pwCode}
                inputmode="numeric"
                autocomplete="one-time-code"
                maxlength="8"
              />
            </label>
          {/if}
        {:else if me.totp_enabled}
          <label class="field">
            Authenticator code<input
              bind:value={pwCode}
              inputmode="numeric"
              autocomplete="one-time-code"
              maxlength="6"
              required
            />
          </label>
        {:else}
          <p class="muted">
            For security, setting a first password requires a recent login. If this fails, log out
            and in again.
          </p>
        {/if}
        <label class="field">
          New password (at least 10 characters)<input
            type="password"
            bind:value={pw1}
            autocomplete="new-password"
            required
            minlength="10"
          />
        </label>
        <label class="field">
          Repeat new password<input
            type="password"
            bind:value={pw2}
            autocomplete="new-password"
            required
            minlength="10"
          />
        </label>
        {#if me.oidc?.length}
          <label class="inline small">
            <input type="checkbox" bind:checked={pwUnlink} />
            Also unlink my single sign-on accounts ({me.oidc.length}). Do this if someone else may
            have had access to your account.
          </label>
        {/if}
        <p class="small muted">
          A new password logs out your other sessions and revokes your API tokens, with the share
          links made with them{me.user.role === 'admin'
            ? ', and the invites you created that nobody has used yet'
            : ''}.
        </p>
        {#if pwErr}<div class="error" role="alert">{pwErr}</div>{/if}
        {#if pwMsg}<div class="notice">{pwMsg}</div>{/if}
        <button class="primary">Save password</button>
      </form>
    </div>

    <div class="card">
      <h2 class="first">Two-factor authentication</h2>
      {#if me.mfa_enabled}
        <p><span class="badge ok">enabled</span></p>
        <p class="small">
          Authenticator app: {me.totp_enabled ? 'on' : 'off'} · Security keys and passkeys: {me.webauthn_count ||
            'none'}
        </p>
        {#if me.totp_required}
          <p class="small muted">
            Required for your account. Keep more than one second factor (for example a spare
            security key) in case you lose one; an administrator can reset two-factor otherwise.
          </p>
        {/if}
        <div class="row">
          <a class="btn" href={resolve('/settings/2fa')}>Manage</a>
          {#if canDisableTOTP}
            <button class="danger" onclick={() => (disableOpen = true)}>
              Disable authenticator app
            </button>
          {/if}
        </div>
      {:else}
        <p><span class="badge bad">not enabled</span></p>
        <a class="btn primary" href={resolve('/settings/2fa')}>Set up</a>
      {/if}
    </div>

    {#if me.providers.length || me.oidc?.length}
      <div class="card">
        <h2 class="first">Single sign-on</h2>
        {#if me.oidc?.length}
          <ul class="plain">
            {#each me.oidc as id (id.issuer + id.subject)}
              <li class="row">
                <span class="small">
                  <strong>{id.issuer}</strong><br /><span class="muted mono">{id.subject}</span>
                </span>
                <span class="spacer"></span>
                <button class="small danger" onclick={() => unlink(id.issuer, id.subject)}>
                  Unlink
                </button>
              </li>
            {/each}
          </ul>
        {:else}
          <p class="muted small">No linked accounts.</p>
        {/if}
        <div class="row">
          {#each me.providers as p (p.id)}
            <button class="small" onclick={() => linkProvider(p.id)}>Link {p.name}</button>
          {/each}
        </div>
      </div>
    {/if}

    {#if !me.restricted && !me.must_change_password}
      {#key tokensEpoch}<TokensCard />{/key}
      <WebhooksCard admin={me.user.role === 'admin'} />
    {/if}

    <div class="card">
      <div class="row">
        <h2 class="first">Sessions</h2>
        <span class="spacer"></span>
        <button class="small danger" onclick={() => ((logoutUnlink = false), (logoutOpen = true))}>
          Log out everywhere
        </button>
      </div>
      {#if sessErr}<div class="error" role="alert">{sessErr}</div>{/if}
      {#if !me.session_binding_off}
        <label class="inline small">
          <input
            type="checkbox"
            checked={me.session_binding}
            onchange={(e) => setBinding(e.currentTarget.checked)}
          />
          End a session that is used from another browser or network than it was started from. Turn this
          off if you are logged out when your phone changes networks.
        </label>
      {/if}
      <ul class="plain">
        {#each sessions as s (s.id)}
          <li class="row">
            <span class="small">
              <strong>{shortUA(s.user_agent)}</strong>
              {#if s.current}<span class="badge accent">this device</span>{/if}
              <br /><span class="muted">
                {s.ip} · {s.auth_method}{s.mfa ? ' + 2FA' : ''} · last seen {formatDate(
                  s.last_seen_at
                )}
              </span>
            </span>
            <span class="spacer"></span>
            <button class="small" onclick={() => revoke(s)}>
              {s.current ? 'Log out' : 'Revoke'}
            </button>
          </li>
        {/each}
      </ul>
    </div>
  </div>
{/if}

{#if logoutOpen && me}
  <ConfirmDialog
    title="Log out everywhere?"
    confirmLabel="Log out everywhere"
    onconfirm={logoutEverywhere}
    onclose={() => (logoutOpen = false)}
  >
    <p>
      This ends every session of your account, this one included, and revokes your API tokens, with
      the share links made with them{me.user.role === 'admin'
        ? ', and the invites you created that nobody has used yet'
        : ''}. If someone else may have had access to your account, change your password as well.
    </p>
    {#if me.has_password && me.oidc?.length}
      <label class="inline small">
        <input type="checkbox" bind:checked={logoutUnlink} />
        Also unlink my single sign-on accounts ({me.oidc.length}); you then log in with your
        password.
      </label>
    {/if}
  </ConfirmDialog>
{/if}

{#if disableOpen && me}
  <Modal title="Disable authenticator app" onclose={() => (disableOpen = false)}>
    <form id="disable-form" onsubmit={disableTOTP}>
      {#if me.has_password}
        <label class="field">
          Password<input
            type="password"
            bind:value={dPassword}
            autocomplete="current-password"
            required
          />
        </label>
      {/if}
      <label class="field">
        Current code<input
          bind:value={dCode}
          inputmode="numeric"
          autocomplete="one-time-code"
          required
        />
      </label>
      {#if dErr}<div class="error" role="alert">{dErr}</div>{/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (disableOpen = false)}>Cancel</button>
      <button class="danger solid" type="submit" form="disable-form">Disable</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .narrow {
    max-width: 720px;
  }
  h2.first {
    margin-top: 0;
  }
  ul.plain {
    list-style: none;
    padding: 0;
    margin: 0 0 0.75rem;
  }
  ul.plain li {
    padding: 0.5rem 0;
    border-bottom: 1px solid var(--border);
    flex-wrap: nowrap;
  }
  ul.plain li:last-child {
    border-bottom: none;
  }
</style>
