import type { Revoked } from './types.js';

function count(n: number, one: string, many = one + 's'): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** Joins "a", "b" and "c" as a list in a sentence. */
function list(parts: string[]): string {
  if (parts.length < 2) return parts.join('');
  return parts.slice(0, -1).join(', ') + ' and ' + parts[parts.length - 1];
}

/**
 * Says what taking an account back ended and, more to the point for whoever
 * did it, what is still in place and should be looked through. `own` is how
 * many of the ended sessions were the asker's own and have been replaced
 * (one, after a password change): the rest are then the "other" sessions.
 */
export function describeRevoked(r: Revoked, own = 0): string {
  const ended: string[] = [];
  const sessions = r.sessions - own;
  if (sessions > 0) ended.push(count(sessions, own ? 'other session' : 'session'));
  if (r.tokens > 0) ended.push(count(r.tokens, 'API token'));
  if (r.invites > 0) ended.push(count(r.invites, 'invite'));
  if (r.oidc_identities > 0) ended.push(count(r.oidc_identities, 'single sign-on account'));
  if (r.totp) ended.push('the authenticator app');
  if (r.keys > 0) ended.push(count(r.keys, 'security key'));
  if (r.shares > 0) ended.push(count(r.shares, 'share link'));
  if (r.webhooks > 0) ended.push(count(r.webhooks, 'webhook'));
  const left: string[] = [];
  if (r.oidc_identities_left > 0) {
    left.push(count(r.oidc_identities_left, 'single sign-on account'));
  }
  if (r.shares_left > 0) left.push(count(r.shares_left, 'share link'));
  if (r.webhooks_left > 0) left.push(count(r.webhooks_left, 'webhook'));
  const out: string[] = [];
  if (ended.length) out.push(`Ended: ${list(ended)}.`);
  if (left.length) out.push(`Still in place: ${list(left)}.`);
  if (r.no_login) out.push('The account has no password and no single sign-on account left.');
  return out.join(' ');
}
