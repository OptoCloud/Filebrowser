import { describe, expect, it } from 'vitest';
import { describeRevoked } from './recovery.js';
import type { Revoked } from './types.js';

const none: Revoked = {
  sessions: 0,
  tokens: 0,
  invites: 0,
  oidc_identities: 0,
  totp: false,
  keys: 0,
  shares: 0,
  webhooks: 0,
  oidc_identities_left: 0,
  shares_left: 0,
  webhooks_left: 0,
  no_login: false,
};

describe('describeRevoked', () => {
  it('says nothing when nothing was there', () => {
    expect(describeRevoked(none)).toBe('');
  });

  it('lists what ended and what is left', () => {
    expect(
      describeRevoked(
        { ...none, sessions: 3, tokens: 1, oidc_identities_left: 2, shares_left: 1 },
        1
      )
    ).toBe(
      'Ended: 2 other sessions and 1 API token. Still in place: 2 single sign-on accounts and 1 share link.'
    );
  });

  it('tells the links that went with the API tokens from those left', () => {
    expect(describeRevoked({ ...none, sessions: 1, tokens: 1, shares: 2, shares_left: 1 }, 1)).toBe(
      'Ended: 1 API token and 2 share links. Still in place: 1 share link.'
    );
  });

  it('leaves out the session that was replaced', () => {
    expect(describeRevoked({ ...none, sessions: 2 })).toBe('Ended: 2 sessions.');
    expect(describeRevoked({ ...none, sessions: 2 }, 1)).toBe('Ended: 1 other session.');
    expect(describeRevoked({ ...none, sessions: 1 }, 1)).toBe('');
  });

  it('names second factors and an account nobody can log in to', () => {
    expect(
      describeRevoked({ ...none, totp: true, keys: 2, oidc_identities: 1, no_login: true })
    ).toBe(
      'Ended: 1 single sign-on account, the authenticator app and 2 security keys. ' +
        'The account has no password and no single sign-on account left.'
    );
  });
});
