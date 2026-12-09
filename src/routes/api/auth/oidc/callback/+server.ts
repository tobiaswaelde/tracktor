import { redirect } from '@sveltejs/kit';
import type { RequestHandler } from './$types';
import { env } from '#lib/config/env.server';
import { handleCallback } from '#server/services/oidcService';
import { sessionCookieOptions } from '#server/utils/session-cookie';

export const GET: RequestHandler = async (event) => {
  const loginPath = `${env.BASE_URL}/login`;
  if (!env.OIDC_ENABLED || env.DISABLE_AUTH) {
    throw redirect(307, loginPath);
  }

  const stored = event.cookies.get('oidc_state');
  if (!stored) {
    throw redirect(307, loginPath);
  }

  let state: string;
  let nonce: string;
  let codeVerifier: string;

  try {
    const parsed = JSON.parse(stored);
    state = parsed.state;
    nonce = parsed.nonce;
    codeVerifier = parsed.codeVerifier;
  } catch {
    throw redirect(307, loginPath);
  }

  event.cookies.delete('oidc_state', {
    path: '/'
  });

  const result = await handleCallback(event.url.href, state, nonce, codeVerifier).catch((err) => {
    console.error('OIDC callback error:', err);
    throw redirect(307, loginPath);
  });

  event.cookies.set('session', result.sessionToken, sessionCookieOptions(event.url, env.HTTP_MODE));
  throw redirect(302, `${env.BASE_URL}/dashboard`);
};
