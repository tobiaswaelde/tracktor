import { redirect } from '@sveltejs/kit';
import type { RequestHandler } from './$types';
import { env } from '#lib/config/env.server';
import { sessionCookieOptions } from '#server/utils/session-cookie';
import {
  generateState,
  generateNonce,
  getAuthorizationUrl,
  generateCodeVerifier
} from '#server/services/oidcService';

export const GET: RequestHandler = async (event) => {
  if (!env.OIDC_ENABLED || env.DISABLE_AUTH) {
    throw redirect(307, `${env.BASE_URL}/login`);
  }

  const state = generateState();
  const nonce = generateNonce();
  const codeVerifier = generateCodeVerifier();

  event.cookies.set('oidc_state', JSON.stringify({ state, nonce, codeVerifier }), {
    ...sessionCookieOptions(event.url, env.HTTP_MODE),
    maxAge: 60 * 10
  });

  const authUrl = await getAuthorizationUrl(state, nonce, codeVerifier);

  throw redirect(302, authUrl, { external: [new URL(authUrl).origin] });
};
