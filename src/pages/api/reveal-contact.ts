import type { APIRoute } from 'astro';

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

import {
    checkPersistentRateLimit,
    consumeAltchaChallenge,
} from '../../lib/contactSecurity';

export const prerender = false;

const COOKIE_NAME = 'contact_reveal';

const SESSION_SECONDS = 600;

interface RevealRequest {
    kind?: unknown;
    altcha?: unknown;
}

const jsonResponse = (
    data: object,
    status = 200,
    headers: Record<string, string> = {},
): Response => {
    return Response.json(data, {
        status,
        headers: {
            'Cache-Control': 'no-store',
            ...headers,
        },
    });
};

const requiredEnv = (name: string): string => {
    const value = process.env[name];

    if (!value) {
        throw new Error(`Variabile mancante: ${name}`);
    }

    return value;
};

/*
 * Firma HMAC della sessione.
 */

const sign = (value: string): string => {
    return createHmac('sha256', requiredEnv('CONTACT_REVEAL_SECRET'))
        .update(value)
        .digest('base64url');
};

/*
 * Genera un'autorizzazione temporanea.
 */

const createSession = (): string => {
    const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;

    const nonce = randomBytes(16).toString('hex');

    const data = `${expires}.${nonce}`;

    return `${data}.${sign(data)}`;
};

/*
 * Verifica firma e scadenza.
 */

const verifySession = (token?: string): boolean => {
    if (!token) {
        return false;
    }

    const parts = token.split('.');

    if (parts.length !== 3) {
        return false;
    }

    const [expiresText, nonce, signature] = parts;

    if (!/^\d+$/.test(expiresText) || !/^[a-f0-9]{32}$/.test(nonce)) {
        return false;
    }

    const expires = Number(expiresText);

    if (
        !Number.isSafeInteger(expires) ||
        expires <= Math.floor(Date.now() / 1000)
    ) {
        return false;
    }

    const expected = Buffer.from(sign(`${expiresText}.${nonce}`));

    const received = Buffer.from(signature);

    return (
        expected.length === received.length &&
        timingSafeEqual(expected, received)
    );
};

/*
 * Origine della richiesta.
 *
 * Gli header del proxy devono essere
 * normalizzati da SiteGround.
 */

const getOriginKey = (request: Request): string => {
    const forwarded = request.headers
        .get('x-forwarded-for')
        ?.split(',')[0]
        ?.trim();

    const realIp = request.headers.get('x-real-ip')?.trim();

    return forwarded || realIp || 'unknown';
};

/*
 * Endpoint protetto.
 */

export const POST: APIRoute = async ({ request, cookies }) => {
    try {
        /*
         * Accettiamo richieste dalla stessa origine.
         */

        const origin = request.headers.get('origin');

        const allowedOrigin = 'https://www.matteoleonardis.it';

        if (origin !== allowedOrigin) {
            return jsonResponse(
                {
                    success: false,
                    message: 'Origine della richiesta non autorizzata.',
                },
                403,
            );
        }

        const contentType = request.headers.get('content-type') ?? '';

        if (!contentType.toLowerCase().includes('application/json')) {
            return jsonResponse({ success: false }, 415);
        }

        const data: RevealRequest = await request.json();

        if (data.kind !== 'email' && data.kind !== 'pec') {
            return jsonResponse(
                {
                    success: false,
                    message: 'Richiesta non valida.',
                },
                400,
            );
        }

        /*
         * Verifica autorizzazione precedente.
         */

        let authorized = verifySession(cookies.get(COOKIE_NAME)?.value);

        let newSession = false;

        if (!authorized) {
            /*
             * Limite persistente MySQL.
             */
            const payload = typeof data.altcha === 'string' ? data.altcha : '';

            if (!payload) {
                return jsonResponse(
                    {
                        success: false,
                        message: 'Verifica antispam mancante.',
                    },
                    400,
                );
            }

            const limit = await checkPersistentRateLimit(getOriginKey(request));

            if (!limit.allowed) {
                return jsonResponse(
                    {
                        success: false,
                        message: 'Troppi tentativi. Riprova più tardi.',
                    },
                    429,
                    {
                        'Retry-After': String(limit.retryAfter),
                    },
                );
            }

            /*
             * Verifica ALTCHA.
             */

            const { verifySolution } = await import('altcha-lib/v1');

            const valid = await verifySolution(
                payload,
                requiredEnv('ALTCHA_HMAC_KEY'),
                true,
            );

            if (!valid) {
                return jsonResponse(
                    {
                        success: false,
                        message: 'Verifica antispam non valida.',
                    },
                    400,
                );
            }

            /*
             * Prova monouso.
             */

            const consumed = await consumeAltchaChallenge(payload);

            if (!consumed) {
                return jsonResponse(
                    {
                        success: false,
                        message: 'Verifica già utilizzata.',
                    },
                    400,
                );
            }

            authorized = true;
            newSession = true;
        }

        /*
         * Recupero indirizzo esclusivamente
         * dalle variabili server.
         */

        const email =
            data.kind === 'email'
                ? requiredEnv('CONTACT_PUBLIC_EMAIL')
                : requiredEnv('CONTACT_PEC_EMAIL');

        const response = jsonResponse({
            success: true,
            email,
        });

        /*
         * Una sola verifica consente di
         * visualizzare entrambi gli indirizzi.
         */

        if (newSession) {
            cookies.set(COOKIE_NAME, createSession(), {
                httpOnly: true,
                secure: true,
                sameSite: 'strict',
                path: '/',
                maxAge: SESSION_SECONDS,
            });

            /*
             * Trasferiamo il Set-Cookie
             * nella risposta effettiva.
             */
            const cookieHeader = cookies.headers();

            for (const [key, value] of cookieHeader) {
                if (key.toLowerCase() === 'set-cookie') {
                    response.headers.append(key, value);
                }
            }
        }

        return response;
    } catch (error) {
        console.error('Errore visualizzazione recapito:', error);

        return jsonResponse(
            {
                success: false,
                message: 'Impossibile mostrare il recapito. Riprova.',
            },
            500,
        );
    }
};
