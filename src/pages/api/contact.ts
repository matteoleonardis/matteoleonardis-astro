import type { APIRoute } from 'astro';
import { verifySolution } from 'altcha-lib/v1';

export const prerender = false;

interface ContactData {
    name?: unknown;
    company?: unknown;
    email?: unknown;
    phone?: unknown;
    message?: unknown;

    /*
     * Protezioni antispam.
     */
    website?: unknown;
    altcha?: unknown;
}

interface RateLimitEntry {
    count: number;
    resetAt: number;
}

/*
 * Limite iniziale:
 *
 * 5 richieste ogni 10 minuti
 * per indirizzo di origine.
 *
 * La memoria viene azzerata quando il processo
 * Node viene riavviato. È comunque utile come
 * primo livello; in seguito potremo renderla
 * persistente se necessario.
 */

const RATE_LIMIT_MAX = 5;

const RATE_LIMIT_WINDOW = 10 * 60 * 1000;

const rateLimits = new Map<string, RateLimitEntry>();

const jsonResponse = (data: object, status = 200) => {
    return new Response(JSON.stringify(data), {
        status,
        headers: {
            'Content-Type': 'application/json; charset=utf-8',

            'Cache-Control': 'no-store',
        },
    });
};

const getString = (value: unknown): string => {
    return typeof value === 'string' ? value.trim() : '';
};

/*
 * Pulisce periodicamente le voci scadute,
 * evitando che la Map cresca indefinitamente.
 */

const cleanExpiredRateLimits = (now: number) => {
    for (const [key, entry] of rateLimits.entries()) {
        if (entry.resetAt <= now) {
            rateLimits.delete(key);
        }
    }
};

const checkRateLimit = (
    key: string,
): {
    allowed: boolean;
    retryAfter: number;
} => {
    const now = Date.now();

    cleanExpiredRateLimits(now);

    const current = rateLimits.get(key);

    if (!current || current.resetAt <= now) {
        rateLimits.set(key, {
            count: 1,
            resetAt: now + RATE_LIMIT_WINDOW,
        });

        return {
            allowed: true,
            retryAfter: 0,
        };
    }

    if (current.count >= RATE_LIMIT_MAX) {
        return {
            allowed: false,

            retryAfter: Math.ceil((current.resetAt - now) / 1000),
        };
    }

    current.count += 1;

    rateLimits.set(key, current);

    return {
        allowed: true,
        retryAfter: 0,
    };
};

export const POST: APIRoute = async ({ request, clientAddress }) => {
    let data: ContactData;

    /*
     * Accettiamo solo JSON.
     */

    const contentType = request.headers.get('content-type') ?? '';

    if (!contentType.toLowerCase().includes('application/json')) {
        return jsonResponse(
            {
                success: false,
                message: 'Formato della richiesta non valido.',
            },
            415,
        );
    }

    try {
        data = await request.json();
    } catch {
        return jsonResponse(
            {
                success: false,
                message: 'Richiesta non valida.',
            },
            400,
        );
    }

    /*
     * Honeypot.
     *
     * Se il campo website è valorizzato,
     * fingiamo una risposta positiva ma
     * non elaboriamo la richiesta.
     *
     * Non comunichiamo al bot che è stato
     * intercettato.
     */

    const website = getString(data.website);

    if (website !== '') {
        return jsonResponse({
            success: true,
            message: 'Il messaggio è stato ricevuto correttamente.',
        });
    }

    /*
     * Limite di frequenza.
     *
     * clientAddress è preferibile a fidarsi
     * direttamente di X-Forwarded-For.
     */

    const rateLimitKey = clientAddress || 'unknown';

    const rateLimit = checkRateLimit(rateLimitKey);

    if (!rateLimit.allowed) {
        return new Response(
            JSON.stringify({
                success: false,
                message:
                    'Hai effettuato troppi tentativi. Riprova tra qualche minuto.',
            }),
            {
                status: 429,

                headers: {
                    'Content-Type': 'application/json; charset=utf-8',

                    'Cache-Control': 'no-store',

                    'Retry-After': String(rateLimit.retryAfter),
                },
            },
        );
    }

    /*
     * Verifica ALTCHA.
     */

    const hmacKey = import.meta.env.ALTCHA_HMAC_KEY;

    if (!hmacKey) {
        console.error('ALTCHA_HMAC_KEY non configurata.');

        return jsonResponse(
            {
                success: false,
                message:
                    'La protezione antispam non è disponibile. Riprova più tardi.',
            },
            500,
        );
    }

    const altchaPayload = getString(data.altcha);

    if (!altchaPayload) {
        return jsonResponse(
            {
                success: false,
                message: 'Verifica antispam mancante.',
            },
            400,
        );
    }

    let altchaValid = false;

    try {
        altchaValid = await verifySolution(altchaPayload, hmacKey, true);
    } catch (error) {
        console.warn('Verifica ALTCHA fallita:', error);

        altchaValid = false;
    }

    if (!altchaValid) {
        return jsonResponse(
            {
                success: false,
                message:
                    'La verifica antispam non è valida o è scaduta. Riprova.',
            },
            400,
        );
    }

    if (!altchaValid) {
        return jsonResponse(
            {
                success: false,
                message:
                    'La verifica antispam non è valida o è scaduta. Riprova.',
            },
            400,
        );
    }

    /*
     * Dati del modulo.
     */

    const name = getString(data.name);

    const company = getString(data.company);

    const email = getString(data.email);

    const phone = getString(data.phone);

    const message = getString(data.message);

    /*
     * Validazione server.
     */

    if (!name) {
        return jsonResponse(
            {
                success: false,
                field: 'name',
                message: 'Inserisci il tuo nome.',
            },
            400,
        );
    }

    if (!email) {
        return jsonResponse(
            {
                success: false,
                field: 'email',
                message: 'Inserisci il tuo indirizzo e-mail.',
            },
            400,
        );
    }

    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!emailPattern.test(email)) {
        return jsonResponse(
            {
                success: false,
                field: 'email',
                message: 'Inserisci un indirizzo e-mail valido.',
            },
            400,
        );
    }

    if (message.length < 10) {
        return jsonResponse(
            {
                success: false,
                field: 'message',
                message: 'Il messaggio deve contenere almeno 10 caratteri.',
            },
            400,
        );
    }

    /*
     * Limiti massimi lato server.
     */

    if (
        name.length > 150 ||
        company.length > 200 ||
        email.length > 254 ||
        phone.length > 50 ||
        message.length > 5000
    ) {
        return jsonResponse(
            {
                success: false,
                message: 'Uno o più campi superano la lunghezza consentita.',
            },
            400,
        );
    }

    /*
     * Per ora non inviamo ancora e-mail.
     *
     * Abbiamo verificato:
     *
     * honeypot
     * rate limit
     * ALTCHA
     * campi
     */

    console.log('Richiesta di contatto valida:', {
        name,
        company,
        email,
        phone,
        messageLength: message.length,
    });

    return jsonResponse({
        success: true,

        message: 'Il messaggio è stato ricevuto correttamente.',
    });
};
