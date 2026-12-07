import type { APIRoute } from 'astro';
import { sendContactEmail } from '../../lib/microsoftGraph';
export const prerender = false;

/*
 * Struttura dei dati ricevuti dal browser.
 */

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

/*
 * Struttura utilizzata dal limite
 * di frequenza in memoria.
 */

interface RateLimitEntry {
    count: number;
    resetAt: number;
}

/*
 * Limite iniziale:
 *
 * 5 richieste ogni 10 minuti
 * per indirizzo di origine.
 */

const RATE_LIMIT_MAX = 5;

const RATE_LIMIT_WINDOW = 10 * 60 * 1000;

/*
 * Archivio temporaneo in memoria.
 *
 * Viene azzerato se il processo Node
 * viene riavviato.
 */

const rateLimits = new Map<string, RateLimitEntry>();

/*
 * Genera sempre risposte JSON.
 */

const jsonResponse = (data: object, status = 200) => {
    return new Response(JSON.stringify(data), {
        status,

        headers: {
            'Content-Type': 'application/json; charset=utf-8',

            'Cache-Control': 'no-store',
        },
    });
};

/*
 * Converte un valore sconosciuto
 * in una stringa ripulita.
 */

const getString = (value: unknown): string => {
    return typeof value === 'string' ? value.trim() : '';
};

/*
 * Elimina dal contatore le voci
 * ormai scadute.
 */

const cleanExpiredRateLimits = (now: number) => {
    for (const [key, entry] of rateLimits.entries()) {
        if (entry.resetAt <= now) {
            rateLimits.delete(key);
        }
    }
};

/*
 * Controllo del limite di frequenza.
 */

const checkRateLimit = (
    key: string,
): {
    allowed: boolean;
    retryAfter: number;
} => {
    const now = Date.now();

    cleanExpiredRateLimits(now);

    const current = rateLimits.get(key);

    /*
     * Prima richiesta oppure
     * intervallo precedente scaduto.
     */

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

    /*
     * Limite raggiunto.
     */

    if (current.count >= RATE_LIMIT_MAX) {
        return {
            allowed: false,

            retryAfter: Math.ceil((current.resetAt - now) / 1000),
        };
    }

    /*
     * Nuova richiesta ammessa.
     */

    current.count += 1;

    rateLimits.set(key, current);

    return {
        allowed: true,
        retryAfter: 0,
    };
};

/*
 * Endpoint POST /api/contact
 */

export const POST: APIRoute = async (context) => {
    try {
        const { request } = context;

        /*
         * Accettiamo esclusivamente JSON.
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

        /*
         * Lettura del corpo JSON.
         */

        let data: ContactData;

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
         * HONEYPOT
         *
         * Il campo website è invisibile
         * a un visitatore normale.
         *
         * Se viene compilato, fingiamo
         * che la richiesta sia stata
         * accettata senza elaborarla
         * ulteriormente.
         */

        const website = getString(data.website);

        if (website !== '') {
            return jsonResponse({
                success: true,

                message: 'Il messaggio è stato ricevuto correttamente.',
            });
        }

        /*
         * RATE LIMITING
         *
         * SiteGround utilizza un proxy
         * davanti all'applicazione Node.
         *
         * Evitiamo quindi context.clientAddress
         * e utilizziamo gli header inoltrati
         * esclusivamente come chiave best-effort
         * per il limite di frequenza.
         *
         * Non utilizziamo questo valore come
         * elemento di autenticazione o sicurezza
         * critica.
         */

        const forwardedFor = request.headers.get('x-forwarded-for');

        const realIp = request.headers.get('x-real-ip');

        /*
         * X-Forwarded-For può contenere
         * più indirizzi separati da virgola.
         */

        const forwardedAddress = forwardedFor?.split(',')[0]?.trim();

        const rateLimitKey = forwardedAddress || realIp || 'unknown';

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
         * ALTCHA
         *
         * La chiave è letta dalle
         * variabili d'ambiente:
         *
         * locale:
         * .env
         *
         * produzione:
         * SiteGround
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

        /*
         * Verifica della proof-of-work.
         *
         * Il terzo argomento true
         * abilita anche il controllo
         * della scadenza della challenge.
         */

        /*
         * Verifica ALTCHA.
         *
         * L'import viene eseguito dinamicamente
         * perché SiteGround non riesce a caricare
         * correttamente altcha-lib/v1 tramite
         * import statico all'inizializzazione
         * della route.
         */

        let altchaValid = false;

        try {
            const { verifySolution } = await import('altcha-lib/v1');

            altchaValid = await verifySolution(altchaPayload, hmacKey, true);
        } catch (error) {
            console.error('Errore durante la verifica ALTCHA:', error);

            return jsonResponse(
                {
                    success: false,

                    message:
                        'Non è stato possibile completare la verifica antispam. Riprova.',
                },
                500,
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
         * DATI DEL MODULO
         */

        const name = getString(data.name);

        const company = getString(data.company);

        const email = getString(data.email);

        const phone = getString(data.phone);

        const message = getString(data.message);

        /*
         * VALIDAZIONE SERVER
         *
         * Non facciamo affidamento
         * sulla sola validazione
         * JavaScript del browser.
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

        /*
         * Controllo sintattico semplice
         * dell'indirizzo e-mail.
         *
         * Non tenta di stabilire se
         * la casella esista realmente.
         */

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
         * Limiti massimi.
         *
         * Sono replicati lato server
         * perché gli attributi maxlength
         * del browser possono essere
         * aggirati.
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

                    message:
                        'Uno o più campi superano la lunghezza consentita.',
                },
                400,
            );
        }

        /*
         * A questo punto la richiesta
         * ha superato:
         *
         * 1. formato JSON
         * 2. honeypot
         * 3. rate limiting
         * 4. ALTCHA
         * 5. validazione server
         *
         * Per ora NON inviamo ancora
         * alcuna e-mail.
         */

        /*
         * Tutte le verifiche sono state superate:
         *
         * - formato JSON
         * - honeypot
         * - rate limiting
         * - ALTCHA
         * - validazione server
         *
         * Procediamo con l'invio reale.
         */

        await sendContactEmail({
            name,
            company,
            email,
            phone,
            message,
        });

        /*
         * Microsoft Graph ha accettato
         * il messaggio per l'invio.
         */

        console.log('Richiesta di contatto accettata da Microsoft Graph.');

        return jsonResponse({
            success: true,

            message:
                'La tua richiesta è stata inviata correttamente. Ti risponderemo appena possibile.',
        });
    } catch (error) {
        /*
         * Gestione di qualunque eccezione
         * non prevista.
         *
         * È particolarmente utile su
         * SiteGround perché impedisce,
         * quando possibile, che il browser
         * riceva una pagina HTML generica
         * invece del JSON atteso.
         */

        console.error('Errore non gestito in /api/contact:', error);

        return jsonResponse(
            {
                success: false,

                message:
                    'Non è stato possibile inviare la richiesta. Riprova più tardi oppure scrivi a info@matteoleonardis.it.',
            },
            500,
        );
    }
};
