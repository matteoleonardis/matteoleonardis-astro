import type { APIRoute } from 'astro';

import { sendContactEmail } from '../../lib/microsoftGraph';

import {
    checkPersistentRateLimit,
    consumeAltchaChallenge,
} from '../../lib/contactSecurity';

export const prerender = false;

/*
 * DATI RICEVUTI DAL MODULO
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
 * RISPOSTE JSON
 */

const jsonResponse = (
    data: object,
    status = 200,
    additionalHeaders: Record<string, string> = {},
): Response => {
    return new Response(JSON.stringify(data), {
        status,

        headers: {
            'Content-Type': 'application/json; charset=utf-8',

            'Cache-Control': 'no-store',

            ...additionalHeaders,
        },
    });
};

/*
 * CONVERSIONE STRINGHE
 */

const getString = (value: unknown): string => {
    return typeof value === 'string' ? value.trim() : '';
};

/*
 * IDENTIFICAZIONE DELL'ORIGINE
 *
 * SiteGround utilizza un proxy davanti
 * all'applicazione Node.js.
 *
 * Utilizziamo gli header inoltrati
 * come identificativo best-effort.
 *
 * Questi header devono essere considerati
 * affidabili soltanto se SiteGround
 * li imposta o normalizza.
 *
 * Il limite globale rimane indipendente
 * dall'identificativo della singola origine.
 */

const getRequestOrigin = (request: Request): string => {
    const forwardedFor = request.headers.get('x-forwarded-for');

    const realIp = request.headers.get('x-real-ip');

    const forwardedAddress = forwardedFor?.split(',')[0]?.trim();

    return forwardedAddress || realIp?.trim() || 'unknown';
};

/*
 * RISPOSTA PER LIMITE DI FREQUENZA
 */

const rateLimitResponse = (retryAfter: number): Response => {
    return jsonResponse(
        {
            success: false,

            message:
                'Hai effettuato troppi tentativi. Riprova tra qualche minuto.',
        },
        429,
        {
            'Retry-After': String(Math.max(1, Math.ceil(retryAfter))),
        },
    );
};

/*
 * ENDPOINT POST /api/contact
 */

export const POST: APIRoute = async (context) => {
    try {
        const { request } = context;

        /*
         * 1. CONTROLLO DEL FORMATO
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
         * 2. LETTURA DEL JSON
         */

        let data: ContactData;

        try {
            const parsed: unknown = await request.json();

            if (
                typeof parsed !== 'object' ||
                parsed === null ||
                Array.isArray(parsed)
            ) {
                return jsonResponse(
                    {
                        success: false,

                        message: 'Richiesta non valida.',
                    },
                    400,
                );
            }

            data = parsed as ContactData;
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
         * 3. HONEYPOT
         *
         * Il campo website non deve essere
         * compilato da un visitatore reale.
         *
         * Se contiene un valore, restituiamo
         * una risposta apparentemente positiva
         * senza inviare alcuna e-mail.
         */

        const website = getString(data.website);

        if (website !== '') {
            return jsonResponse({
                success: true,

                message:
                    'La tua richiesta è stata inviata correttamente. Ti risponderemo appena possibile.',
            });
        }

        /*
         * 4. LETTURA DEI DATI
         */

        const name = getString(data.name);

        const company = getString(data.company);

        const email = getString(data.email);

        const phone = getString(data.phone);

        const message = getString(data.message);

        /*
         * 5. VALIDAZIONE SERVER
         *
         * Non ci fidiamo della sola
         * validazione nel browser.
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
         * Controllo sintattico dell'e-mail.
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
         * Limiti massimi dei campi.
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
         * 6. LIMITE DI FREQUENZA PERSISTENTE
         *
         * Il controllo utilizza MySQL.
         *
         * Limite per origine:
         * 5 richieste ogni 10 minuti.
         *
         * Limite globale:
         * 30 richieste ogni 10 minuti.
         *
         * I contatori sopravvivono
         * ai riavvii di Node.js.
         */

        const requestOrigin = getRequestOrigin(request);

        const rateLimit = await checkPersistentRateLimit(requestOrigin);

        if (!rateLimit.allowed) {
            return rateLimitResponse(rateLimit.retryAfter);
        }

        /*
         * 7. VERIFICA PRESENZA ALTCHA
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
         * 8. VERIFICA CRITTOGRAFICA ALTCHA
         *
         * Manteniamo l'importazione dinamica
         * perché questa modalità è già stata
         * verificata su SiteGround.
         *
         * Il terzo parametro true abilita
         * il controllo della scadenza.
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
         * 9. PROTEZIONE CONTRO IL RIUTILIZZO
         *
         * La prova è stata verificata
         * crittograficamente.
         *
         * Ora registriamo la challenge
         * nel database MySQL.
         *
         * La chiave primaria impedisce
         * che due richieste utilizzino
         * contemporaneamente la stessa prova.
         */

        const challengeConsumed = await consumeAltchaChallenge(altchaPayload);

        if (!challengeConsumed) {
            return jsonResponse(
                {
                    success: false,

                    message:
                        'La verifica antispam è già stata utilizzata. Riprova.',
                },
                400,
            );
        }

        /*
         * 10. INVIO REALE MICROSOFT GRAPH
         *
         * Arriviamo qui soltanto dopo:
         *
         * - validazione JSON
         * - honeypot
         * - validazione dei campi
         * - limite persistente MySQL
         * - verifica ALTCHA
         * - controllo challenge monouso
         *
         * Il mittente è:
         * segreteria@matteoleonardis.it
         *
         * Il destinatario è:
         * info@matteoleonardis.it
         */

        await sendContactEmail({
            name,
            company,
            email,
            phone,
            message,
        });

        /*
         * 11. CONFERMA
         *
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
         * GESTIONE GENERALE DEGLI ERRORI
         *
         * Se MySQL non è disponibile,
         * l'invio viene interrotto.
         *
         * Non aggiriamo mai le protezioni
         * in caso di errore del database.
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
