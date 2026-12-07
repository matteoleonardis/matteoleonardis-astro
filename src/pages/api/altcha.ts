import type { APIRoute } from 'astro';
import { createChallenge } from 'altcha-lib/v1';

export const prerender = false;

const jsonResponse = (data: object, status = 200) => {
    return new Response(JSON.stringify(data), {
        status,
        headers: {
            'Content-Type': 'application/json; charset=utf-8',

            'Cache-Control': 'no-store, no-cache, must-revalidate',
        },
    });
};

export const GET: APIRoute = async () => {
    const hmacKey = import.meta.env.ALTCHA_HMAC_KEY;

    if (!hmacKey) {
        console.error('ALTCHA_HMAC_KEY non configurata.');

        return jsonResponse(
            {
                error: 'Protezione antispam non disponibile.',
            },
            500,
        );
    }

    try {
        const challenge = await createChallenge({
            hmacKey,

            /*
             * Massimo numero di tentativi
             * della prova crittografica.
             */
            maxNumber: 100_000,

            /*
             * La prova scade dopo 5 minuti.
             */
            expires: new Date(Date.now() + 5 * 60 * 1000),
        });

        return jsonResponse(challenge);
    } catch (error) {
        console.error('Errore generazione ALTCHA:', error);

        return jsonResponse(
            {
                error: 'Non è stato possibile inizializzare la protezione antispam.',
            },
            500,
        );
    }
};
