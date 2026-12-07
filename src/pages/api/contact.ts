import type { APIRoute } from 'astro';

export const prerender = false;

interface ContactData {
    name?: unknown;
    company?: unknown;
    email?: unknown;
    phone?: unknown;
    message?: unknown;
}

const jsonResponse = (data: object, status = 200) => {
    return new Response(JSON.stringify(data), {
        status,
        headers: {
            'Content-Type': 'application/json; charset=utf-8',
        },
    });
};

const getString = (value: unknown): string => {
    return typeof value === 'string' ? value.trim() : '';
};

export const POST: APIRoute = async ({ request }) => {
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

    const name = getString(data.name);
    const company = getString(data.company);
    const email = getString(data.email);
    const phone = getString(data.phone);
    const message = getString(data.message);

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
     * Limiti ragionevoli anche lato server.
     * Evitano richieste sproporzionate o anomale.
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
     * Per ora non inviamo alcuna e-mail.
     *
     * Questo endpoint serve a verificare
     * l'intero percorso browser -> Astro -> Node.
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
