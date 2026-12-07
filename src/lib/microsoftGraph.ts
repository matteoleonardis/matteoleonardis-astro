interface ContactMessage {
    name: string;
    company: string;
    email: string;
    phone: string;
    message: string;
}

interface GraphTokenResponse {
    access_token?: string;
    error?: string;
    error_description?: string;
}

const getRequiredEnv = (name: string): string => {
    const value = import.meta.env[name];

    if (typeof value !== 'string' || !value.trim()) {
        throw new Error(`Variabile d'ambiente mancante: ${name}`);
    }

    return value.trim();
};

/*
 * Richiede un token applicativo Microsoft Graph.
 */

const getAccessToken = async (): Promise<string> => {
    const tenantId = getRequiredEnv('MS_TENANT_ID');

    const clientId = getRequiredEnv('MS_CLIENT_ID');

    const clientSecret = getRequiredEnv('MS_CLIENT_SECRET');

    const tokenUrl = `https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`;

    const body = new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        scope: 'https://graph.microsoft.com/.default',
        grant_type: 'client_credentials',
    });

    const response = await fetch(tokenUrl, {
        method: 'POST',

        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
        },

        body,
    });

    if (!response.ok) {
        console.error(
            'Errore autenticazione Microsoft Graph:',
            response.status,
        );

        throw new Error('Autenticazione Microsoft Graph non riuscita.');
    }

    const result = (await response.json()) as GraphTokenResponse;

    if (!result.access_token) {
        throw new Error('Microsoft Graph non ha restituito un token valido.');
    }

    return result.access_token;
};

/*
 * Invia una richiesta di contatto tramite
 * la cassetta condivisa Microsoft 365.
 */

export const sendContactEmail = async (
    contact: ContactMessage,
): Promise<void> => {
    const from = getRequiredEnv('CONTACT_FROM');

    const to = getRequiredEnv('CONTACT_TO');

    const accessToken = await getAccessToken();

    /*
     * Il contenuto viene inviato come testo semplice.
     *
     * In questo modo eventuali tag HTML inseriti
     * dal visitatore non vengono interpretati.
     */

    const messageBody = [
        'Nuova richiesta dal sito matteoleonardis.it',
        '',
        `Nome: ${contact.name}`,
        `Azienda: ${contact.company || 'Non indicata'}`,
        `E-mail: ${contact.email}`,
        `Telefono: ${contact.phone || 'Non indicato'}`,
        '',
        'Messaggio:',
        '',
        contact.message,
    ].join('\n');

    const graphPayload = {
        message: {
            subject: 'Nuova richiesta dal sito matteoleonardis.it',

            body: {
                contentType: 'Text',
                content: messageBody,
            },

            toRecipients: [
                {
                    emailAddress: {
                        address: to,
                    },
                },
            ],

            replyTo: [
                {
                    emailAddress: {
                        address: contact.email,
                        name: contact.name,
                    },
                },
            ],
        },

        saveToSentItems: true,
    };

    const graphUrl = `https://graph.microsoft.com/v1.0/users/${encodeURIComponent(from)}/sendMail`;

    const response = await fetch(graphUrl, {
        method: 'POST',

        headers: {
            Authorization: `Bearer ${accessToken}`,

            'Content-Type': 'application/json',
        },

        body: JSON.stringify(graphPayload),
    });

    if (response.status !== 202) {
        console.error('Invio Microsoft Graph non riuscito:', response.status);

        throw new Error('Microsoft Graph non ha accettato il messaggio.');
    }
};
