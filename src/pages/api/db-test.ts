import type { APIRoute } from 'astro';
import { timingSafeEqual } from 'node:crypto';

export const prerender = false;

export const GET: APIRoute = async ({ request }) => {
    const expectedToken = process.env.DB_TEST_TOKEN;
    const providedToken = request.headers.get('x-db-test-token');

    if (!expectedToken || !providedToken) {
        return new Response(null, { status: 404 });
    }

    const expected = Buffer.from(expectedToken);
    const provided = Buffer.from(providedToken);

    if (
        expected.length !== provided.length ||
        !timingSafeEqual(expected, provided)
    ) {
        return new Response(null, { status: 404 });
    }

    try {
        const { db } = await import('../../lib/database');

        const [rows] = await db.query('SELECT 1 AS connected');

        console.log('Verifica connessione MySQL riuscita.');

        return Response.json({
            success: true,
            database: 'connected',
        });
    } catch (error) {
        const dbError = error as {
            code?: string;
            errno?: number;
            message?: string;
        };

        console.error('Errore connessione MySQL:', error);

        return Response.json(
            {
                success: false,
                database: 'unavailable',
                errorCode: dbError.code ?? 'UNKNOWN',
                errorNumber: dbError.errno ?? null,
                errorMessage: dbError.message ?? 'Errore sconosciuto',
            },
            { status: 503 },
        );
    }
};
