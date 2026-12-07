import type { APIRoute } from 'astro';
import { timingSafeEqual, randomBytes, createHash } from 'node:crypto';
import type { ResultSetHeader, RowDataPacket } from 'mysql2';

export const prerender = false;

interface CounterRow extends RowDataPacket {
    request_count: number;
}

const jsonResponse = (data: object, status = 200) => {
    return Response.json(data, {
        status,
        headers: {
            'Cache-Control': 'no-store',
        },
    });
};

/*
 * Autenticazione dell'endpoint diagnostico.
 */

const isAuthorized = (request: Request): boolean => {
    const expectedToken = process.env.DB_TEST_TOKEN;

    const providedToken = request.headers.get('x-db-test-token');

    if (!expectedToken || !providedToken) {
        return false;
    }

    const expected = Buffer.from(expectedToken);
    const provided = Buffer.from(providedToken);

    if (expected.length !== provided.length) {
        return false;
    }

    return timingSafeEqual(expected, provided);
};

/*
 * Test SQL delle protezioni.
 *
 * Tutte le modifiche vengono annullate
 * tramite ROLLBACK.
 */

export const POST: APIRoute = async ({ request }) => {
    if (!isAuthorized(request)) {
        return new Response(null, {
            status: 404,
        });
    }

    let connection:
        | Awaited<
              ReturnType<
                  (typeof import('../../lib/database'))['db']['getConnection']
              >
          >
        | undefined;

    let transactionStarted = false;

    try {
        const { db } = await import('../../lib/database');

        connection = await db.getConnection();

        await connection.beginTransaction();
        transactionStarted = true;

        /*
         * Identificativi casuali riservati
         * esclusivamente al test.
         */

        const testId = randomBytes(16).toString('hex');

        const rateKey = createHash('sha256')
            .update(`test-rate:${testId}`)
            .digest('hex');

        const challengeHash = createHash('sha256')
            .update(`test-altcha:${testId}`)
            .digest('hex');

        /*
         * TEST 1
         *
         * Creazione di un contatore.
         */

        await connection.execute(
            `
            INSERT INTO contact_rate_limits
            (
                client_key,
                window_start,
                request_count,
                expires_at
            )
            VALUES
            (
                ?,
                UTC_TIMESTAMP(),
                0,
                DATE_ADD(
                    UTC_TIMESTAMP(),
                    INTERVAL 600 SECOND
                )
            )
            `,
            [rateKey],
        );

        /*
         * TEST 2
         *
         * Simuliamo sei richieste.
         *
         * Le prime cinque sono ammesse.
         * La sesta deve superare il limite.
         */

        const rateResults: boolean[] = [];

        for (let attempt = 1; attempt <= 6; attempt++) {
            const [rows] = await connection.execute<CounterRow[]>(
                `
                    SELECT request_count
                    FROM contact_rate_limits
                    WHERE client_key = ?
                    FOR UPDATE
                    `,
                [rateKey],
            );

            if (rows.length !== 1) {
                throw new Error('Contatore di prova non trovato.');
            }

            const newCount = rows[0].request_count + 1;

            await connection.execute(
                `
                UPDATE contact_rate_limits
                SET request_count = ?
                WHERE client_key = ?
                `,
                [newCount, rateKey],
            );

            rateResults.push(newCount <= 5);
        }

        const rateLimitPassed =
            rateResults.length === 6 &&
            rateResults.slice(0, 5).every(Boolean) &&
            rateResults[5] === false;

        /*
         * TEST 3
         *
         * Prima registrazione di una prova ALTCHA.
         */

        const [firstInsert] = await connection.execute<ResultSetHeader>(
            `
                INSERT IGNORE INTO contact_altcha_used
                (
                    challenge_hash,
                    used_at,
                    expires_at
                )
                VALUES
                (
                    ?,
                    UTC_TIMESTAMP(),
                    DATE_ADD(
                        UTC_TIMESTAMP(),
                        INTERVAL 600 SECOND
                    )
                )
                `,
            [challengeHash],
        );

        /*
         * TEST 4
         *
         * Tentativo di riutilizzare la stessa prova.
         */

        const [secondInsert] = await connection.execute<ResultSetHeader>(
            `
                INSERT IGNORE INTO contact_altcha_used
                (
                    challenge_hash,
                    used_at,
                    expires_at
                )
                VALUES
                (
                    ?,
                    UTC_TIMESTAMP(),
                    DATE_ADD(
                        UTC_TIMESTAMP(),
                        INTERVAL 600 SECOND
                    )
                )
                `,
            [challengeHash],
        );

        const firstAccepted = firstInsert.affectedRows === 1;

        const replayRejected = secondInsert.affectedRows === 0;

        /*
         * TEST 5
         *
         * Verifica del vincolo di unicità.
         */

        const [rows] = await connection.execute<RowDataPacket[]>(
            `
                SELECT COUNT(*) AS total
                FROM contact_altcha_used
                WHERE challenge_hash = ?
                `,
            [challengeHash],
        );

        const uniqueConstraintPassed = Number(rows[0]?.total) === 1;

        /*
         * Annulliamo tutte le modifiche.
         *
         * Nessun dato di test rimane nel database.
         */

        await connection.rollback();
        transactionStarted = false;

        const success =
            rateLimitPassed &&
            firstAccepted &&
            replayRejected &&
            uniqueConstraintPassed;

        return jsonResponse(
            {
                success,

                tests: {
                    rateLimit: {
                        passed: rateLimitPassed,
                        attempts: rateResults,
                    },

                    altcha: {
                        firstAccepted,
                        replayRejected,
                        uniqueConstraintPassed,
                    },

                    transaction: {
                        rolledBack: true,
                    },
                },
            },
            success ? 200 : 500,
        );
    } catch (error) {
        console.error('Errore test sicurezza MySQL:', error);

        return jsonResponse(
            {
                success: false,
                message: 'Il test delle protezioni MySQL non è riuscito.',
            },
            500,
        );
    } finally {
        if (connection) {
            if (transactionStarted) {
                try {
                    await connection.rollback();
                } catch (error) {
                    console.error('Errore rollback test MySQL:', error);
                }
            }

            connection.release();
        }
    }
};
