import { createHash, createHmac } from 'node:crypto';

import type { RowDataPacket, ResultSetHeader } from 'mysql2';

import { db } from './database';

/*
 * CONFIGURAZIONE
 */

const RATE_LIMIT_WINDOW_SECONDS = 600;

const RATE_LIMIT_PER_ORIGIN = 5;

const RATE_LIMIT_GLOBAL = 30;

const ALTCHA_RETENTION_SECONDS = 600;

/*
 * PULIZIA AUTOMATICA
 *
 * Intervallo minimo tra due tentativi:
 * 24 ore.
 */

const CLEANUP_INTERVAL_MS = 24 * 60 * 60 * 1000;

/*
 * Ultimo tentativo di pulizia
 * effettuato dal processo Node.js.
 */

let lastCleanupAttempt = 0;

/*
 * Indica se una pulizia è già in corso.
 */

let cleanupRunning = false;

/*
 * TIPI RESTITUITI DALLE FUNZIONI
 */

export interface RateLimitResult {
    allowed: boolean;
    retryAfter: number;
}

interface RateLimitRow extends RowDataPacket {
    request_count: number;
    remaining_seconds: number;
}

/*
 * RECUPERO VARIABILI D'AMBIENTE
 */

const requiredEnv = (name: string): string => {
    const value = process.env[name] ?? import.meta.env[name];

    if (typeof value !== 'string' || !value.trim()) {
        throw new Error(`Variabile d'ambiente mancante: ${name}`);
    }

    return value.trim();
};

/*
 * IDENTIFICAZIONE DELL'ORIGINE
 *
 * Generiamo un'impronta HMAC-SHA256
 * utilizzando una chiave privata.
 *
 * Non memorizziamo direttamente
 * l'indirizzo IP del visitatore.
 */

const hashOrigin = (origin: string): string => {
    const secret = requiredEnv('RATE_LIMIT_HASH_KEY');

    return createHmac('sha256', secret).update(origin).digest('hex');
};

/*
 * IDENTIFICATIVO DEL LIMITE GLOBALE
 *
 * La chiave globale è distinta
 * dalle impronte delle singole origini.
 */

const GLOBAL_KEY = 'global';

/*
 * AGGIORNAMENTO ATOMICO DEL CONTATORE
 *
 * La funzione deve essere eseguita
 * all'interno di una transazione MySQL.
 *
 * SELECT ... FOR UPDATE impedisce
 * aggiornamenti concorrenti della stessa riga.
 */

async function incrementCounter(
    connection: Awaited<ReturnType<typeof db.getConnection>>,
    key: string,
    maximum: number,
): Promise<RateLimitResult> {
    /*
     * Crea il contatore se non esiste.
     *
     * INSERT IGNORE viene utilizzato
     * soltanto per la creazione iniziale
     * del contatore.
     *
     * Se un'altra richiesta ha già creato
     * la riga, proseguiamo con quella esistente.
     */

    await connection.execute(
        `
        INSERT IGNORE INTO contact_rate_limits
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
                INTERVAL ? SECOND
            )
        )
        `,
        [key, RATE_LIMIT_WINDOW_SECONDS],
    );

    /*
     * Blocca la riga fino al termine
     * della transazione.
     */

    const [rows] = await connection.execute<RateLimitRow[]>(
        `
            SELECT
                request_count,

                GREATEST(
                    0,
                    TIMESTAMPDIFF(
                        SECOND,
                        UTC_TIMESTAMP(),
                        expires_at
                    )
                ) AS remaining_seconds

            FROM contact_rate_limits

            WHERE client_key = ?

            FOR UPDATE
            `,
        [key],
    );

    if (rows.length !== 1) {
        throw new Error('Contatore di frequenza non disponibile.');
    }

    /*
     * Se l'intervallo è scaduto,
     * ripartiamo dalla prima richiesta.
     */

    if (rows[0].remaining_seconds <= 0) {
        await connection.execute(
            `
            UPDATE contact_rate_limits

            SET
                window_start = UTC_TIMESTAMP(),

                request_count = 1,

                expires_at = DATE_ADD(
                    UTC_TIMESTAMP(),
                    INTERVAL ? SECOND
                )

            WHERE client_key = ?
            `,
            [RATE_LIMIT_WINDOW_SECONDS, key],
        );

        return {
            allowed: true,
            retryAfter: 0,
        };
    }

    /*
     * Incrementa il numero di tentativi.
     */

    await connection.execute(
        `
        UPDATE contact_rate_limits

        SET
            request_count = request_count + 1

        WHERE client_key = ?
        `,
        [key],
    );

    const newCount = rows[0].request_count + 1;

    /*
     * Limite superato.
     */

    if (newCount > maximum) {
        return {
            allowed: false,

            retryAfter: Math.max(1, rows[0].remaining_seconds),
        };
    }

    return {
        allowed: true,
        retryAfter: 0,
    };
}

/*
 * LIMITE DI FREQUENZA PERSISTENTE
 *
 * Controlla:
 *
 * 1. limite globale;
 * 2. limite della singola origine.
 *
 * Entrambi vengono aggiornati
 * nella stessa transazione.
 */

export async function checkPersistentRateLimit(
    origin: string,
): Promise<RateLimitResult> {
    /*
     * L'impronta finale è lunga
     * esattamente 64 caratteri.
     *
     * È quindi compatibile con
     * client_key CHAR(64).
     */

    const originKey = hashOrigin(`ip:${origin}`);

    const connection = await db.getConnection();

    try {
        await connection.beginTransaction();

        /*
         * Acquisiamo sempre i blocchi
         * nello stesso ordine:
         *
         * globale -> origine
         *
         * Questo riduce il rischio
         * di deadlock.
         */

        const globalResult = await incrementCounter(
            connection,
            GLOBAL_KEY,
            RATE_LIMIT_GLOBAL,
        );

        const originResult = await incrementCounter(
            connection,
            originKey,
            RATE_LIMIT_PER_ORIGIN,
        );

        /*
         * Conferma atomica dei contatori.
         */

        await connection.commit();

        /*
         * Avvia eventualmente la pulizia
         * automatica, senza attenderla.
         */

        scheduleContactSecurityCleanup();

        /*
         * Verifica del limite globale.
         */

        if (!globalResult.allowed) {
            return globalResult;
        }

        /*
         * Verifica del limite individuale.
         */

        if (!originResult.allowed) {
            return originResult;
        }

        return {
            allowed: true,
            retryAfter: 0,
        };
    } catch (error) {
        /*
         * Tentiamo il rollback.
         *
         * Se il rollback fallisce,
         * conserviamo comunque
         * l'errore originale.
         */

        try {
            await connection.rollback();
        } catch (rollbackError) {
            console.error('Errore durante il rollback MySQL:', rollbackError);
        }

        throw error;
    } finally {
        /*
         * Restituisce la connessione
         * al pool MySQL.
         */

        connection.release();
    }
}

/*
 * IDENTIFICATIVO CANONICO ALTCHA
 *
 * Il payload ALTCHA v1 è codificato
 * in Base64 e contiene:
 *
 * algorithm
 * challenge
 * number
 * salt
 * signature
 * took
 *
 * Utilizziamo gli elementi che
 * identificano la challenge originale.
 *
 * Non utilizziamo number e took,
 * perché appartengono alla soluzione.
 */

function getAltchaChallengeHash(payload: string): string {
    /*
     * Decodifica del payload.
     */

    const decoded = Buffer.from(payload, 'base64').toString('utf8');

    const data: unknown = JSON.parse(decoded);

    /*
     * Controllo della struttura.
     */

    if (typeof data !== 'object' || data === null || Array.isArray(data)) {
        throw new Error('Payload ALTCHA non valido.');
    }

    const challenge = data as Record<string, unknown>;

    /*
     * Verifica di tutti gli elementi
     * utilizzati nell'identificativo.
     */

    if (
        typeof challenge.algorithm !== 'string' ||
        typeof challenge.challenge !== 'string' ||
        typeof challenge.salt !== 'string' ||
        typeof challenge.signature !== 'string' ||
        !challenge.algorithm ||
        !challenge.challenge ||
        !challenge.salt ||
        !challenge.signature
    ) {
        throw new Error('Identificativo challenge ALTCHA non valido.');
    }

    /*
     * Costruzione della rappresentazione
     * canonica della challenge.
     *
     * L'ordine delle proprietà è fisso.
     */

    const canonicalChallenge = JSON.stringify([
        challenge.algorithm,
        challenge.challenge,
        challenge.salt,
        challenge.signature,
    ]);

    /*
     * Impronta SHA-256.
     *
     * Risultato: 64 caratteri esadecimali.
     */

    return createHash('sha256').update(canonicalChallenge).digest('hex');
}

/*
 * CONSUMO ATOMICO DELLA PROVA ALTCHA
 *
 * Questa funzione deve essere chiamata
 * soltanto dopo:
 *
 * verifySolution(payload, hmacKey, true)
 *
 * La verifica crittografica deve quindi
 * essere già stata completata.
 *
 * Restituisce:
 *
 * true  = prima utilizzazione
 * false = prova già utilizzata
 *
 * Qualunque altro errore MySQL
 * genera un'eccezione.
 */

export async function consumeAltchaChallenge(
    payload: string,
): Promise<boolean> {
    const challengeHash = getAltchaChallengeHash(payload);

    try {
        /*
         * INSERT normale, senza IGNORE.
         *
         * La chiave primaria challenge_hash
         * garantisce l'unicità.
         */

        const [result] = await db.execute<ResultSetHeader>(
            `
                INSERT INTO contact_altcha_used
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
                        INTERVAL ? SECOND
                    )
                )
                `,
            [challengeHash, ALTCHA_RETENTION_SECONDS],
        );

        /*
         * Una riga inserita significa
         * prima utilizzazione.
         */

        return result.affectedRows === 1;
    } catch (error) {
        const dbError = error as {
            code?: string;
        };

        /*
         * ER_DUP_ENTRY:
         *
         * La challenge è già stata
         * registrata precedentemente.
         */

        if (dbError.code === 'ER_DUP_ENTRY') {
            return false;
        }

        /*
         * Qualunque altro errore
         * deve interrompere l'invio.
         *
         * Non consentiamo di aggirare
         * la protezione se MySQL fallisce.
         */

        throw error;
    }
}

/*
 * PULIZIA DELLE REGISTRAZIONI SCADUTE
 *
 * Da eseguire periodicamente.
 *
 * Non viene richiamata automaticamente
 * durante ogni richiesta.
 */

export async function cleanupContactSecurity(): Promise<void> {
    /*
     * Elimina i contatori scaduti.
     */

    await db.execute(
        `
        DELETE FROM contact_rate_limits

        WHERE expires_at < UTC_TIMESTAMP()
        `,
    );

    /*
     * Elimina le impronte ALTCHA
     * che hanno superato il periodo
     * di conservazione.
     */

    await db.execute(
        `
        DELETE FROM contact_altcha_used

        WHERE expires_at < UTC_TIMESTAMP()
        `,
    );
}

/*
 * PULIZIA AUTOMATICA NON BLOCCANTE
 *
 * La pulizia viene avviata soltanto se:
 *
 * - non è già in corso;
 * - sono trascorse almeno 24 ore
 *   dall'ultimo tentativo.
 *
 * Non attendiamo il completamento
 * delle query durante l'elaborazione
 * della richiesta del visitatore.
 */

function scheduleContactSecurityCleanup(): void {
    const now = Date.now();

    /*
     * Evita pulizie contemporanee.
     */

    if (cleanupRunning) {
        return;
    }

    /*
     * Controlla l'intervallo minimo.
     */

    if (now - lastCleanupAttempt < CLEANUP_INTERVAL_MS) {
        return;
    }

    /*
     * Registriamo il tentativo prima
     * di avviare la pulizia.
     *
     * Questo impedisce che richieste
     * ravvicinate avviino più operazioni.
     */

    lastCleanupAttempt = now;
    cleanupRunning = true;

    /*
     * Avvio asincrono.
     *
     * Non utilizziamo await nel percorso
     * della richiesta HTTP.
     */

    void cleanupContactSecurity()
        .catch((error: unknown) => {
            console.error('Errore pulizia automatica MySQL:', error);
        })
        .finally(() => {
            cleanupRunning = false;
        });
}
