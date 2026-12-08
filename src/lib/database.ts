import mysql from 'mysql2/promise';

const requiredEnv = (name: string): string => {
    const value = process.env[name] ?? import.meta.env[name];

    if (typeof value !== 'string' || !value.trim()) {
        throw new Error(`Variabile d'ambiente mancante: ${name}`);
    }

    return value.trim();
};

export const db = mysql.createPool({
    /*
     * Connessione tramite socket Unix locale.
     *
     * Non utilizziamo host, porta o TLS.
     */

    socketPath: process.env.DB_SOCKET_PATH || '/tmp/mysql.sock',

    database: requiredEnv('DB_NAME'),

    user: requiredEnv('DB_USER'),

    password: requiredEnv('DB_PASSWORD'),

    waitForConnections: true,

    connectionLimit: 5,

    queueLimit: 20,

    connectTimeout: 10000,

    timezone: 'Z',
});
