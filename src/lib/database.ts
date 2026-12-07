import mysql from 'mysql2/promise';

const requiredEnv = (name: string): string => {
    const value = process.env[name];

    if (!value || !value.trim()) {
        throw new Error(`Variabile d'ambiente mancante: ${name}`);
    }

    return value.trim();
};

export const db = mysql.createPool({
    host: requiredEnv('DB_HOST'),

    port: Number(requiredEnv('DB_PORT')),

    database: requiredEnv('DB_NAME'),

    user: requiredEnv('DB_USER'),

    password: requiredEnv('DB_PASSWORD'),

    ssl: {
        rejectUnauthorized: true,
    },

    waitForConnections: true,

    connectionLimit: 5,

    queueLimit: 20,

    connectTimeout: 10000,

    timezone: 'Z',
});
