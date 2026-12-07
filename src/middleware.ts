import { defineMiddleware } from 'astro:middleware';

export const onRequest = defineMiddleware(async ({ request }, next) => {
    /*
     * SiteGround utilizza un proxy davanti
     * all'applicazione Node.js.
     *
     * Proviamo quindi prima gli header inoltrati
     * dal proxy e, solo in mancanza di questi,
     * utilizziamo l'URL visto da Astro.
     */

    const requestUrl = new URL(request.url);

    const forwardedHost = request.headers
        .get('x-forwarded-host')
        ?.split(',')[0]
        ?.trim();

    const hostHeader = request.headers.get('host')?.split(',')[0]?.trim();

    const hostname = (forwardedHost || hostHeader || requestUrl.hostname)
        .toLowerCase()
        .split(':')[0];

    /*
     * Il protocollo esterno può essere diverso
     * da quello usato internamente dal proxy
     * per raggiungere Node.js.
     */

    const forwardedProto = request.headers
        .get('x-forwarded-proto')
        ?.split(',')[0]
        ?.trim()
        .toLowerCase();

    const protocol =
        forwardedProto || requestUrl.protocol.replace(':', '').toLowerCase();

    /*
     * URL canonico del sito.
     */

    const canonicalHost = 'www.matteoleonardis.it';

    /*
     * Canonicalizziamo solo richieste destinate
     * ai due host pubblici.
     *
     * localhost e l'eventuale dominio tecnico
     * SiteGround non vengono modificati.
     */

    const isPublicHost =
        hostname === 'matteoleonardis.it' ||
        hostname === 'www.matteoleonardis.it';

    if (isPublicHost && (hostname !== canonicalHost || protocol !== 'https')) {
        /*
         * Costruiamo esplicitamente l'URL
         * di destinazione.
         */

        const destination = new URL(
            requestUrl.pathname + requestUrl.search,
            `https://${canonicalHost}`,
        );

        return Response.redirect(destination.toString(), 301);
    }

    return next();
});
