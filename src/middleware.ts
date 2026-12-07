import { defineMiddleware } from 'astro:middleware';

export const onRequest = defineMiddleware(async (context, next) => {
    const url = new URL(context.request.url);

    /*
     * Canonicalizziamo esclusivamente
     * il dominio senza www.
     *
     * www.matteoleonardis.it non entra
     * mai in questo blocco e quindi
     * non può crearsi un loop.
     */

    if (url.hostname === 'matteoleonardis.it') {
        url.protocol = 'https:';
        url.hostname = 'www.matteoleonardis.it';

        return Response.redirect(url.toString(), 301);
    }

    return next();
});
