import { defineMiddleware } from 'astro:middleware';

export const onRequest = defineMiddleware(async (context, next) => {
    const url = new URL(context.request.url);

    if (url.hostname === 'matteoleonardis.it') {
        url.protocol = 'https:';
        url.hostname = 'www.matteoleonardis.it';

        return Response.redirect(url.toString(), 301);
    }

    return next();
});
