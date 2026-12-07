# IRFU Women's Pathway Analysis site

Private. Every page in `site/` is encrypted. Netlify re-locks them at build time with the
staff password held in the Netlify environment variable `SITE_PASSWORD`, using `BUILD_KEY`
to open the committed copies. Shared watchlists are stored with Netlify Blobs through
`netlify/functions/watchlists.mjs`. Updates are pushed here and Netlify publishes them.
