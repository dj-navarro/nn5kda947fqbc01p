# boveda-movil

Página estática que cifra una credencial en el propio navegador del móvil, con WebCrypto (RSA-OAEP 3072 + AES-256-GCM), para un único PC destinatario. No envía nada a ningún sitio: el resultado es un bloque de texto `NLC1.…` que solo puede abrir la llave privada de ese PC.

- La llave privada nunca sale de ese PC, donde la protege DPAPI.
- `llave-publica.js` solo sirve para cifrar. La huella aparece al pie de la página.
- Sin scripts de terceros. La CSP bloquea cualquier conexión de red (`connect-src 'none'`).
- Cada bloque sirve una sola vez y caduca a las 48 h. El dominio va ligado al cifrado.
