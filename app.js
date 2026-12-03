// Cifra una credencial en el navegador (WebCrypto) para el PC de casa. Sin red, sin almacenamiento.
// Formato del bloque: "NLC1." + base64url(JSON {v, id, t, host, ek, iv, ct})
//   ek = clave AES-256 aleatoria cifrada con RSA-OAEP (SHA-256) y la llave pública
//   ct = AES-256-GCM de {username, password, totp_seed?, policy}, con AAD "nlc1|id|t|host"
'use strict';
(function () {
  const $ = (id) => document.getElementById(id);
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const b64url = (s) => btoa(unescape(encodeURIComponent(s))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  function normHost(h) {
    return String(h || '').trim().toLowerCase()
      .replace(/^[a-z]+:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '').replace(/^www\./, '');
  }

  const err = (m) => { $('err').textContent = m; $('err').hidden = !m; };

  if (!window.crypto || !crypto.subtle || !window.LLAVE_PUBLICA) {
    err('Este navegador no puede cifrar aquí (falta WebCrypto o la llave). Usa Chrome o Safari actualizados.');
    $('cifrar').disabled = true;
    return;
  }
  $('huella').textContent = window.HUELLA_LLAVE || '?';

  async function cifrar(host, datos) {
    const pub = await crypto.subtle.importKey('spki', fromB64(window.LLAVE_PUBLICA), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    const aes = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
    const raw = await crypto.subtle.exportKey('raw', aes);
    const id = b64(crypto.getRandomValues(new Uint8Array(16))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const t = Date.now();
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = new TextEncoder().encode(`nlc1|${id}|${t}|${host}`);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, aes, new TextEncoder().encode(JSON.stringify(datos)));
    const ek = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pub, raw);
    new Uint8Array(raw).fill(0);
    return 'NLC1.' + b64url(JSON.stringify({ v: 1, id, t, host, ek: b64(ek), iv: b64(iv), ct: b64(ct) }));
  }

  function modoSolo() {
    const solo = $('solo').checked;
    $('userBox').hidden = solo;
    $('passLabel').textContent = solo ? 'Contraseña nueva (déjala vacía si solo cambias el 2FA)' : 'Contraseña';
  }
  $('solo').addEventListener('change', modoSolo);

  function limpiar() {
    for (const k of ['host', 'user', 'pass', 'totp']) $(k).value = '';
    $('policy').value = 'auto';
    $('solo').checked = false;
    modoSolo();
  }

  $('f').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    err('');
    const host = normHost($('host').value);
    const username = $('user').value;
    const password = $('pass').value;
    const totp = $('totp').value.replace(/\s/g, '').toUpperCase();
    if (!/^[a-z0-9.-]{3,253}$/.test(host) || !host.includes('.')) return err('Escribe el dominio, por ejemplo ejemplo.com');
    const solo = $('solo').checked;
    if (solo ? !password && !totp : !username || !password) return err(solo ? 'Escribe la contraseña nueva o la semilla 2FA.' : 'Faltan el usuario o la contraseña.');
    if (totp && !/^[A-Z2-7]+=*$/.test(totp)) return err('La semilla 2FA debe ser Base32 (letras A-Z y números 2-7).');
    const datos = { policy: $('policy').value === 'auto' ? 'auto' : 'approval_required' };
    if (solo) datos.mode = 'update';
    else datos.username = username;
    if (password) datos.password = password;
    if (totp) datos.totp_seed = totp;
    try {
      $('bloque').value = await cifrar(host, datos);
      limpiar();
      $('f').hidden = true;
      $('res').hidden = false;
    } catch (e) {
      err('No se pudo cifrar: ' + (e && e.name ? e.name : 'error'));
    }
  });

  $('copiar').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('bloque').value);
      $('copiar').textContent = 'Copiado';
    } catch {
      $('bloque').select();
      document.execCommand('copy');
      $('copiar').textContent = 'Copiado';
    }
  });

  $('otra').addEventListener('click', () => {
    $('bloque').value = '';
    $('copiar').textContent = 'Copiar';
    $('res').hidden = true;
    $('f').hidden = false;
  });
})();
