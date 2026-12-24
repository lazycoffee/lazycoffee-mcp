/**
 * Builds the injected page-level WebAuthn hook script.
 *
 * Security notes:
 * - Promise resolvers live inside the closure; the completion callback is hung
 *   on a random non-enumerable property name held only by the CDP session.
 * - Origin is intentionally NOT reported from JS; `cdpBridge.ts` reads the
 *   authoritative origin directly from CDP frame metadata.
 * - Iframe ceremonies are rejected immediately with `NotAllowedError` in v1.
 */
export function buildPasskeyPageHookSource(bindingName: string, resolverProp: string): string {
    const bName = JSON.stringify(bindingName);
    const rProp = JSON.stringify(resolverProp);
    return `(() => {
  if (typeof window === 'undefined' || typeof navigator === 'undefined') return;
  if (!navigator.credentials || typeof navigator.credentials.create !== 'function' || typeof navigator.credentials.get !== 'function') {
    return;
  }
  const BINDING = ${bName};
  const RESOLVER = ${rProp};
  if (Object.prototype.hasOwnProperty.call(window, RESOLVER)) return;

  function toUint8Array(buf) {
    if (buf instanceof Uint8Array) return buf;
    if (ArrayBuffer.isView(buf)) {
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    }
    return new Uint8Array(buf);
  }

  function b64urlEncode(buf) {
    const bytes = toUint8Array(buf);
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
  }

  function b64urlDecode(str) {
    const normalized = String(str).replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (normalized.length % 4)) % 4;
    const binary = atob(normalized + '='.repeat(padLen));
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out.buffer;
  }

  function sendBinding(payload) {
    try {
      const fn = window[BINDING];
      if (typeof fn === 'function') {
        fn(JSON.stringify(payload));
        return true;
      }
    } catch (_) {}
    return false;
  }

  const credsProto = typeof CredentialsContainer !== 'undefined' ? CredentialsContainer.prototype : null;
  const resolveTarget = (method) =>
    credsProto && typeof credsProto[method] === 'function' && !Object.prototype.hasOwnProperty.call(navigator.credentials, method)
      ? credsProto
      : navigator.credentials;

  const createTarget = resolveTarget('create');
  const getTarget = resolveTarget('get');
  const origCreate = createTarget.create;
  const origGet = getTarget.get;

  let nextId = 1;
  let active = true;
  const pending = new Map();

  function failAll(name, message) {
    for (const entry of pending.values()) {
      try {
        entry.reject(new DOMException(message, name));
      } catch (_) {}
    }
    pending.clear();
  }

  function buildCredential(kind, resp) {
    const rawIdBuf = b64urlDecode(resp.rawId || resp.credentialId);
    const clientDataBuf = b64urlDecode(resp.clientDataJSON);
    const credId = resp.id || resp.credentialId;
    if (kind === 'create') {
      const attestationBuf = b64urlDecode(resp.attestationObject);
      const authDataBuf = b64urlDecode(resp.authenticatorData);
      const spkiBuf = b64urlDecode(resp.publicKeySpki || resp.publicKey);
      const alg = typeof resp.publicKeyAlgorithm === 'number' ? resp.publicKeyAlgorithm : -7;
      const transports = Array.isArray(resp.transports) ? resp.transports.slice() : ['internal', 'hybrid'];
      return {
        id: credId,
        rawId: rawIdBuf,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        response: {
          clientDataJSON: clientDataBuf,
          attestationObject: attestationBuf,
          getTransports: () => transports.slice(),
          getPublicKeyAlgorithm: () => alg,
          getPublicKey: () => spkiBuf,
          getAuthenticatorData: () => authDataBuf,
        },
        getClientExtensionResults: () => ({ credProps: { rk: true } }),
        toJSON: () => ({
          id: credId,
          rawId: credId,
          type: 'public-key',
          authenticatorAttachment: 'platform',
          clientExtensionResults: { credProps: { rk: true } },
          response: {
            clientDataJSON: resp.clientDataJSON,
            attestationObject: resp.attestationObject,
            authenticatorData: resp.authenticatorData,
            publicKey: resp.publicKeySpki || resp.publicKey,
            publicKeyAlgorithm: alg,
            transports: transports.slice(),
          },
        }),
      };
    }

    const authDataBuf = b64urlDecode(resp.authenticatorData);
    const sigBuf = b64urlDecode(resp.signature);
    const userHandleBuf = resp.userHandle ? b64urlDecode(resp.userHandle) : null;
    return {
      id: credId,
      rawId: rawIdBuf,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSON: clientDataBuf,
        authenticatorData: authDataBuf,
        signature: sigBuf,
        userHandle: userHandleBuf,
      },
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: credId,
        rawId: credId,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: resp.clientDataJSON,
          authenticatorData: resp.authenticatorData,
          signature: resp.signature,
          ...(resp.userHandle ? { userHandle: resp.userHandle } : {}),
        },
      }),
    };
  }

  function handleResolverCall(msg) {
    if (!msg || typeof msg !== 'object') return false;
    if (msg.action === 'uninstall') {
      active = false;
      failAll('NotAllowedError', 'LazyCoffee passkey bridge detached');
      try {
        if (createTarget.create === hookedCreate) createTarget.create = origCreate;
        if (getTarget.get === hookedGet) getTarget.get = origGet;
      } catch (_) {}
      try { delete window[RESOLVER]; } catch (_) {}
      return true;
    }
    const entry = pending.get(msg.id);
    if (!entry) return false;
    pending.delete(msg.id);
    if (msg.action === 'complete') {
      entry.resolve(buildCredential(entry.kind, msg.resp));
      return true;
    }
    entry.reject(new DOMException(msg.message || msg.name || 'Error', msg.name || 'NotAllowedError'));
    return true;
  }

  Object.defineProperty(window, RESOLVER, {
    value: handleResolverCall,
    enumerable: false,
    writable: false,
    configurable: true,
  });

  function enqueue(kind, requestPayload, signal) {
    if (signal && signal.aborted) {
      return Promise.reject(new DOMException('aborted', 'AbortError'));
    }
    const id = nextId++;
    return new Promise((resolve, reject) => {
      pending.set(id, { kind, resolve, reject });
      if (signal && typeof signal.addEventListener === 'function') {
        signal.addEventListener('abort', () => {
          if (pending.has(id)) {
            pending.delete(id);
            sendBinding({ kind: 'aborted', id });
            reject(new DOMException('aborted', 'AbortError'));
          }
        }, { once: true });
      }
      const sent = sendBinding({ ...requestPayload, id });
      if (!sent) {
        pending.delete(id);
        reject(new DOMException('LazyCoffee passkey bridge unavailable', 'NotAllowedError'));
      }
    });
  }

  function hookedCreate(options) {
    if (!active || !options || !options.publicKey || options.mediation === 'conditional') {
      return origCreate.call(this, options);
    }
    const pk = options.publicKey;
    if (window !== window.top) {
      sendBinding({ kind: 'iframe_blocked', ceremony: 'create', rpId: pk.rp && pk.rp.id ? String(pk.rp.id) : '' });
      return Promise.reject(new DOMException('Passkey ceremonies in iframes are not supported', 'NotAllowedError'));
    }
    return enqueue('create', {
      kind: 'ceremony',
      ceremony: 'create',
      rpId: pk.rp && pk.rp.id ? String(pk.rp.id) : '',
      rpName: pk.rp && pk.rp.name ? String(pk.rp.name) : '',
      user: pk.user ? {
        id: b64urlEncode(pk.user.id),
        name: String(pk.user.name || ''),
        displayName: pk.user.displayName ? String(pk.user.displayName) : undefined,
      } : null,
      challenge: b64urlEncode(pk.challenge),
      excludeCredentialIds: Array.isArray(pk.excludeCredentials) ? pk.excludeCredentials.map((c) => b64urlEncode(c.id)) : [],
      userVerification: (pk.authenticatorSelection && pk.authenticatorSelection.userVerification) || 'preferred',
      residentKey: (pk.authenticatorSelection && pk.authenticatorSelection.residentKey) || 'preferred',
      algs: Array.isArray(pk.pubKeyCredParams) ? pk.pubKeyCredParams.map((p) => Number(p.alg)) : [],
    }, options.signal);
  }

  function hookedGet(options) {
    if (!active || !options || !options.publicKey || options.mediation === 'conditional') {
      return origGet.call(this, options);
    }
    const pk = options.publicKey;
    if (window !== window.top) {
      sendBinding({ kind: 'iframe_blocked', ceremony: 'get', rpId: pk.rpId ? String(pk.rpId) : '' });
      return Promise.reject(new DOMException('Passkey ceremonies in iframes are not supported', 'NotAllowedError'));
    }
    return enqueue('get', {
      kind: 'ceremony',
      ceremony: 'get',
      rpId: pk.rpId ? String(pk.rpId) : '',
      challenge: b64urlEncode(pk.challenge),
      allowCredentialIds: Array.isArray(pk.allowCredentials) ? pk.allowCredentials.map((c) => b64urlEncode(c.id)) : [],
      userVerification: pk.userVerification || 'preferred',
    }, options.signal);
  }

  createTarget.create = hookedCreate;
  getTarget.get = hookedGet;
})();`;
}
