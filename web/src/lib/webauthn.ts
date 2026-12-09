// Optional WebAuthn PRF (FIDO2 hmac-secret) hardware second factor (FORMAT.md 14).
//
// The 32-byte PRF output is mixed with the Argon2id password key inside the
// key worker's WebAssembly Core; it never leaves the browser and is zeroed
// immediately after key derivation.

export type HwFactorPublic = {
  prf_salt: string;
  cred_id: string;
  rp_id: string | null;
};

export type HwFactorEnroll = {
  prfSalt: Uint8Array;
  credId: Uint8Array;
  rpId: string;
  secret: Uint8Array;
};

type PrfExtensionInput = {
  prf: {
    eval: {
      first: BufferSource;
    };
  };
};

type PrfExtensionOutput = {
  prf?: {
    enabled?: boolean;
    results?: {
      first?: ArrayBuffer | ArrayBufferView;
    };
  };
};

export function b64(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

export function unb64(s: string): Uint8Array {
  const raw = atob(s);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

/** WebAuthn requires a valid domain name (such as localhost or host.local),
 * never a raw IPv4 or IPv6 literal. */
export function isIpHost(host = typeof location !== 'undefined' ? location.hostname : ''): boolean {
  if (!host) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (host.includes(':') || (host.startsWith('[') && host.endsWith(']'))) return true;
  return false;
}

export function webauthnSupported(): boolean {
  return typeof window !== 'undefined' && typeof window.PublicKeyCredential !== 'undefined' && !!navigator.credentials;
}

function assertUsable(): void {
  if (!webauthnSupported()) {
    throw new Error('This browser does not support WebAuthn security keys.');
  }
  if (isIpHost()) {
    throw new Error(
      `WebAuthn hardware keys require a hostname (such as https://localhost or https://<name>.local), not an IP address (${location.hostname}).`,
    );
  }
}

function toBytes(buf: ArrayBuffer | ArrayBufferView): Uint8Array {
  if (buf instanceof ArrayBuffer) return new Uint8Array(buf.slice(0));
  return new Uint8Array(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-f]{32}$/i.test(hex)) return crypto.getRandomValues(new Uint8Array(16));
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Creates a new WebAuthn credential with PRF enabled and evaluates a fresh
 * 32-byte salt once so the caller gets both the public header parameters and
 * the 32-byte hardware secret. */
export async function enrollHardwareFactor(vaultIdHex: string): Promise<HwFactorEnroll> {
  assertUsable();
  const rpId = location.hostname;
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const prfSalt = crypto.getRandomValues(new Uint8Array(32));
  const userId = hexToBytes(vaultIdHex);

  const extensions = {
    prf: { eval: { first: prfSalt } },
  } as PrfExtensionInput as unknown as AuthenticationExtensionsClientInputs;

  const created = await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'Kerosene', id: rpId },
      user: { id: userId as BufferSource, name: 'kerosene-vault', displayName: 'Kerosene Vault' },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 }, // ES256
        { type: 'public-key', alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        userVerification: 'preferred',
        residentKey: 'preferred',
      },
      timeout: 60_000,
      extensions,
    },
  });

  if (!(created instanceof PublicKeyCredential)) {
    throw new Error('Security key registration was cancelled.');
  }

  const credId = new Uint8Array(created.rawId.slice(0));
  if (credId.length === 0 || credId.length > 1024) {
    throw new Error('Security key returned an invalid credential ID.');
  }

  const ext = created.getClientExtensionResults() as unknown as PrfExtensionOutput;
  const first = ext.prf?.results?.first;
  if (first) {
    const secret = toBytes(first);
    if (secret.length === 32) {
      return { prfSalt, credId, rpId, secret };
    }
    secret.fill(0);
  }
  if (ext.prf?.enabled === false) {
    throw new Error('This security key or browser does not support WebAuthn PRF (hmac-secret).');
  }

  // Some browsers/authenticators enable PRF on create() but only return the
  // evaluated 32-byte output on a subsequent get().
  const secret = await evaluateHardwareFactor({
    prf_salt: b64(prfSalt),
    cred_id: b64(credId),
    rp_id: rpId,
  });
  return { prfSalt, credId, rpId, secret };
}

/** Evaluates the vault's PRF salt on the enrolled hardware key, returning the
 * 32-byte hardware secret. Caller must zero the returned Uint8Array after use. */
export async function evaluateHardwareFactor(hf: HwFactorPublic): Promise<Uint8Array> {
  assertUsable();
  const prfSalt = unb64(hf.prf_salt);
  const credId = unb64(hf.cred_id);
  if (prfSalt.length !== 32 || credId.length === 0) {
    throw new Error('Invalid hardware 2FA parameters from server.');
  }

  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const extensions = {
    prf: { eval: { first: prfSalt } },
  } as PrfExtensionInput as unknown as AuthenticationExtensionsClientInputs;

  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge,
      rpId: hf.rp_id || location.hostname,
      allowCredentials: [{ type: 'public-key', id: credId as BufferSource }],
      userVerification: 'preferred',
      timeout: 60_000,
      extensions,
    },
  });

  if (!(assertion instanceof PublicKeyCredential)) {
    throw new Error('Security key verification was cancelled.');
  }

  const ext = assertion.getClientExtensionResults() as unknown as PrfExtensionOutput;
  const first = ext.prf?.results?.first;
  if (!first) {
    throw new Error('This security key did not return a WebAuthn PRF secret.');
  }
  const secret = toBytes(first);
  if (secret.length !== 32) {
    secret.fill(0);
    throw new Error('Security key returned an unexpected PRF output length.');
  }
  return secret;
}
