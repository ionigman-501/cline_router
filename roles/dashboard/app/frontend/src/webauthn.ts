// WebAuthn browser helpers: convert the server's JSON (base64url strings)
// into the ArrayBuffer shapes navigator.credentials expects, and encode
// credential responses back into JSON for the API. Manual conversion is
// used instead of the newer toJSON()/parse() APIs for broad browser
// compatibility.

export function b64urlToArrayBuffer(value: string): ArrayBuffer {
  const padded = value + '='.repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded.replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

export function bytesToB64url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

type JsonCredentialDescriptor = { type?: string; id: string };

type JsonCreationOptions = {
  challenge: string;
  rp: { id?: string; name: string };
  user: { id: string; name: string; displayName?: string };
  pubKeyCredParams: Array<{ type: string; alg: number }>;
  timeout?: number;
  excludeCredentials?: JsonCredentialDescriptor[];
  authenticatorSelection?: Record<string, unknown>;
  attestation?: string;
};

type JsonRequestOptions = {
  challenge: string;
  timeout?: number;
  allowCredentials?: JsonCredentialDescriptor[];
  userVerification?: string;
};

function descriptorsFromJson(
  list: JsonCredentialDescriptor[] | undefined,
): PublicKeyCredentialDescriptor[] {
  return (list ?? []).map((c) => ({
    type: (c.type ?? 'public-key') as PublicKeyCredentialType,
    id: b64urlToArrayBuffer(c.id),
  }));
}

export function creationOptionsFromJson(
  json: JsonCreationOptions,
): PublicKeyCredentialCreationOptions {
  return {
    challenge: b64urlToArrayBuffer(json.challenge),
    rp: { id: json.rp.id, name: json.rp.name },
    user: {
      id: b64urlToArrayBuffer(json.user.id),
      name: json.user.name,
      displayName: json.user.displayName ?? json.user.name,
    },
    pubKeyCredParams: json.pubKeyCredParams.map((p) => ({
      type: p.type as PublicKeyCredentialType,
      alg: p.alg,
    })),
    timeout: json.timeout,
    excludeCredentials: descriptorsFromJson(json.excludeCredentials),
    authenticatorSelection: json.authenticatorSelection as AuthenticatorSelectionCriteria | undefined,
    attestation: json.attestation as AttestationConveyancePreference | undefined,
  };
}

export function requestOptionsFromJson(json: JsonRequestOptions): PublicKeyCredentialRequestOptions {
  return {
    challenge: b64urlToArrayBuffer(json.challenge),
    timeout: json.timeout,
    allowCredentials: descriptorsFromJson(json.allowCredentials),
    userVerification: json.userVerification as UserVerificationRequirement | undefined,
  };
}

export function registrationToJson(credential: PublicKeyCredential): Record<string, unknown> {
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: bytesToB64url(credential.rawId),
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      clientDataJSON: bytesToB64url(response.clientDataJSON),
      attestationObject: bytesToB64url(response.attestationObject),
    },
  };
}

export function assertionToJson(assertion: PublicKeyCredential): Record<string, unknown> {
  const response = assertion.response as AuthenticatorAssertionResponse;
  return {
    id: assertion.id,
    rawId: bytesToB64url(assertion.rawId),
    type: assertion.type,
    clientExtensionResults: assertion.getClientExtensionResults(),
    response: {
      clientDataJSON: bytesToB64url(response.clientDataJSON),
      authenticatorData: bytesToB64url(response.authenticatorData),
      signature: bytesToB64url(response.signature),
      userHandle: response.userHandle ? bytesToB64url(response.userHandle) : null,
    },
  };
}

export function webauthnSupported(): boolean {
  return typeof window !== 'undefined' && !!window.PublicKeyCredential && !!navigator.credentials;
}
