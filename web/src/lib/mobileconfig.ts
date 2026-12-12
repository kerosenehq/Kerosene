// Hand-written Apple Configuration Profile (.mobileconfig, unsigned) carrying
// only the verified Kerosene local CA certificate (com.apple.security.root).
// Built in the browser from the checked certificate bytes; no external deps.

function xmlEscape(s: string): string {
  return s
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

/** Formats 32 hex chars as an RFC 4122 UUID string (uppercase, as Apple profiles use). */
function uuidFromHex32(hex32: string, variantNibble: '8' | '9'): string {
  const h = hex32.toUpperCase();
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${variantNibble}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

function wrapBase64(b64: string, width = 76): string {
  const clean = b64.replace(/\s+/g, '');
  const lines: string[] = [];
  for (let i = 0; i < clean.length; i += width) {
    lines.push(clean.slice(i, i + width));
  }
  return lines.join('\n');
}

/**
 * Builds an unsigned Apple `.mobileconfig` XML plist containing ONLY the
 * Kerosene local CA certificate payload.
 *
 * @param certDerBase64 Standard base64 of the CA certificate's DER bytes
 *                      (already verified against the expected SHA-256 fingerprint).
 * @param fingerprintHex 64 lowercase hex characters of SHA-256(DER).
 * @param host Display host label (e.g. `192.168.1.20` or `location.hostname`).
 */
export function buildMobileconfig(certDerBase64: string, fingerprintHex: string, host: string): string {
  const fp = fingerprintHex.toLowerCase().replace(/[^0-9a-f]/g, '');
  if (fp.length !== 64) {
    throw new Error('mobileconfig requires a 64-hex-character SHA-256 fingerprint');
  }
  const shortFp = fp.slice(0, 8);
  const profileUuid = uuidFromHex32(fp.slice(0, 32), '8');
  const certUuid = uuidFromHex32(fp.slice(32, 64), '9');
  const safeHost = xmlEscape(host || 'Kerosene');
  const wrappedCert = wrapBase64(certDerBase64);

  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>kerosene-ca.crt</string>
      <key>PayloadContent</key>
      <data>
${wrappedCert}
      </data>
      <key>PayloadDescription</key>
      <string>Trusts your Kerosene server&apos;s local certificate authority.</string>
      <key>PayloadDisplayName</key>
      <string>Kerosene local CA (${shortFp})</string>
      <key>PayloadIdentifier</key>
      <string>org.kerosene.ca.${shortFp}.cert</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>${certUuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Installs the local certificate authority for your Kerosene server (${safeHost}).</string>
  <key>PayloadDisplayName</key>
  <string>Kerosene (${safeHost})</string>
  <key>PayloadIdentifier</key>
  <string>org.kerosene.ca.${shortFp}</string>
  <key>PayloadOrganization</key>
  <string>Kerosene</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>${profileUuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`;
}
