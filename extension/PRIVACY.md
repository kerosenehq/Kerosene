# Kerosene Verify — Privacy Policy

Kerosene Verify collects, transmits, sells, or shares **no user data**.

- **No telemetry or analytics:** the extension contains no tracking code and makes no outbound requests to the authors or any third party.
- **Scoped to your server:** verification runs only on origins you explicitly enable in the extension popup. It hashes responses from those origins locally and verifies their Ed25519 + ML-DSA release manifest in WebAssembly before the browser executes them.
- **Local storage only:** the extension stores your enabled server origins and the highest verified release version per origin in the browser's local extension storage (`storage.local`) to prevent downgrade attacks. Nothing leaves your device.
