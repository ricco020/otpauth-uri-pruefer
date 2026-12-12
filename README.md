# otpauth-URI-Prüfer

Prüft einen `otpauth://`-Link (2FA-QR-Code) im Browser: Base32-Secret, Algorithmus, Stellen, Periode, issuer. Berechnet den aktuellen TOTP/HOTP-Code lokal mit der Web Crypto API. Kein Netzwerkzugriff.

Live: https://ricco020.github.io/otpauth-uri-pruefer/

Test: `node test.js` (RFC 6238 Anhang B: 18/18, RFC 4226 Anhang D: 10/10, Node.js 22, 12.12.2026).
