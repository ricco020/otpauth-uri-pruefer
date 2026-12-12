require('./totp.js'); const subtle = globalThis.crypto.subtle;
const enc = s => new TextEncoder().encode(s);
const K = {SHA1: enc('12345678901234567890'), SHA256: enc('12345678901234567890123456789012'), SHA512: enc('1234567890123456789012345678901234567890123456789012345678901234')};
const V = [[59,'94287082','46119246','90693936'],[1111111109,'07081804','68084774','25091201'],[1111111111,'14050471','67062674','99943326'],[1234567890,'89005924','91819424','93441116'],[2000000000,'69279037','90698825','38618901'],[20000000000,'65353130','77737706','47863826']];
(async()=>{let ok=0,n=0;for(const [t,a,b,c] of V){for(const [alg,exp] of [['SHA1',a],['SHA256',b],['SHA512',c]]){n++;const got=await OTP.hotp(K[alg],Math.floor(t/30),8,alg,subtle);if(got===exp)ok++;else console.log('FAIL',t,alg,got,exp);}}
console.log(`RFC6238 ${ok}/${n}`);
const r=OTP.parseUri('otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30');console.log(r.errors,r.warnings,r.secretBytes.length);
// RFC4226 appendix D
const h=[];for(let i=0;i<10;i++)h.push(await OTP.hotp(enc('12345678901234567890'),i,6,'SHA1',subtle));console.log(h.join(' '));})();
