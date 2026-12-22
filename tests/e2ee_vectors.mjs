import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const distIndexUrl = pathToFileURL(path.resolve(__dirname, '../dist/index.js')).href;

const VECTOR = {
    recipientPrivHex: '1111111111111111111111111111111111111111111111111111111111111111',
    recipientPubB64: 'BAIX5hfwtkQ5KCePlpmeaaI6TywVK99tbN9m5bgCgtTtGUp968uXcS0t2jyoWqh2Wlb0X8dYWZZS8ol8ZTBuV5Q=',
    senderPrivHex: '2222222222222222222222222222222222222222222222222222222222222222',
    senderPubB64: 'BNZak5d8qj0bCBhS/1ennkZfFmBXcwS66tUF3TpIWJzzUBheiVNy32Ih6joTdVfkc/3bZ1XwW9UHw8Uz/OnJEoU=',
    ivHex: '000102030405060708090a0b0c0d0e0f',
    sharedSecretHex: 'ccfc261f58193c98ca4ad4a53bbac6f0ee29bc4d48438090446908622ca79af6',
    aesKeyHex: '425f602d1e01bae61288b545f7e606e58cd4d8d853ac1833c9a96fda2997e559',
    plaintext:
        '{"issuer":"GitHub","issuedAt":"2026-12-06T00:00:00.000Z","account":"alice@example.com","totp_code":"482910","totp_valid_for_seconds":24}',
    macB64: 'afE/TE/NPWDnYb0MKmxTkoCCfcC7C23Rb7rrAPSw2EI=',
    ciphertextB64:
        '1pRQZ3ZDcRZ1lPIG/q6F8LDHPPLbe6nRNv9dEFYjB0lV1bh6swur7BFY1BrtQHOWSZTLcgFSiHqIlO2AfbMQbw4N8HIkGI2S4TOl4LsMzuM7n911dsfTMceOKonBZCduUeIgZUJyQakJ8CAfMfTPqXRnWmPOA//qy38iJzgohXmzAcfGsAYEoeSmLhu+Rrxv',
    sealedB64:
        'eyJ2IjoxLCJhbGciOiJFQ0RILVAyNTYrQUVTMjU2LUNCQy1ITUFDIiwic2VuZGVyUHViS2V5IjoiQk5aYWs1ZDhxajBiQ0JoUy8xZW5ua1pmRm1CWGN3UzY2dFVGM1RwSVdKenpVQmhlaVZOeTMySWg2am9UZFZma2MvM2JaMVh3VzlVSHc4VXovT25KRW9VPSIsImNpcGhlcnRleHQiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R3PT06YWZFL1RFL05QV0RuWWIwTUtteFRrb0NDZmNDN0MyM1JiN3JyQVBTdzJFST06MXBSUVozWkRjUloxbFBJRy9xNkY4TERIUFBMYmU2blJOdjlkRUZZakIwbFYxYmg2c3d1cjdCRlkxQnJ0UUhPV1NaVExjZ0ZTaUhxSWxPMkFmYk1RYnc0TjhISWtHSTJTNFRPbDRMc016dU03bjkxMWRzZlRNY2VPS29uQlpDZHVVZUlnWlVKeVFha0o4Q0FmTWZUUHFYUm5XbVBPQS8vcXkzOGlKemdvaFhtekFjZkdzQVlFb2VTbUxodStScnh2In0=',
};

test('E2EE_SPEC deterministic test vector matches ECDH P-256 derivation and unsealEnvelope', async () => {
    const mod = await import(distIndexUrl);

    const ecdh = crypto.createECDH('prime256v1');
    ecdh.setPrivateKey(Buffer.from(VECTOR.recipientPrivHex, 'hex'));
    assert.equal(ecdh.getPublicKey('base64', 'uncompressed'), VECTOR.recipientPubB64);

    const shared = ecdh.computeSecret(Buffer.from(VECTOR.senderPubB64, 'base64'));
    assert.equal(shared.toString('hex'), VECTOR.sharedSecretHex);

    const aesKey = crypto
        .createHash('sha256')
        .update(Buffer.concat([shared, Buffer.from('lc_ai_grant_v1', 'utf8')]))
        .digest();
    assert.equal(aesKey.toString('hex'), VECTOR.aesKeyHex);

    const payload = mod.unsealGrantBundle(VECTOR.sealedB64, VECTOR.recipientPrivHex);
    assert.deepEqual(payload, JSON.parse(VECTOR.plaintext));
});

test('sealEnvelopeForTesting and unsealEnvelope round-trip cleanly with generated keypairs', async () => {
    const mod = await import(distIndexUrl);
    const kp = mod.generateEphemeralP256KeyPair();
    assert.equal(Buffer.from(kp.publicKeyBase64, 'base64').length, 65);
    assert.equal(Buffer.from(kp.publicKeyBase64, 'base64')[0], 0x04);

    const expected = {
        kind: 'approval',
        approved: true,
        selectedOptionId: 'deploy-prod',
        userNote: 'Verified checksums',
        decidedAt: '2026-12-06T00:00:00.000Z',
    };
    const sealed = mod.sealEnvelopeForTesting(kp.publicKeyBase64, expected);
    const unsealed = mod.unsealEnvelope(sealed, kp.privateKeyHex);
    assert.deepEqual(unsealed, expected);
});

test('tampered MAC, tampered ciphertext, wrong recipient key, and malformed segments fail closed', async () => {
    const mod = await import(distIndexUrl);

    const rawEnv = JSON.parse(Buffer.from(VECTOR.sealedB64, 'base64').toString('utf8'));
    const [ivB64, macB64, ctB64] = rawEnv.ciphertext.split(':');

    // 1. Tamper MAC
    const badMacBytes = Buffer.from(macB64, 'base64');
    badMacBytes[0] ^= 0xff;
    const badMacSealed = Buffer.from(
        JSON.stringify({ ...rawEnv, ciphertext: `${ivB64}:${badMacBytes.toString('base64')}:${ctB64}` }),
        'utf8',
    ).toString('base64');
    assert.throws(() => mod.unsealEnvelope(badMacSealed, VECTOR.recipientPrivHex), /HMAC/);

    // 2. Tamper ciphertext
    const badCtBytes = Buffer.from(ctB64, 'base64');
    badCtBytes[0] ^= 0x01;
    const badCtSealed = Buffer.from(
        JSON.stringify({ ...rawEnv, ciphertext: `${ivB64}:${macB64}:${badCtBytes.toString('base64')}` }),
        'utf8',
    ).toString('base64');
    assert.throws(() => mod.unsealEnvelope(badCtSealed, VECTOR.recipientPrivHex), /HMAC/);

    // 3. Wrong recipient private key
    const wrongKp = mod.generateEphemeralP256KeyPair();
    assert.throws(() => mod.unsealEnvelope(VECTOR.sealedB64, wrongKp.privateKeyHex), /HMAC/);

    // 4. Malformed segment count
    const malformedSealed = Buffer.from(
        JSON.stringify({ ...rawEnv, ciphertext: `${ivB64}:${macB64}` }),
        'utf8',
    ).toString('base64');
    assert.throws(() => mod.unsealEnvelope(malformedSealed, VECTOR.recipientPrivHex));
});
