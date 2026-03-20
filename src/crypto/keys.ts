import * as crypto from 'crypto';
import { SessionKeys } from '../types';
import { RSA_KEY_BITS, AES_KEY_SIZE, HMAC_KEY_SIZE, IV_SIZE } from '../utils/config';

export interface KeyPair {
  publicKey: string;
  privateKey: string;
}

export function generateRSAKeyPair(): KeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: RSA_KEY_BITS,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKey, privateKey };
}

export function rsaEncrypt(data: Buffer, publicKeyPem: string): Buffer {
  return crypto.publicEncrypt(
    { key: publicKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING },
    data,
  );
}

export function rsaDecrypt(data: Buffer, privateKeyPem: string): Buffer {
  return crypto.privateDecrypt(
    { key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING },
    data,
  );
}

export function rsaSign(data: Buffer, privateKeyPem: string): string {
  const sign = crypto.createSign('SHA256');
  sign.update(data);
  return sign.sign(privateKeyPem, 'base64');
}

export function rsaVerify(data: Buffer, signature: string, publicKeyPem: string): boolean {
  const verify = crypto.createVerify('SHA256');
  verify.update(data);
  return verify.verify(publicKeyPem, signature, 'base64');
}

export function aesEncrypt(plaintext: Buffer, key: Buffer, iv: Buffer): Buffer {
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

export function aesDecrypt(ciphertext: Buffer, key: Buffer, iv: Buffer): Buffer {
  const decipher = crypto.createDecipheriv('aes-256-cbc', key, iv);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export function hmacSign(data: Buffer, key: Buffer): string {
  return crypto.createHmac('sha256', key).update(data).digest('base64');
}

export function hmacVerify(data: Buffer, signature: string, key: Buffer): boolean {
  const computed = hmacSign(data, key);
  return crypto.timingSafeEqual(Buffer.from(computed), Buffer.from(signature));
}

export function deriveSessionKeys(
  clientRandom: Buffer,
  serverRandom: Buffer,
  premasterSecret: Buffer,
): SessionKeys {
  const seed = Buffer.concat([clientRandom, serverRandom, premasterSecret]);
  const keyMaterial = crypto.hkdfSync('sha256', seed, Buffer.alloc(0), 'tls-session-keys', AES_KEY_SIZE + HMAC_KEY_SIZE + IV_SIZE);
  const buf = Buffer.from(keyMaterial);
  return {
    aesKey: buf.subarray(0, AES_KEY_SIZE),
    hmacKey: buf.subarray(AES_KEY_SIZE, AES_KEY_SIZE + HMAC_KEY_SIZE),
    iv: buf.subarray(AES_KEY_SIZE + HMAC_KEY_SIZE),
  };
}

export function generateRandom(size: number): Buffer {
  return crypto.randomBytes(size);
}
