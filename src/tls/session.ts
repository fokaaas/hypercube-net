import { SessionKeys, EncryptedPayload } from '../types';
import { aesEncrypt, aesDecrypt, hmacSign, hmacVerify } from '../crypto/keys';

export class SecureChannel {
  private keys: SessionKeys;

  constructor(keys: SessionKeys) {
    this.keys = keys;
  }

  encrypt(plaintext: Buffer): EncryptedPayload {
    const ciphertext = aesEncrypt(plaintext, this.keys.aesKey, this.keys.iv);
    const hmac = hmacSign(ciphertext, this.keys.hmacKey);
    return {
      ciphertext: ciphertext.toString('base64'),
      hmac,
    };
  }

  decrypt(payload: EncryptedPayload): Buffer {
    const ciphertextBuf = Buffer.from(payload.ciphertext, 'base64');
    if (!hmacVerify(ciphertextBuf, payload.hmac, this.keys.hmacKey)) {
      throw new Error('HMAC verification failed — message tampered');
    }
    return aesDecrypt(ciphertextBuf, this.keys.aesKey, this.keys.iv);
  }
}
