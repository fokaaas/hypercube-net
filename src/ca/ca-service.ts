import { Certificate } from '../types';
import { generateRSAKeyPair, KeyPair } from '../crypto/keys';
import { createCertificateData, signCertificate, verifyCertificate } from '../crypto/certificate';
import { caLog } from '../utils/logger';

export class CertificateAuthority {
  private keyPair: KeyPair;
  private issuedCerts: Map<string, Certificate> = new Map();

  constructor() {
    this.keyPair = generateRSAKeyPair();
    caLog(`Initialized with RSA-2048 key pair`);
  }

  get publicKey(): string {
    return this.keyPair.publicKey;
  }

  issueCertificate(nodeId: number, nodePublicKey: string): Certificate {
    const cert = createCertificateData(
      `Node ${nodeId}`,
      nodePublicKey,
      'HypercubeCA',
    );
    const signed = signCertificate(cert, this.keyPair.privateKey);
    this.issuedCerts.set(signed.serial, signed);
    caLog(`Issued certificate for Node ${nodeId} (serial: ${signed.serial.slice(0, 8)}...)`);
    return signed;
  }

  verify(cert: Certificate): boolean {
    const valid = verifyCertificate(cert, this.keyPair.publicKey);
    caLog(`Certificate for ${cert.subject}: ${valid ? 'VALID' : 'INVALID'}`);
    return valid;
  }
}
