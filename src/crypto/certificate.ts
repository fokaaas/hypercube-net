import { Certificate } from '../types';
import { rsaSign, rsaVerify } from './keys';
import * as crypto from 'crypto';

export function createCertificateData(subject: string, publicKey: string, issuer: string): Certificate {
  return {
    subject,
    issuer,
    serial: crypto.randomUUID(),
    validFrom: new Date().toISOString(),
    validTo: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
    publicKey,
  };
}

function getCertDataForSigning(cert: Certificate): Buffer {
  const { signature, ...data } = cert;
  return Buffer.from(JSON.stringify(data), 'utf-8');
}

export function signCertificate(cert: Certificate, caPrivateKey: string): Certificate {
  const data = getCertDataForSigning(cert);
  const sig = rsaSign(data, caPrivateKey);
  return { ...cert, signature: sig };
}

export function verifyCertificate(cert: Certificate, caPublicKey: string): boolean {
  if (!cert.signature) return false;
  const data = getCertDataForSigning(cert);
  return rsaVerify(data, cert.signature, caPublicKey);
}
