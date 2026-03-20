import { parentPort } from 'worker_threads';
import { CertificateAuthority } from './ca-service';
import { CertSignRequest, CertVerifyRequest } from '../types';

if (!parentPort) {
  throw new Error('ca-worker must be run as a worker thread');
}

const ca = new CertificateAuthority();

parentPort.on('message', (msg: any) => {
  switch (msg.type) {
    case 'CERT_SIGN_REQ': {
      const req = msg as CertSignRequest;
      const cert = ca.issueCertificate(req.nodeId, req.publicKey);
      parentPort!.postMessage({
        type: 'CERT_SIGN_RES',
        nodeId: req.nodeId,
        certificate: cert,
      });
      break;
    }
    case 'CERT_VERIFY_REQ': {
      const req = msg as CertVerifyRequest;
      const valid = ca.verify(req.certificate);
      parentPort!.postMessage({
        type: 'CERT_VERIFY_RES',
        requestId: req.requestId,
        valid,
        fromNode: req.fromNode,
      });
      break;
    }
    case 'GET_CA_PUBLIC_KEY': {
      parentPort!.postMessage({
        type: 'CA_PUBLIC_KEY',
        publicKey: ca.publicKey,
      });
      break;
    }
  }
});

parentPort.postMessage({ type: 'CA_READY' });
