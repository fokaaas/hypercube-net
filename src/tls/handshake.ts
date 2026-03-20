import { TlsState, Certificate, SessionKeys, PacketType } from '../types';
import { generateRandom, rsaEncrypt, rsaDecrypt, deriveSessionKeys } from '../crypto/keys';
import { CLIENT_RANDOM_SIZE, SERVER_RANDOM_SIZE, PREMASTER_SIZE } from '../utils/config';
import { SecureChannel } from './session';
import { nodeLog } from '../utils/logger';

export interface HandshakeContext {
  peerNodeId: number;
  state: TlsState;
  isClient: boolean;
  clientRandom?: Buffer;
  serverRandom?: Buffer;
  premasterSecret?: Buffer;
  peerCertificate?: Certificate;
  sessionKeys?: SessionKeys;
  secureChannel?: SecureChannel;
}

export class TlsHandshakeManager {
  private nodeId: number;
  private certificate: Certificate;
  private privateKey: string;
  private contexts: Map<number, HandshakeContext> = new Map();
  private onSendPacket: (dst: number, type: PacketType, data: string) => void;
  private onCertVerify: (cert: Certificate, peerId: number) => void;
  private onEstablished: (peerId: number, channel: SecureChannel) => void;

  constructor(
    nodeId: number,
    certificate: Certificate,
    privateKey: string,
    onSendPacket: (dst: number, type: PacketType, data: string) => void,
    onCertVerify: (cert: Certificate, peerId: number) => void,
    onEstablished: (peerId: number, channel: SecureChannel) => void,
  ) {
    this.nodeId = nodeId;
    this.certificate = certificate;
    this.privateKey = privateKey;
    this.onSendPacket = onSendPacket;
    this.onCertVerify = onCertVerify;
    this.onEstablished = onEstablished;
  }

  getContext(peerId: number): HandshakeContext | undefined {
    return this.contexts.get(peerId);
  }

  initiateHandshake(targetNode: number): void {
    const clientRandom = generateRandom(CLIENT_RANDOM_SIZE);
    const ctx: HandshakeContext = {
      peerNodeId: targetNode,
      state: TlsState.HELLO_SENT,
      isClient: true,
      clientRandom,
    };
    this.contexts.set(targetNode, ctx);

    nodeLog(this.nodeId, `Initiating TLS handshake with Node ${targetNode}`);
    nodeLog(this.nodeId, `Sending ClientHello`);

    const payload = JSON.stringify({
      clientRandom: clientRandom.toString('base64'),
    });
    this.onSendPacket(targetNode, PacketType.CLIENT_HELLO, payload);
  }

  handleClientHello(fromNode: number, data: string): void {
    const { clientRandom } = JSON.parse(data);
    const serverRandom = generateRandom(SERVER_RANDOM_SIZE);

    nodeLog(this.nodeId, `Received ClientHello from Node ${fromNode}`);

    const ctx: HandshakeContext = {
      peerNodeId: fromNode,
      state: TlsState.HELLO_RECEIVED,
      isClient: false,
      clientRandom: Buffer.from(clientRandom, 'base64'),
      serverRandom,
    };
    this.contexts.set(fromNode, ctx);

    nodeLog(this.nodeId, `Sending ServerHello + Certificate`);

    const payload = JSON.stringify({
      serverRandom: serverRandom.toString('base64'),
      certificate: this.certificate,
    });
    this.onSendPacket(fromNode, PacketType.SERVER_HELLO, payload);
  }

  handleServerHello(fromNode: number, data: string): void {
    const ctx = this.contexts.get(fromNode);
    if (!ctx || ctx.state !== TlsState.HELLO_SENT) return;

    const { serverRandom, certificate } = JSON.parse(data);

    nodeLog(this.nodeId, `Received ServerHello from Node ${fromNode}`);

    ctx.serverRandom = Buffer.from(serverRandom, 'base64');
    ctx.peerCertificate = certificate;
    ctx.state = TlsState.CERT_VERIFYING;

    nodeLog(this.nodeId, `Verifying certificate with CA...`);
    this.onCertVerify(certificate, fromNode);
  }

  handleCertVerifyResult(peerId: number, valid: boolean): void {
    const ctx = this.contexts.get(peerId);
    if (!ctx || ctx.state !== TlsState.CERT_VERIFYING) return;

    if (!valid) {
      nodeLog(this.nodeId, `Certificate verification FAILED for Node ${peerId}. Aborting.`);
      this.contexts.delete(peerId);
      return;
    }

    nodeLog(this.nodeId, `Certificate for Node ${peerId}: VALID`);

    const premasterSecret = generateRandom(PREMASTER_SIZE);
    ctx.premasterSecret = premasterSecret;

    const encrypted = rsaEncrypt(premasterSecret, ctx.peerCertificate!.publicKey);

    nodeLog(this.nodeId, `Sending premaster secret (RSA-2048 encrypted)`);

    ctx.state = TlsState.PREMASTER_SENT;
    const payload = JSON.stringify({
      encryptedPremaster: encrypted.toString('base64'),
    });
    this.onSendPacket(peerId, PacketType.PREMASTER, payload);
  }

  handlePremaster(fromNode: number, data: string): void {
    const ctx = this.contexts.get(fromNode);
    if (!ctx || ctx.state !== TlsState.HELLO_RECEIVED) return;

    const { encryptedPremaster } = JSON.parse(data);
    const premasterSecret = rsaDecrypt(Buffer.from(encryptedPremaster, 'base64'), this.privateKey);
    ctx.premasterSecret = premasterSecret;

    nodeLog(this.nodeId, `Premaster decrypted, deriving session keys (HKDF)`);

    const sessionKeys = deriveSessionKeys(ctx.clientRandom!, ctx.serverRandom!, premasterSecret);
    ctx.sessionKeys = sessionKeys;
    ctx.secureChannel = new SecureChannel(sessionKeys);

    const finishedData = ctx.secureChannel.encrypt(Buffer.from('server-finished'));
    nodeLog(this.nodeId, `Sending Finished (AES-256-CBC encrypted)`);

    ctx.state = TlsState.ESTABLISHED;
    this.onSendPacket(fromNode, PacketType.FINISHED, JSON.stringify(finishedData));
  }

  handleFinished(fromNode: number, data: string): void {
    const ctx = this.contexts.get(fromNode);
    if (!ctx) return;

    if (ctx.isClient && ctx.state === TlsState.PREMASTER_SENT) {
      const sessionKeys = deriveSessionKeys(ctx.clientRandom!, ctx.serverRandom!, ctx.premasterSecret!);
      ctx.sessionKeys = sessionKeys;
      ctx.secureChannel = new SecureChannel(sessionKeys);

      const encrypted = JSON.parse(data);
      const decrypted = ctx.secureChannel.decrypt(encrypted);
      if (decrypted.toString() !== 'server-finished') {
        nodeLog(this.nodeId, `Finished verification FAILED for Node ${fromNode}`);
        return;
      }

      nodeLog(this.nodeId, `Received Finished, session ESTABLISHED`);

      const finishedData = ctx.secureChannel.encrypt(Buffer.from('client-finished'));
      nodeLog(this.nodeId, `Sending Finished to Node ${fromNode}`);
      this.onSendPacket(fromNode, PacketType.FINISHED, JSON.stringify(finishedData));

      ctx.state = TlsState.ESTABLISHED;
      this.onEstablished(fromNode, ctx.secureChannel);
    } else if (!ctx.isClient && ctx.state === TlsState.ESTABLISHED) {
      const encrypted = JSON.parse(data);
      const decrypted = ctx.secureChannel!.decrypt(encrypted);
      if (decrypted.toString() !== 'client-finished') {
        nodeLog(this.nodeId, `Finished verification FAILED for Node ${fromNode}`);
        return;
      }

      nodeLog(this.nodeId, `TLS session with Node ${fromNode}: ESTABLISHED`);
      this.onEstablished(fromNode, ctx.secureChannel!);
    }
  }

  isEstablished(peerId: number): boolean {
    const ctx = this.contexts.get(peerId);
    return ctx?.state === TlsState.ESTABLISHED && !!ctx.secureChannel;
  }

  getSecureChannel(peerId: number): SecureChannel | undefined {
    return this.contexts.get(peerId)?.secureChannel;
  }

  getSessionsList(): { peerId: number; state: string }[] {
    const list: { peerId: number; state: string }[] = [];
    for (const [peerId, ctx] of this.contexts) {
      list.push({ peerId, state: ctx.state });
    }
    return list;
  }
}
