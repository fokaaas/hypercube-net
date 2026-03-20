import { parentPort } from 'worker_threads';
import {
  Packet, PacketType, Certificate, NodeInitMessage,
  CertVerifyRequest, StartHandshakeMessage,
  ChatMessage as ChatCmd, FileTransferMessage,
} from '../types';
import { TlsHandshakeManager } from '../tls/handshake';
import { SecureChannel } from '../tls/session';
import { PacketReassembler, fragmentMessage } from '../network/packet';
import { getNextHop } from '../network/hypercube';
import { encodeChatMessage } from '../app/chat';
import { encodeFileTransfer } from '../app/file-transfer';
import { nodeLog } from '../utils/logger';
import * as crypto from 'crypto';

if (!parentPort) {
  throw new Error('node-worker must be run as a worker thread');
}

let nodeId: number;
let certificate: Certificate;
let privateKey: string;
let handshakeManager: TlsHandshakeManager;
const reassembler = new PacketReassembler();

const pendingMessages: Map<number, Array<{ type: 'CHAT' | 'FILE'; data: any }>> = new Map();

function sendPackets(dst: number, type: PacketType, data: string): void {
  const packets = fragmentMessage(nodeId, dst, type, data);
  if (packets.length > 1) {
    nodeLog(nodeId, `Sending ${type} (${packets.length} fragments)`);
  }
  for (const packet of packets) {
    parentPort!.postMessage({ type: 'SEND_PACKET', packet });
  }
}

function requestCertVerify(cert: Certificate, peerId: number): void {
  const req: CertVerifyRequest = {
    type: 'CERT_VERIFY_REQ',
    requestId: crypto.randomUUID(),
    certificate: cert,
    fromNode: nodeId,
  };
  parentPort!.postMessage(req);
  certVerifyCallbacks.set(req.requestId, peerId);
}

const certVerifyCallbacks: Map<string, number> = new Map();

function onEstablished(peerId: number, _channel: SecureChannel): void {
  const pending = pendingMessages.get(peerId);
  if (pending) {
    for (const msg of pending) {
      if (msg.type === 'CHAT') {
        sendChatMessage(peerId, msg.data.message);
      } else if (msg.type === 'FILE') {
        sendFileTransfer(peerId, msg.data.fileName, msg.data.content);
      }
    }
    pendingMessages.delete(peerId);
  }
}

function sendChatMessage(targetNode: number, message: string): void {
  const channel = handshakeManager.getSecureChannel(targetNode);
  if (!channel) return;

  nodeLog(nodeId, `Sending chat to Node ${targetNode}: "${message}"`);
  const encrypted = encodeChatMessage(nodeId, message, channel);
  sendPackets(targetNode, PacketType.APP_DATA, encrypted);
}

function sendFileTransfer(targetNode: number, fileName: string, content: string): void {
  const channel = handshakeManager.getSecureChannel(targetNode);
  if (!channel) return;

  nodeLog(nodeId, `Sending file "${fileName}" to Node ${targetNode}`);
  const encrypted = encodeFileTransfer(nodeId, fileName, content, channel);
  sendPackets(targetNode, PacketType.APP_DATA, encrypted);
}

function handleAppData(fromNode: number, data: string): void {
  const channel = handshakeManager.getSecureChannel(fromNode);
  if (!channel) {
    nodeLog(nodeId, `No secure channel with Node ${fromNode}, dropping APP_DATA`);
    return;
  }

  const encrypted = JSON.parse(data);
  const decrypted = channel.decrypt(encrypted);
  const appData = JSON.parse(decrypted.toString());

  if (appData.appType === 'CHAT') {
    const chat = appData.data;
    nodeLog(nodeId, `Received chat from Node ${chat.from}: "${chat.message}"`);
  } else if (appData.appType === 'FILE') {
    const file = appData.data;
    const contentSize = Buffer.from(file.content, 'base64').length;
    nodeLog(nodeId, `Received file "${file.fileName}" from Node ${file.from} (${contentSize} bytes)`);
  }
}

function handlePacket(packet: Packet): void {
  if (packet.dst !== nodeId) {
    const nextHop = getNextHop(nodeId, packet.dst);
    nodeLog(nodeId, `Forwarding packet to Node ${nextHop}`);
    parentPort!.postMessage({ type: 'SEND_PACKET', packet });
    return;
  }

  const message = reassembler.addFragment(packet);
  if (!message) return;

  switch (packet.type) {
    case PacketType.CLIENT_HELLO:
      handshakeManager.handleClientHello(packet.src, message);
      break;
    case PacketType.SERVER_HELLO:
      handshakeManager.handleServerHello(packet.src, message);
      break;
    case PacketType.PREMASTER:
      handshakeManager.handlePremaster(packet.src, message);
      break;
    case PacketType.FINISHED:
      handshakeManager.handleFinished(packet.src, message);
      break;
    case PacketType.APP_DATA:
      handleAppData(packet.src, message);
      break;
  }
}

parentPort.on('message', (msg: any) => {
  switch (msg.type) {
    case 'INIT': {
      const init = msg as NodeInitMessage;
      nodeId = init.nodeId;
      certificate = init.certificate;
      privateKey = init.privateKey;

      handshakeManager = new TlsHandshakeManager(
        nodeId,
        certificate,
        privateKey,
        sendPackets,
        requestCertVerify,
        onEstablished,
      );

      nodeLog(nodeId, `Started`);
      parentPort!.postMessage({ type: 'NODE_READY', nodeId });
      break;
    }
    case 'ROUTE_PACKET': {
      handlePacket(msg.packet);
      break;
    }
    case 'CERT_VERIFY_RES': {
      const peerId = certVerifyCallbacks.get(msg.requestId);
      if (peerId !== undefined) {
        certVerifyCallbacks.delete(msg.requestId);
        handshakeManager.handleCertVerifyResult(peerId, msg.valid);
      }
      break;
    }
    case 'START_HANDSHAKE': {
      const cmd = msg as StartHandshakeMessage;
      handshakeManager.initiateHandshake(cmd.targetNode);
      break;
    }
    case 'SEND_CHAT': {
      const chat = msg as ChatCmd;
      if (handshakeManager.isEstablished(chat.targetNode)) {
        sendChatMessage(chat.targetNode, chat.message);
      } else {
        if (!pendingMessages.has(chat.targetNode)) {
          pendingMessages.set(chat.targetNode, []);
        }
        pendingMessages.get(chat.targetNode)!.push({
          type: 'CHAT',
          data: { message: chat.message },
        });
        if (!handshakeManager.getContext(chat.targetNode)) {
          handshakeManager.initiateHandshake(chat.targetNode);
        }
      }
      break;
    }
    case 'SEND_FILE': {
      const file = msg as FileTransferMessage;
      if (handshakeManager.isEstablished(file.targetNode)) {
        sendFileTransfer(file.targetNode, file.fileName, file.content);
      } else {
        if (!pendingMessages.has(file.targetNode)) {
          pendingMessages.set(file.targetNode, []);
        }
        pendingMessages.get(file.targetNode)!.push({
          type: 'FILE',
          data: { fileName: file.fileName, content: file.content },
        });
        if (!handshakeManager.getContext(file.targetNode)) {
          handshakeManager.initiateHandshake(file.targetNode);
        }
      }
      break;
    }
    case 'STATUS': {
      parentPort!.postMessage({
        type: 'STATUS_RES',
        nodeId,
        sessions: handshakeManager.getSessionsList(),
      });
      break;
    }
  }
});
