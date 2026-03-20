export enum TlsState {
  IDLE = 'IDLE',
  HELLO_SENT = 'HELLO_SENT',
  HELLO_RECEIVED = 'HELLO_RECEIVED',
  CERT_VERIFYING = 'CERT_VERIFYING',
  PREMASTER_SENT = 'PREMASTER_SENT',
  PREMASTER_RECEIVED = 'PREMASTER_RECEIVED',
  ESTABLISHED = 'ESTABLISHED',
}

export interface Certificate {
  subject: string;
  issuer: string;
  serial: string;
  validFrom: string;
  validTo: string;
  publicKey: string;
  signature?: string;
}

export interface SessionKeys {
  aesKey: Buffer;
  hmacKey: Buffer;
  iv: Buffer;
}

export interface Packet {
  id: string;
  src: number;
  dst: number;
  type: PacketType;
  fragmentIndex: number;
  totalFragments: number;
  payload: string;
}

export enum PacketType {
  CLIENT_HELLO = 'CLIENT_HELLO',
  SERVER_HELLO = 'SERVER_HELLO',
  CERT_VERIFY_REQ = 'CERT_VERIFY_REQ',
  CERT_VERIFY_RES = 'CERT_VERIFY_RES',
  PREMASTER = 'PREMASTER',
  FINISHED = 'FINISHED',
  APP_DATA = 'APP_DATA',
  CHAT = 'CHAT',
  FILE_TRANSFER = 'FILE_TRANSFER',
}

export interface WorkerMessage {
  type: string;
  data: any;
}

export interface RoutePacketMessage {
  type: 'ROUTE_PACKET';
  packet: Packet;
}

export interface SendPacketMessage {
  type: 'SEND_PACKET';
  packet: Packet;
}

export interface CertSignRequest {
  type: 'CERT_SIGN_REQ';
  nodeId: number;
  publicKey: string;
}

export interface CertSignResponse {
  type: 'CERT_SIGN_RES';
  nodeId: number;
  certificate: Certificate;
}

export interface CertVerifyRequest {
  type: 'CERT_VERIFY_REQ';
  requestId: string;
  certificate: Certificate;
  fromNode: number;
}

export interface CertVerifyResponse {
  type: 'CERT_VERIFY_RES';
  requestId: string;
  valid: boolean;
  fromNode: number;
}

export interface NodeInitMessage {
  type: 'INIT';
  nodeId: number;
  certificate: Certificate;
  privateKey: string;
}

export interface StartHandshakeMessage {
  type: 'START_HANDSHAKE';
  targetNode: number;
}

export interface ChatMessage {
  type: 'SEND_CHAT';
  targetNode: number;
  message: string;
}

export interface FileTransferMessage {
  type: 'SEND_FILE';
  targetNode: number;
  fileName: string;
  content: string;
}

export interface StatusMessage {
  type: 'STATUS';
}

export interface StatusResponse {
  type: 'STATUS_RES';
  nodeId: number;
  sessions: { peerId: number; state: string }[];
}

export interface EncryptedPayload {
  ciphertext: string;
  hmac: string;
}

export interface AppDataPayload {
  appType: 'CHAT' | 'FILE';
  data: any;
}

export interface ChatPayload {
  from: number;
  message: string;
}

export interface FilePayload {
  from: number;
  fileName: string;
  content: string;
}
