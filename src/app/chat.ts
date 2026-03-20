import { ChatPayload, EncryptedPayload, AppDataPayload } from '../types';
import { SecureChannel } from '../tls/session';

export function encodeChatMessage(
  from: number,
  message: string,
  channel: SecureChannel,
): string {
  const payload: AppDataPayload = {
    appType: 'CHAT',
    data: { from, message } as ChatPayload,
  };
  const encrypted = channel.encrypt(Buffer.from(JSON.stringify(payload)));
  return JSON.stringify(encrypted);
}

export function decodeChatMessage(
  encryptedData: string,
  channel: SecureChannel,
): ChatPayload {
  const encrypted: EncryptedPayload = JSON.parse(encryptedData);
  const decrypted = channel.decrypt(encrypted);
  const appData: AppDataPayload = JSON.parse(decrypted.toString());
  return appData.data as ChatPayload;
}
