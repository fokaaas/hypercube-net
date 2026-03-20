import { ChatPayload, AppDataPayload } from '../types';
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
