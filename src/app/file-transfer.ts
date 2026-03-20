import { FilePayload, AppDataPayload } from '../types';
import { SecureChannel } from '../tls/session';

export function encodeFileTransfer(
  from: number,
  fileName: string,
  content: string,
  channel: SecureChannel,
): string {
  const payload: AppDataPayload = {
    appType: 'FILE',
    data: {
      from,
      fileName,
      content: Buffer.from(content).toString('base64'),
    } as FilePayload,
  };
  const encrypted = channel.encrypt(Buffer.from(JSON.stringify(payload)));
  return JSON.stringify(encrypted);
}
