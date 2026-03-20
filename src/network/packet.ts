import * as crypto from 'crypto';
import { Packet, PacketType } from '../types';
import { PACKET_MAX_PAYLOAD } from '../utils/config';

export function fragmentMessage(
  src: number,
  dst: number,
  type: PacketType,
  data: string,
): Packet[] {
  const buf = Buffer.from(data, 'utf-8');
  const id = crypto.randomUUID();

  if (buf.length <= PACKET_MAX_PAYLOAD) {
    return [{
      id,
      src,
      dst,
      type,
      fragmentIndex: 0,
      totalFragments: 1,
      payload: buf.toString('base64'),
    }];
  }

  const totalFragments = Math.ceil(buf.length / PACKET_MAX_PAYLOAD);
  const packets: Packet[] = [];

  for (let i = 0; i < totalFragments; i++) {
    const start = i * PACKET_MAX_PAYLOAD;
    const end = Math.min(start + PACKET_MAX_PAYLOAD, buf.length);
    const chunk = buf.subarray(start, end);
    packets.push({
      id,
      src,
      dst,
      type,
      fragmentIndex: i,
      totalFragments,
      payload: chunk.toString('base64'),
    });
  }

  return packets;
}

export class PacketReassembler {
  private fragments: Map<string, Map<number, Packet>> = new Map();
  private totalCounts: Map<string, number> = new Map();

  addFragment(packet: Packet): string | null {
    const { id, fragmentIndex, totalFragments, payload } = packet;

    if (!this.fragments.has(id)) {
      this.fragments.set(id, new Map());
      this.totalCounts.set(id, totalFragments);
    }

    this.fragments.get(id)!.set(fragmentIndex, packet);

    if (this.fragments.get(id)!.size === totalFragments) {
      const frags = this.fragments.get(id)!;
      const buffers: Buffer[] = [];
      for (let i = 0; i < totalFragments; i++) {
        buffers.push(Buffer.from(frags.get(i)!.payload, 'base64'));
      }
      this.fragments.delete(id);
      this.totalCounts.delete(id);
      return Buffer.concat(buffers).toString('utf-8');
    }

    return null;
  }
}
