import { Worker } from 'worker_threads';
import { Packet } from '../types';
import { getNextHop, getRoute } from './hypercube';
import { routerLog } from '../utils/logger';

export class HypercubeRouter {
  private workers: Map<number, Worker> = new Map();

  registerWorker(nodeId: number, worker: Worker): void {
    this.workers.set(nodeId, worker);
  }

  routePacket(packet: Packet, fromNode: number): void {
    const { dst } = packet;

    if (fromNode === dst) {
      this.deliverToWorker(dst, packet);
      return;
    }

    const nextHop = getNextHop(fromNode, dst);
    const route = getRoute(fromNode, dst);
    const totalHops = route.length - 1;
    const currentHop = route.indexOf(nextHop);

    routerLog(`Packet ${packet.src}->${dst} (${packet.type}${packet.totalFragments > 1 ? ` frag ${packet.fragmentIndex + 1}/${packet.totalFragments}` : ''}): forwarding to Node ${nextHop} (hop ${currentHop}/${totalHops})`);

    this.deliverToWorker(nextHop, packet);
  }

  private deliverToWorker(nodeId: number, packet: Packet): void {
    const worker = this.workers.get(nodeId);
    if (worker) {
      worker.postMessage({ type: 'ROUTE_PACKET', packet });
    } else {
      routerLog(`ERROR: No worker for Node ${nodeId}`);
    }
  }
}
