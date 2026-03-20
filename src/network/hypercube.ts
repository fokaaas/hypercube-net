import { HYPERCUBE_DIMENSIONS, NUM_NODES } from '../utils/config';

export function getNeighbors(nodeId: number): number[] {
  const neighbors: number[] = [];
  for (let d = 0; d < HYPERCUBE_DIMENSIONS; d++) {
    neighbors.push(nodeId ^ (1 << d));
  }
  return neighbors;
}

export function getNextHop(current: number, destination: number): number {
  if (current === destination) return current;
  const diff = current ^ destination;
  const lowestBit = diff & (-diff);
  return current ^ lowestBit;
}

export function getRoute(src: number, dst: number): number[] {
  const route: number[] = [src];
  let current = src;
  while (current !== dst) {
    current = getNextHop(current, dst);
    route.push(current);
  }
  return route;
}

export function nodeBinary(nodeId: number): string {
  return nodeId.toString(2).padStart(HYPERCUBE_DIMENSIONS, '0');
}

export function getTopologyString(): string {
  const lines: string[] = [];
  for (let i = 0; i < NUM_NODES; i++) {
    const neighbors = getNeighbors(i);
    lines.push(`  Node ${i} (${nodeBinary(i)}) <-> ${neighbors.join(', ')}`);
  }
  return lines.join('\n');
}
