import { Worker } from 'worker_threads';
import * as path from 'path';
import * as readline from 'readline';
import { HypercubeRouter } from './network/router';
import { getTopologyString, getRoute } from './network/hypercube';
import { generateRSAKeyPair } from './crypto/keys';
import { systemLog } from './utils/logger';
import { NUM_NODES, DEMO_DELAY_MS } from './utils/config';
import { Certificate } from './types';

const router = new HypercubeRouter();
const nodeWorkers: Map<number, Worker> = new Map();
let caWorker: Worker;

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function waitForMessage(worker: Worker, type: string): Promise<any> {
  return new Promise((resolve) => {
    const handler = (msg: any) => {
      if (msg.type === type) {
        worker.removeListener('message', handler);
        resolve(msg);
      }
    };
    worker.on('message', handler);
  });
}

async function startCA(): Promise<Worker> {
  systemLog('Starting Certificate Authority...');
  const worker = new Worker(path.join(__dirname, 'ca', 'ca-worker.js'));
  await waitForMessage(worker, 'CA_READY');
  return worker;
}

async function requestCertFromCA(
  ca: Worker,
  nodeId: number,
  publicKey: string,
): Promise<Certificate> {
  const promise = waitForMessage(ca, 'CERT_SIGN_RES');
  ca.postMessage({ type: 'CERT_SIGN_REQ', nodeId, publicKey });
  const res = await promise;
  return res.certificate;
}

async function startNodes(ca: Worker): Promise<void> {
  const readyPromises: Promise<void>[] = [];

  for (let i = 0; i < NUM_NODES; i++) {
    const keyPair = generateRSAKeyPair();
    const cert = await requestCertFromCA(ca, i, keyPair.publicKey);

    const worker = new Worker(path.join(__dirname, 'node', 'node-worker.js'));

    const readyPromise = waitForMessage(worker, 'NODE_READY').then(() => {});
    readyPromises.push(readyPromise);

    worker.on('message', (msg: any) => {
      switch (msg.type) {
        case 'SEND_PACKET':
          router.routePacket(msg.packet, i);
          break;
        case 'CERT_VERIFY_REQ':
          ca.postMessage(msg);
          break;
        case 'NODE_READY':
          break;
        case 'STATUS_RES':
          console.log(`\n  Node ${msg.nodeId}: ${msg.sessions.length} sessions`);
          for (const s of msg.sessions) {
            console.log(`    -> Node ${s.peerId}: ${s.state}`);
          }
          break;
      }
    });

    ca.on('message', (caMsg: any) => {
      if (caMsg.type === 'CERT_VERIFY_RES' && caMsg.fromNode === i) {
        worker.postMessage(caMsg);
      }
    });

    router.registerWorker(i, worker);
    nodeWorkers.set(i, worker);

    worker.postMessage({
      type: 'INIT',
      nodeId: i,
      certificate: cert,
      privateKey: keyPair.privateKey,
    });
  }

  await Promise.all(readyPromises);
  systemLog(`All ${NUM_NODES} nodes started`);
}

function waitForEstablished(nodeId: number): Promise<void> {
  return new Promise((resolve) => {
    const worker = nodeWorkers.get(nodeId)!;
    const check = () => {
      worker.postMessage({ type: 'STATUS' });
    };
    const handler = (msg: any) => {
      if (msg.type === 'STATUS_RES') {
        const established = msg.sessions.some((s: any) => s.state === 'ESTABLISHED');
        if (established) {
          worker.removeListener('message', handler);
          resolve();
        } else {
          setTimeout(check, 200);
        }
      }
    };
    worker.on('message', handler);
    setTimeout(check, 500);
  });
}

async function runDemo(): Promise<void> {
  console.log('\n=== TLS/SSL Handshake over 3D Hypercube Network ===\n');

  caWorker = await startCA();

  await startNodes(caWorker);

  await delay(DEMO_DELAY_MS);
  console.log('\n[System] === Hypercube Topology ===');
  console.log(getTopologyString());

  await delay(DEMO_DELAY_MS);
  console.log('\n[System] === Demo 1: TLS Handshake (Node 0 -> Node 7) ===');
  const route07 = getRoute(0, 7);
  systemLog(`Route: ${route07.join(' -> ')}`);

  nodeWorkers.get(0)!.postMessage({ type: 'START_HANDSHAKE', targetNode: 7 });
  await waitForEstablished(0);
  await delay(DEMO_DELAY_MS);

  console.log('\n[System] === Demo 2: Encrypted Chat ===');
  nodeWorkers.get(0)!.postMessage({
    type: 'SEND_CHAT',
    targetNode: 7,
    message: 'Hello from Node 0!',
  });
  await delay(DEMO_DELAY_MS * 3);

  console.log('\n[System] === Demo 3: Encrypted File Transfer ===');
  const route35 = getRoute(3, 5);
  systemLog(`Route: ${route35.join(' -> ')}`);

  nodeWorkers.get(3)!.postMessage({
    type: 'SEND_FILE',
    targetNode: 5,
    fileName: 'sample.txt',
    content: 'This is a sample file content for the TLS/SSL demo.\nIt demonstrates encrypted file transfer over a 3D hypercube network.\nEach packet is fragmented, encrypted with AES-256-CBC, and verified with HMAC.\nThe routing follows XOR-based greedy forwarding through intermediate nodes.',
  });
  await waitForEstablished(3);
  await delay(DEMO_DELAY_MS * 3);

  console.log('\n[System] === Demo complete. Starting interactive CLI ===');
  console.log('Commands: chat <src> <dst> <message> | file <src> <dst> <text> | status | quit\n');
}

async function startCLI(): Promise<void> {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });

  const prompt = () => {
    rl.question('> ', async (line) => {
      const parts = line.trim().split(/\s+/);
      const cmd = parts[0]?.toLowerCase();

      switch (cmd) {
        case 'chat': {
          const src = parseInt(parts[1]);
          const dst = parseInt(parts[2]);
          const message = parts.slice(3).join(' ').replace(/^"|"$/g, '');
          if (isNaN(src) || isNaN(dst) || src < 0 || src >= NUM_NODES || dst < 0 || dst >= NUM_NODES) {
            console.log('Usage: chat <src 0-7> <dst 0-7> <message>');
            break;
          }
          nodeWorkers.get(src)!.postMessage({
            type: 'SEND_CHAT',
            targetNode: dst,
            message,
          });
          break;
        }
        case 'file': {
          const src = parseInt(parts[1]);
          const dst = parseInt(parts[2]);
          const text = parts.slice(3).join(' ').replace(/^"|"$/g, '');
          if (isNaN(src) || isNaN(dst) || src < 0 || src >= NUM_NODES || dst < 0 || dst >= NUM_NODES) {
            console.log('Usage: file <src 0-7> <dst 0-7> <text>');
            break;
          }
          nodeWorkers.get(src)!.postMessage({
            type: 'SEND_FILE',
            targetNode: dst,
            fileName: 'transfer.txt',
            content: text,
          });
          break;
        }
        case 'status': {
          console.log('\n--- Node Status ---');
          for (let i = 0; i < NUM_NODES; i++) {
            nodeWorkers.get(i)!.postMessage({ type: 'STATUS' });
          }
          await delay(500);
          console.log('');
          break;
        }
        case 'quit':
        case 'exit': {
          systemLog('Shutting down...');
          rl.close();
          await shutdown();
          return;
        }
        default:
          if (cmd) {
            console.log('Commands: chat <src> <dst> <message> | file <src> <dst> <text> | status | quit');
          }
      }

      setTimeout(prompt, 300);
    });
  };

  prompt();
}

async function shutdown(): Promise<void> {
  systemLog('Terminating workers...');
  for (const [, worker] of nodeWorkers) {
    await worker.terminate();
  }
  if (caWorker) {
    await caWorker.terminate();
  }
  systemLog('All workers terminated. Goodbye!');
  process.exit(0);
}

process.on('SIGINT', async () => {
  console.log('');
  await shutdown();
});

async function main(): Promise<void> {
  await runDemo();
  await startCLI();
}

main().catch((err) => {
  console.error('Fatal error:', err);
  process.exit(1);
});
