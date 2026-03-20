export function log(prefix: string, message: string): void {
  const timestamp = new Date().toISOString().slice(11, 23);
  console.log(`[${timestamp}] [${prefix}] ${message}`);
}

export function nodeLog(nodeId: number, message: string): void {
  log(`Node ${nodeId}`, message);
}

export function caLog(message: string): void {
  log('CA', message);
}

export function routerLog(message: string): void {
  log('Router', message);
}

export function systemLog(message: string): void {
  log('System', message);
}
