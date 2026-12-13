import { ConnectorError } from '../connector.js';

const BEFORE_SEND = new Set(['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'ECONNRESET_BEFORE', 'ERR_INVALID_URL', 'UND_ERR_CONNECT_TIMEOUT']);

/**
 * fetch with a deadline, classifying failures by whether the request may have reached the server.
 * Connection refused or DNS failure: before_send (nothing was sent). Anything else after the request
 * was written (timeout, reset, 5xx): after_send, which the gateway treats as unknown for writes.
 */
export async function send(url: string, init: RequestInit, timeoutMs: number): Promise<{ status: number; body: unknown; headers: Headers }> {
  let res: Response;
  try {
    res = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
  } catch (e) {
    const code = (e as { cause?: { code?: string } }).cause?.code ?? '';
    if (BEFORE_SEND.has(code)) throw new ConnectorError('before_send', code);
    const timedOut = (e as { name?: string }).name === 'TimeoutError' || /timeout|aborted/i.test(String(e));
    throw new ConnectorError('after_send', code || 'fetch failed', timedOut);
  }
  const text = await res.text().catch(() => '');
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  return { status: res.status, body, headers: res.headers };
}
