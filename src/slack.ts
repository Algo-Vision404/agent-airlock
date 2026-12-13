/**
 * Slack: announcing approval requests (chat.postMessage) and verifying Slack's signed interaction requests.
 * Signature scheme as implemented in Slack's own Bolt framework (src/receivers/verify-request.ts):
 * HMAC-SHA256 over `v0:{X-Slack-Request-Timestamp}:{raw body}` with the app's signing secret, hex, header
 * `X-Slack-Signature: v0=<hex>`, and a five-minute window on the timestamp.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import type { ApprovalDisplay, ApprovalNotice, ApprovalNotifier } from './approvals.js';

export function verifySlackSignature(signingSecret: string, rawBody: string, timestamp: string | undefined, signature: string | undefined, nowSec = Math.floor(Date.now() / 1000)): boolean {
  if (!signingSecret || !timestamp || !signature || !/^\d{1,12}$/.test(timestamp)) return false;
  if (Math.abs(nowSec - Number(timestamp)) > 300) return false; // stale or from the future: replay window closed
  const [version, hash] = signature.split('=');
  if (version !== 'v0' || !hash || !/^[0-9a-f]{64}$/.test(hash)) return false;
  const ours = createHmac('sha256', signingSecret).update(`v0:${timestamp}:${rawBody}`).digest();
  return timingSafeEqual(ours, Buffer.from(hash, 'hex'));
}

/** Slack mrkdwn needs &, < and > escaped. Everything else is shown as is inside code blocks. */
export function slackEscape(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export const APPROVE_ACTION = 'airlock_approve';
export const REJECT_ACTION = 'airlock_reject';

export function approvalBlocks(d: ApprovalDisplay, link: string): unknown[] {
  const e = slackEscape;
  const amount = d.amount ? `${(d.amount.minor / 100).toFixed(2)} ${d.amount.currency} (${d.amount.minor} minor units)` : 'n/a';
  const reason = {
    policy: 'Policy requires a human for this action.',
    differs_from_earlier: 'This differs from an earlier action on the same target in this task.',
    cross_task_resource: 'Another task already acted on this resource.',
    repeat: 'The agent asks to repeat an action that already succeeded.',
  }[d.reason];
  const blocks: unknown[] = [
    { type: 'header', text: { type: 'plain_text', text: `Approval needed: ${d.tool}` } },
    {
      type: 'section',
      fields: [
        { type: 'mrkdwn', text: `*Amount*\n${e(amount)}` },
        { type: 'mrkdwn', text: `*Customer*\n${e(d.customer ?? 'unknown')}` },
        { type: 'mrkdwn', text: `*${e(d.resource.kind)}*\n${e(d.resource.id)}` },
        { type: 'mrkdwn', text: `*Why*\n${e(reason)}` },
        { type: 'mrkdwn', text: `*Requested by*\nagent ${e(d.requested_by.agent)} for ${e(d.requested_by.initiator_login ?? d.requested_by.initiator)}` },
        { type: 'mrkdwn', text: `*Expires*\n${e(d.expires_at)}` },
      ],
    },
    { type: 'section', text: { type: 'mrkdwn', text: `*Exact arguments that will be sent*\n\`\`\`${e(d.args_canonical)}\`\`\`` } },
    { type: 'section', text: { type: 'mrkdwn', text: `*Resource now*\n\`\`\`${e(JSON.stringify(d.resource.facts))}\`\`\`` } },
  ];
  if (d.earlier)
    blocks.push({ type: 'section', text: { type: 'mrkdwn', text: `*Earlier action* ${e(d.earlier.state)} at ${e(d.earlier.at)}\n\`\`\`${e(d.earlier.args_canonical ?? '(arguments not available)')}\`\`\`` } });
  blocks.push({
    type: 'actions',
    elements: [
      { type: 'button', action_id: APPROVE_ACTION, style: 'primary', text: { type: 'plain_text', text: 'Approve' }, value: d.approval_id,
        confirm: { title: { type: 'plain_text', text: 'Approve?' }, text: { type: 'plain_text', text: `Send ${d.tool} with the arguments shown.` },
                   confirm: { type: 'plain_text', text: 'Approve' }, deny: { type: 'plain_text', text: 'Cancel' } } },
      { type: 'button', action_id: REJECT_ACTION, style: 'danger', text: { type: 'plain_text', text: 'Reject' }, value: d.approval_id },
      { type: 'button', action_id: 'airlock_open', text: { type: 'plain_text', text: 'Open in browser' }, url: link },
    ],
  });
  return blocks;
}

export interface SlackNotifierOptions {
  botToken: string;
  /** Slack Web API base. Tests point it at a mock. */
  apiBase?: string;
  channelFor(tenant: string): string | undefined;
  /** Public base URL of the approver web page. */
  approvalsUrl: string;
  fetchImpl?: typeof fetch;
}

/**
 * Posts approval requests to the tenant's approval channel. The message carries personal data (customer,
 * arguments) to Slack: approvers need it to decide. Tenants choose whether to enable this.
 */
export class SlackNotifier implements ApprovalNotifier {
  constructor(private readonly o: SlackNotifierOptions) {}
  async approvalRequested(n: ApprovalNotice): Promise<void> {
    const channel = this.o.channelFor(n.tenant);
    if (!channel) return;
    const link = `${this.o.approvalsUrl.replace(/\/$/, '')}/approvals/${n.approvalId}`;
    const res = await (this.o.fetchImpl ?? fetch)(`${this.o.apiBase ?? 'https://slack.com/api'}/chat.postMessage`, {
      method: 'POST',
      headers: { 'content-type': 'application/json; charset=utf-8', authorization: `Bearer ${this.o.botToken}` },
      body: JSON.stringify({ channel, text: `Approval needed: ${n.display.tool}`, blocks: approvalBlocks(n.display, link) }),
      signal: AbortSignal.timeout(5000),
    });
    const body = (await res.json().catch(() => ({}))) as { ok?: boolean; error?: string };
    if (!res.ok || !body.ok) throw new Error(`slack chat.postMessage failed: ${body.error ?? res.status}`);
  }
}
