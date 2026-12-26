/** Messages exchanged between the Gmail content script and the side panel. */

export interface GmailMessageRef {
  /** Gmail's permanent message id, e.g. "msg-f:1780954093844218223". */
  permId: string | null;
  /** Legacy hex id used by older "Show original" URLs. */
  legacyId: string | null;
  fromName: string;
  fromEmail: string;
  subject: string;
}

export interface GmailState {
  accountIndex: string;
  messages: GmailMessageRef[];
}

export type PanelRequest =
  | { type: 'unmask:get-state' }
  | { type: 'unmask:fetch-raw'; message: GmailMessageRef }
  /** Outline the part of the open email a finding refers to; target null clears it. */
  | { type: 'unmask:highlight'; message: GmailMessageRef; target: import('./highlight').HighlightTarget | null }
  /** Open Gmail's own "Report phishing" for this message; Gmail then asks the user to confirm. */
  | { type: 'unmask:report-phishing'; message: GmailMessageRef }
  /** The panel's online checks changed the verdict: the banner must say the same. */
  | { type: 'unmask:report-updated'; message: GmailMessageRef; report: import('../core/types').Report }
  /** How many inbox rows the page shows and how many have a Peek button. */
  | { type: 'unmask:inbox-status' };

export interface InboxStatus {
  rows: number;
  peekButtons: number;
  peekEnabled: boolean;
}

export type ReportPhishingResponse = { ok: true } | { ok: false; error: string };

export type FetchRawResponse =
  | { ok: true; raw: string; via: string }
  | { ok: false; error: string; /** What each URL attempt returned, for the "technical details" box. */ attempts?: { label: string; outcome: string }[] };

/** Content script → background: fetch a Gmail URL with extension privileges (no CORS) when the page fetch fails. */
export interface BackgroundFetchRequest {
  type: 'unmask:bg-fetch';
  url: string;
}
export type BackgroundFetchResponse =
  | { ok: true; status: number; finalUrl: string; contentType: string; body: string }
  | { ok: false; error: string };

/** Broadcast by the content script whenever the open email changes. */
export interface StateChanged {
  type: 'unmask:state-changed';
  state: GmailState;
}

/** Side panel → background: trace a link's redirects with the built-in tracer. */
export interface TraceRequest {
  type: 'unmask:trace';
  url: string;
}
export type TraceResponse = { ok: true; result: import('../integrations/trace').TraceResult } | { ok: false; error: string };

/** Content script → background: a private urlscan.io scan of a link, for "Preview safely" in the click warning. */
export interface PreviewLinkRequest {
  type: 'unmask:preview-link';
  url: string;
}
export type PreviewLinkResponse = { ok: true; image: string; finalUrl: string | null; malicious: boolean; reportUrl: string } | { ok: false; error: string; reportUrl?: string };

/** Content script → background: open the side panel for this tab (from a click in Gmail). */
export interface OpenPanelRequest {
  type: 'unmask:open-panel';
  /** Show this message in the panel without it being opened in Gmail ("Read it safely"). */
  peek?: GmailMessageRef;
}

/** Kept in session storage between the click in Gmail and the panel loading. */
export const PEEK_KEY = 'unmask:peek';
export interface PendingPeek {
  tabId: number;
  ref: GmailMessageRef;
  at: number;
}

/** Content script → background (→ offscreen document): analyze an email where the page blocks HTML parsing. */
export interface AnalyzeRequest {
  type: 'unmask:analyze';
  raw: string;
  history?: import('../analyzers/history').SenderHistory;
  protection?: import('../analyzers/protection').ProtectionList;
  radar?: import('../analyzers/radar').RadarFeed;
}
export type AnalyzeResponse = { ok: true; report: import('../core/types').Report } | { ok: false; error: string };
