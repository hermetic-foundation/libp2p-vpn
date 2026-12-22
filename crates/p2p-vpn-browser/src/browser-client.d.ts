import type * as Wasm from './p2p_vpn_browser.js';

export interface BrowserClientOptions {
  fetch?: typeof fetch;
  discoveryEndpoint?: string;
  pairingEndpoint?: string;
  pairingLanEndpoint?: string;
  advertisementEndpoint?: string;
}

export interface BrowserJoinOptions {
  code: string;
  scoped?: boolean;
  network?: string;
  address?: string;
  hostname?: string;
  onPending?: () => void;
  pairing?: Wasm.BrowserPairing;
  signal?: AbortSignal;
}

export type BrowserApprovedPeer =
  | { candidate: Wasm.BrowserVpn; configJson: string; checkpointApproval?: never }
  | { candidate: Wasm.BrowserVpn; checkpointApproval: true; configJson?: never };

export class BrowserClient {
  constructor(bindings: {
    BrowserVpn: typeof Wasm.BrowserVpn;
    BrowserPairing: typeof Wasm.BrowserPairing;
    BrowserMemberRecovery: typeof Wasm.BrowserMemberRecovery;
    pairing_code_v1_scoped_locator: typeof Wasm.pairing_code_v1_scoped_locator;
    pairing_code_v2_global_locator: typeof Wasm.pairing_code_v2_global_locator;
  }, options?: BrowserClientOptions);
  join(options: BrowserJoinOptions): Promise<BrowserApprovedPeer>;
  openApprovedPeer(artifacts: unknown, enrollment: Wasm.BrowserPairing | Wasm.BrowserOfflineEnrollment): Promise<BrowserApprovedPeer>;
  explicitPeer(config: string, address: string): Wasm.BrowserVpn;
  createMember(config: string, target: string, signal?: AbortSignal): Promise<{
    candidate: Wasm.BrowserVpn;
    plan?: string;
    source?: string;
  }>;
  memberPlan(peer: Wasm.BrowserVpn): string | undefined;
  memberFailureAction(peer: Wasm.BrowserVpn, options?: { incoming?: boolean }): 'keep' | 'close' | 'listen' | 'recover';
  connectMember(peer: Wasm.BrowserVpn, options?: {
    plan?: string;
    discover?: boolean;
    source?: string;
    signal?: AbortSignal;
    onFailure?: (error: Error) => void;
  }): Promise<string>;
  recover(peer: Wasm.BrowserVpn, trigger: 'loss' | 'demand' | 'network', plan?: string, options?: {
    attemptedSource?: string;
    signal?: AbortSignal;
    onFailure?: (error: Error) => void;
  }): Promise<string | null>;
  networkChanged(peer: Wasm.BrowserVpn): void;
  maintain(peer: Wasm.BrowserVpn, options?: {
    plan?: string;
    signal?: AbortSignal;
    wake?: () => void;
    onPublicationFailure?: (error: Error) => void;
  }): Promise<number | undefined>;
  prepareIngress(options?: {
    relay?: string;
    checkpoint?: boolean;
    signal?: AbortSignal;
  }): Promise<{ relay_lease_id: string; relay_entrance: string; native_alias: string }>;
  importScopedCheckpoint(bundle: string, passphrase: string, signal?: AbortSignal): Promise<Wasm.BrowserVpn>;
  startPublication(peer: Wasm.BrowserVpn): Promise<void>;
  stopPublication(peer: Wasm.BrowserVpn): void;
  releaseLease(lease?: { id: string }, options?: { keepalive?: boolean }): Promise<void>;
  releasePeer(peer: Wasm.BrowserVpn): Promise<void>;
  suspend(peer: Wasm.BrowserVpn): Promise<void> | undefined;
  forgetPeer(peer?: Wasm.BrowserVpn): Promise<void>;
}
