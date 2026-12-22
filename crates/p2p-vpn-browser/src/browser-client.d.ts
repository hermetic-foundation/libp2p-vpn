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
  pairing?: BrowserPairing;
  signal?: AbortSignal;
}

export type BrowserApprovedPeer =
  | { candidate: BrowserVpn; configJson: string; checkpointApproval?: never }
  | { candidate: BrowserVpn; checkpointApproval: true; configJson?: never };

export class BrowserClient {
  constructor(bindings: {
    BrowserVpn: typeof BrowserVpn;
    BrowserPairing: typeof BrowserPairing;
    BrowserMemberRecovery: typeof BrowserMemberRecovery;
    pairing_code_v1_scoped_locator: typeof pairing_code_v1_scoped_locator;
    pairing_code_v2_global_locator: typeof pairing_code_v2_global_locator;
  }, options?: BrowserClientOptions);
  join(options: BrowserJoinOptions): Promise<BrowserApprovedPeer>;
  openApprovedPeer(artifacts: unknown, enrollment: BrowserPairing | BrowserOfflineEnrollment): Promise<BrowserApprovedPeer>;
  explicitPeer(config: string, address: string): BrowserVpn;
  createMember(config: string, target: string, signal?: AbortSignal): Promise<{
    candidate: BrowserVpn;
    plan?: string;
    source?: string;
  }>;
  memberPlan(peer: BrowserVpn): string | undefined;
  connectMember(peer: BrowserVpn, options?: {
    plan?: string;
    discover?: boolean;
    source?: string;
    signal?: AbortSignal;
    onFailure?: (error: Error) => void;
  }): Promise<string>;
  recover(peer: BrowserVpn, trigger: 'loss' | 'demand' | 'network', plan?: string, options?: {
    attemptedSource?: string;
    signal?: AbortSignal;
    onFailure?: (error: Error) => void;
  }): Promise<string | null>;
  networkChanged(peer: BrowserVpn): void;
  maintain(peer: BrowserVpn, options?: {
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
  importScopedCheckpoint(bundle: string, passphrase: string, signal?: AbortSignal): Promise<BrowserVpn>;
  startPublication(peer: BrowserVpn): Promise<void>;
  stopPublication(peer: BrowserVpn): void;
  releaseLease(lease?: { id: string }, options?: { keepalive?: boolean }): Promise<void>;
  releasePeer(peer: BrowserVpn): Promise<void>;
  suspend(peer: BrowserVpn): Promise<void> | undefined;
  forgetPeer(peer?: BrowserVpn): Promise<void>;
}
