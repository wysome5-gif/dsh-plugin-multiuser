import type { Duplex } from 'node:stream';
import type { DshPeerScope } from '../types/dsh-ambient.js';
interface ActiveSessionEntry {
    readonly tokenHash: string;
    readonly userId: string;
    readonly peer: DshPeerScope;
    readonly sockets: Set<Duplex>;
}
/**
 * Tracks active authenticated PeerScopes and WebSocket transports in memory so
 * disabling a user or forcing logout immediately tears down live connections.
 */
export declare class ActiveSessionRegistry {
    private readonly byTokenHash;
    private readonly byPeerId;
    private readonly byUserId;
    register(tokenHash: string, userId: string, peer: DshPeerScope): ActiveSessionEntry;
    getByTokenHash(tokenHash: string): ActiveSessionEntry | undefined;
    getUserIdByPeer(peer: DshPeerScope | undefined): string | undefined;
    attachSocket(peer: DshPeerScope, socket: Duplex): void;
    private removeEntry;
    revokeToken(tokenHash: string): Promise<void>;
    revokeUser(userId: string): Promise<number>;
    revokeAll(): Promise<void>;
    private teardown;
}
export {};
