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
export class ActiveSessionRegistry {
  private readonly byTokenHash = new Map<string, ActiveSessionEntry>();
  private readonly byPeerId = new Map<string, ActiveSessionEntry>();
  private readonly byUserId = new Map<string, Set<ActiveSessionEntry>>();

  register(tokenHash: string, userId: string, peer: DshPeerScope): ActiveSessionEntry {
    const existing = this.byTokenHash.get(tokenHash);
    if (existing) return existing;

    const entry: ActiveSessionEntry = {
      tokenHash,
      userId,
      peer,
      sockets: new Set<Duplex>(),
    };
    this.byTokenHash.set(tokenHash, entry);
    this.byPeerId.set(peer.id, entry);
    let userSet = this.byUserId.get(userId);
    if (!userSet) {
      userSet = new Set();
      this.byUserId.set(userId, userSet);
    }
    userSet.add(entry);
    return entry;
  }

  getByTokenHash(tokenHash: string): ActiveSessionEntry | undefined {
    const entry = this.byTokenHash.get(tokenHash);
    if (!entry) return undefined;
    if (entry.peer.signal.aborted) {
      this.removeEntry(entry);
      return undefined;
    }
    return entry;
  }

  getUserIdByPeer(peer: DshPeerScope | undefined): string | undefined {
    if (!peer) return undefined;
    const entry = this.byPeerId.get(peer.id);
    if (entry) return entry.userId;
    if (peer.principal.kind === 'dsh-user' && typeof peer.principal.userId === 'string') {
      return peer.principal.userId;
    }
    return undefined;
  }

  attachSocket(peer: DshPeerScope, socket: Duplex): void {
    const entry = this.byPeerId.get(peer.id);
    if (!entry) return;
    entry.sockets.add(socket);
    const detach = (): void => {
      entry.sockets.delete(socket);
    };
    socket.once('close', detach);
    socket.once('error', detach);
  }

  private removeEntry(entry: ActiveSessionEntry): void {
    this.byTokenHash.delete(entry.tokenHash);
    this.byPeerId.delete(entry.peer.id);
    const userSet = this.byUserId.get(entry.userId);
    if (userSet) {
      userSet.delete(entry);
      if (userSet.size === 0) this.byUserId.delete(entry.userId);
    }
  }

  async revokeToken(tokenHash: string): Promise<void> {
    const entry = this.byTokenHash.get(tokenHash);
    if (!entry) return;
    this.removeEntry(entry);
    await this.teardown(entry);
  }

  async revokeUser(userId: string): Promise<number> {
    const userSet = this.byUserId.get(userId);
    if (!userSet || userSet.size === 0) return 0;
    const entries = [...userSet];
    for (const entry of entries) {
      this.removeEntry(entry);
    }
    await Promise.all(entries.map((entry) => this.teardown(entry)));
    return entries.length;
  }

  async revokeAll(): Promise<void> {
    const entries = [...this.byTokenHash.values()];
    this.byTokenHash.clear();
    this.byPeerId.clear();
    this.byUserId.clear();
    await Promise.all(entries.map((entry) => this.teardown(entry)));
  }

  private async teardown(entry: ActiveSessionEntry): Promise<void> {
    for (const socket of entry.sockets) {
      try {
        socket.destroy();
      } catch {
        // Ignore already-closed sockets
      }
    }
    entry.sockets.clear();
    try {
      await entry.peer.dispose();
    } catch {
      // Ignore already-disposed peers
    }
  }
}
