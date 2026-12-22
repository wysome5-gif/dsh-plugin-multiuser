/**
 * Tracks active authenticated PeerScopes and WebSocket transports in memory so
 * disabling a user or forcing logout immediately tears down live connections.
 */
export class ActiveSessionRegistry {
    byTokenHash = new Map();
    byPeerId = new Map();
    byUserId = new Map();
    register(tokenHash, userId, peer) {
        const existing = this.byTokenHash.get(tokenHash);
        if (existing)
            return existing;
        const entry = {
            tokenHash,
            userId,
            peer,
            sockets: new Set(),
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
    getByTokenHash(tokenHash) {
        const entry = this.byTokenHash.get(tokenHash);
        if (!entry)
            return undefined;
        if (entry.peer.signal.aborted) {
            this.removeEntry(entry);
            return undefined;
        }
        return entry;
    }
    getUserIdByPeer(peer) {
        if (!peer)
            return undefined;
        const entry = this.byPeerId.get(peer.id);
        if (entry)
            return entry.userId;
        if (peer.principal.kind === 'dsh-user' && typeof peer.principal.userId === 'string') {
            return peer.principal.userId;
        }
        return undefined;
    }
    attachSocket(peer, socket) {
        const entry = this.byPeerId.get(peer.id);
        if (!entry)
            return;
        entry.sockets.add(socket);
        const detach = () => {
            entry.sockets.delete(socket);
        };
        socket.once('close', detach);
        socket.once('error', detach);
    }
    removeEntry(entry) {
        this.byTokenHash.delete(entry.tokenHash);
        this.byPeerId.delete(entry.peer.id);
        const userSet = this.byUserId.get(entry.userId);
        if (userSet) {
            userSet.delete(entry);
            if (userSet.size === 0)
                this.byUserId.delete(entry.userId);
        }
    }
    async revokeToken(tokenHash) {
        const entry = this.byTokenHash.get(tokenHash);
        if (!entry)
            return;
        this.removeEntry(entry);
        await this.teardown(entry);
    }
    async revokeUser(userId) {
        const userSet = this.byUserId.get(userId);
        if (!userSet || userSet.size === 0)
            return 0;
        const entries = [...userSet];
        for (const entry of entries) {
            this.removeEntry(entry);
        }
        await Promise.all(entries.map((entry) => this.teardown(entry)));
        return entries.length;
    }
    async revokeAll() {
        const entries = [...this.byTokenHash.values()];
        this.byTokenHash.clear();
        this.byPeerId.clear();
        this.byUserId.clear();
        await Promise.all(entries.map((entry) => this.teardown(entry)));
    }
    async teardown(entry) {
        for (const socket of entry.sockets) {
            try {
                socket.destroy();
            }
            catch {
                // Ignore already-closed sockets
            }
        }
        entry.sockets.clear();
        try {
            await entry.peer.dispose();
        }
        catch {
            // Ignore already-disposed peers
        }
    }
}
//# sourceMappingURL=session-registry.js.map