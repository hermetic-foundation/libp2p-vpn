package org.hermeticfoundation.p2pvpn;

public final class P2pVpnException extends Exception {
    private static final long serialVersionUID = 1L;

    public P2pVpnException(String message) {
        super(message);
    }

    public P2pVpnException(String message, Throwable cause) {
        super(message, cause);
    }
}
