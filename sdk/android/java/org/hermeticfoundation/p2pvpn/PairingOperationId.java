package org.hermeticfoundation.p2pvpn;

import org.json.JSONException;

/** Identifies one invite or join across retries and process restarts. */
public final class PairingOperationId {
    private PairingOperationId() {}

    /** Save the returned ID before starting. Reuse it when resuming the operation. */
    public static String generate() throws P2pVpnException {
        try {
            return NativeResponse.objectValue(NativeBridge.nativeFreshPairingOperationId())
                    .getString("operation_id");
        } catch (JSONException error) {
            throw new P2pVpnException("Missing pairing operation ID", error);
        }
    }
}
