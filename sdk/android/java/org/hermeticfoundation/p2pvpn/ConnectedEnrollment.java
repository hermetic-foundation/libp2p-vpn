package org.hermeticfoundation.p2pvpn;

import java.util.Base64;
import java.util.Objects;
import org.json.JSONException;
import org.json.JSONObject;

/** Resumable, connected pairing for an overlay managed by the Android runtime. */
public final class ConnectedEnrollment {
    public enum Role { INVITER, JOINER }

    public enum Action {
        STARTED, POLL, AWAIT_APPROVAL, TERMINAL, COMPLETE,
        /** The runtime completed the operation without requiring a new host profile. */
        COMPLETE_IN_PLACE
    }

    public static final class Candidate {
        public final String approvalId;
        public final String peerId;
        public final String fingerprint;
        public final String requestedHostname;
        public final String requestedVpnIp;

        private Candidate(JSONObject value) throws JSONException {
            approvalId = value.getString("approval_id");
            peerId = value.getString("peer_id");
            fingerprint = value.getString("public_key_fingerprint");
            requestedHostname = nullableString(value, "requested_hostname");
            requestedVpnIp = nullableString(value, "requested_vpn_ip");
        }

        static Candidate from(JSONObject value) throws JSONException {
            return new Candidate(value);
        }

        private static String nullableString(JSONObject value, String key) {
            if (value.isNull(key)) return null;
            String result = value.optString(key, null);
            return result == null || result.isEmpty() ? null : result;
        }
    }

    public static final class Update {
        public final Action action;
        public final String code;
        public final String phase;
        public final Candidate candidate;
        public final String failureMessage;
        public final String remotePeer;

        private Update(Action action, String code, PairRpc.OperationStatus status, String remotePeer) {
            this.action = action;
            this.code = code;
            phase = status == null ? null : status.phase;
            candidate = action == Action.AWAIT_APPROVAL ? status.candidate : null;
            failureMessage = status == null ? null : status.failureMessage;
            this.remotePeer = remotePeer;
        }
    }

    /** Data the host persists alongside the updated profile and the operation's identity. */
    public static final class Receipt {
        public final String transcriptSha256;
        public final String remotePeer;

        private Receipt(String transcriptSha256, String remotePeer) throws P2pVpnException {
            if (!isCanonicalTranscript(transcriptSha256)
                    || remotePeer == null || remotePeer.isEmpty() || remotePeer.length() > 256) {
                throw new P2pVpnException("Invalid pairing save receipt");
            }
            this.transcriptSha256 = transcriptSha256;
            this.remotePeer = remotePeer;
        }

        private static boolean isCanonicalTranscript(String digest) {
            if (digest == null || digest.length() != 43) return false;
            try {
                byte[] decoded = Base64.getUrlDecoder().decode(digest);
                return decoded.length == 32
                        && Base64.getUrlEncoder().withoutPadding().encodeToString(decoded).equals(digest);
            } catch (IllegalArgumentException error) {
                return false;
            }
        }
    }

    public static final class SavedReceipt {
        private final Receipt receipt;

        private SavedReceipt(Receipt receipt) {
            this.receipt = receipt;
        }

        /** Use only after reading a durably committed marker for this network and operation. */
        public static SavedReceipt restore(String transcriptSha256, String remotePeer)
                throws P2pVpnException {
            return new SavedReceipt(new Receipt(transcriptSha256, remotePeer));
        }
    }

    @FunctionalInterface
    public interface DurableSave {
        /**
         * Save the updated profile and receipt for this operation.
         * Return only after both are durable. Throw on failure; acknowledgement will not run.
         */
        void save(AndroidProfile updatedProfile, Receipt receipt) throws P2pVpnException;
    }

    interface Backend {
        PairRpc.Result call(String network, String request) throws P2pVpnException;
        AndroidProfile apply(String config, JSONObject artifacts, String directory) throws P2pVpnException;
    }

    private static final Backend NATIVE = new Backend() {
        @Override
        public PairRpc.Result call(String network, String request) throws P2pVpnException {
            return PairRpc.call(network, request);
        }

        @Override
        public AndroidProfile apply(String config, JSONObject artifacts, String directory)
                throws P2pVpnException {
            return AndroidProfile.fromNative(NativeResponse.objectValue(
                    NativeBridge.nativeApplyPairingArtifacts(config, artifacts.toString(), directory)));
        }
    };

    private final String networkId;
    private final String operationId;
    private final Role role;
    private final long timeoutSeconds;
    private final Backend backend;

    public ConnectedEnrollment(String networkId, String operationId, Role role, long timeoutSeconds) {
        this(networkId, operationId, role, timeoutSeconds, NATIVE);
    }

    ConnectedEnrollment(
            String networkId, String operationId, Role role, long timeoutSeconds, Backend backend) {
        this.networkId = Objects.requireNonNull(networkId);
        this.operationId = Objects.requireNonNull(operationId);
        this.role = Objects.requireNonNull(role);
        this.timeoutSeconds = timeoutSeconds;
        this.backend = backend;
    }

    /**
     * Drive one step on the host's serial worker while the overlay is running.
     * Persist the ID from {@link PairingOperationId#generate()} before the first step.
     * Persist STARTED with the returned code, then poll with started=true.
     * When resuming after a durable save, pass its marker to retry only acknowledgement.
     */
    public Update advance(boolean started, String code, SavedReceipt saved, String configJson,
            String runtimeStateDirectory, DurableSave save) throws P2pVpnException {
        if (saved != null) return acknowledge(saved.receipt);
        try {
            if (!started) {
                PairRpc.Result result;
                if (role == Role.INVITER) {
                    result = expect(call(PairRpc.open(operationId, timeoutSeconds)), "open_started");
                    code = result.value.getString("code");
                } else {
                    if (code == null) throw new P2pVpnException("Join requires a pairing code");
                    result = expect(call(PairRpc.join(operationId, code, timeoutSeconds)), "join_started");
                }
                verifyOperation(result.value.getString("operation_id"));
                return new Update(Action.STARTED, code, null, null);
            }

            PairRpc.OperationStatus status = status(call(PairRpc.status(operationId)));
            if (status.artifactsReady) {
                if (configJson == null || runtimeStateDirectory == null || save == null) {
                    throw new P2pVpnException("Pairing network profile or durable storage is unavailable");
                }
                JSONObject artifacts = expect(call(PairRpc.artifacts(operationId)), "artifacts").value;
                JSONObject receipt = artifacts.getJSONObject("receipt");
                Receipt prepared = new Receipt(receipt.getString("transcript_sha256"),
                        receipt.getString("remote_peer"));
                save.save(backend.apply(configJson, artifacts, runtimeStateDirectory), prepared);
                return acknowledge(prepared);
            }
            if ("awaiting_approval".equals(status.phase) && status.candidate != null) {
                return new Update(Action.AWAIT_APPROVAL, null, status, null);
            }
            switch (status.phase) {
                case "rejected":
                case "cancelled":
                case "expired":
                case "failed":
                    return new Update(Action.TERMINAL, null, status, null);
                case "completed":
                    return new Update(Action.COMPLETE_IN_PLACE, null, status, null);
                default:
                    return new Update(Action.POLL, null, status, null);
            }
        } catch (JSONException error) {
            throw new P2pVpnException("Cannot process pairing enrollment", error);
        }
    }

    public void approve(Candidate candidate, String assignedHostname) throws P2pVpnException {
        status(call(PairRpc.approve(operationId, candidate.approvalId, assignedHostname)));
    }

    public void reject(Candidate candidate) throws P2pVpnException {
        status(call(PairRpc.reject(operationId, candidate.approvalId)));
    }

    public void cancel() throws P2pVpnException {
        call(PairRpc.cancel(operationId));
    }

    private Update acknowledge(Receipt receipt) throws P2pVpnException {
        expect(call(PairRpc.acknowledge(operationId, receipt.transcriptSha256)), "acknowledged");
        return new Update(Action.COMPLETE, null, null, receipt.remotePeer);
    }

    private PairRpc.Result call(String request) throws P2pVpnException {
        return backend.call(networkId, request);
    }

    private PairRpc.OperationStatus status(PairRpc.Result result) throws P2pVpnException {
        PairRpc.OperationStatus status = PairRpc.operationStatus(result);
        verifyOperation(status.operationId);
        return status;
    }

    private void verifyOperation(String actual) throws P2pVpnException {
        if (!operationId.equals(actual)) {
            throw new P2pVpnException("Pairing response belongs to another operation");
        }
    }

    private static PairRpc.Result expect(PairRpc.Result result, String kind) throws P2pVpnException {
        if (!kind.equals(result.kind)) {
            throw new P2pVpnException("Pairing RPC did not return " + kind);
        }
        return result;
    }
}
