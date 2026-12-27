package org.hermeticfoundation.p2pvpn;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.fail;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

public final class ConnectedEnrollmentTest {
    private static final String DIGEST =
            Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]);

    @Test
    public void restoreRequiresTheRuntimeTranscriptEncodingAndPeer() throws Exception {
        ConnectedEnrollment.SavedReceipt.restore(DIGEST, "member");
        for (String invalid : Arrays.asList("", DIGEST + "=", DIGEST.substring(0, 42) + "B",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")) {
            assertThrows(P2pVpnException.class,
                    () -> ConnectedEnrollment.SavedReceipt.restore(invalid, "member"));
        }
        assertThrows(P2pVpnException.class,
                () -> ConnectedEnrollment.SavedReceipt.restore(DIGEST, null));
    }

    @Test
    public void completedWithoutExportIsAlreadyDurable() throws Exception {
        Backend backend = new Backend();
        backend.exportable = false;
        ConnectedEnrollment.Update update = backend.resume().advance(
                true, null, null, null, null, (profile, receipt) -> fail("must not export"));
        assertEquals(ConnectedEnrollment.Action.COMPLETE_IN_PLACE, update.action);
        assertEquals(Arrays.asList("status"), backend.events);
    }

    @Test
    public void bothArtifactFormatsAreAppliedAndSavedBeforeAcknowledgement() throws Exception {
        for (boolean legacy : new boolean[] {false, true}) {
            Backend backend = new Backend();
            backend.legacyArtifacts = legacy;
            ConnectedEnrollment.Update update = backend.resume().advance(
                    true, null, null, "original config", "/private/runtime", (profile, receipt) -> {
                        assertEquals("paired config", profile.configJson);
                        assertEquals(DIGEST, receipt.transcriptSha256);
                        assertEquals("remote-peer", receipt.remotePeer);
                        backend.events.add("durable save");
                    });
            assertEquals(ConnectedEnrollment.Action.COMPLETE, update.action);
            assertEquals(Arrays.asList("status", "artifacts", "apply", "durable save", "ack"),
                    backend.events);
        }
    }

    @Test
    public void failedDurableSaveCannotAcknowledgeAndCanRetry() throws Exception {
        Backend backend = new Backend();
        ConnectedEnrollment enrollment = backend.resume();
        assertThrows(P2pVpnException.class, () -> enrollment.advance(
                true, null, null, "original config", "/private/runtime", (profile, receipt) -> {
                    backend.events.add("failed save");
                    throw new P2pVpnException("resume marker not written");
                }));
        assertEquals(Arrays.asList("status", "artifacts", "apply", "failed save"), backend.events);

        backend.events.clear();
        ConnectedEnrollment.Update update = enrollment.advance(
                true, null, null, "original config", "/private/runtime", (profile, receipt) -> {
                    assertEquals("paired config", profile.configJson);
                    assertEquals(DIGEST, receipt.transcriptSha256);
                    backend.events.add("durable save");
                });
        assertEquals(ConnectedEnrollment.Action.COMPLETE, update.action);
        assertEquals(Arrays.asList("status", "artifacts", "apply", "durable save", "ack"),
                backend.events);
    }

    @Test
    public void restartAfterDurableSaveRetriesOnlyAcknowledgement() throws Exception {
        Backend backend = new Backend();
        backend.failAck = true;
        ConnectedEnrollment.SavedReceipt[] saved = new ConnectedEnrollment.SavedReceipt[1];
        assertThrows(P2pVpnException.class, () -> backend.resume().advance(
                true, null, null, "original config", "/private/runtime", (profile, receipt) -> {
                    saved[0] = ConnectedEnrollment.SavedReceipt.restore(
                            receipt.transcriptSha256, receipt.remotePeer);
                    backend.events.add("durable save");
                }));
        assertEquals(Arrays.asList("status", "artifacts", "apply", "durable save", "ack"),
                backend.events);

        backend.events.clear();
        backend.failAck = false;
        ConnectedEnrollment.Update update = backend.resume().advance(
                true, null, saved[0], null, null, (profile, receipt) -> fail("reapplied profile"));
        assertEquals(ConnectedEnrollment.Action.COMPLETE, update.action);
        assertEquals("remote-peer", update.remotePeer);
        assertEquals(Arrays.asList("ack"), backend.events);
    }

    @Test
    public void reportsCandidateWithoutApprovingOrApplyingIt() throws Exception {
        Backend backend = new Backend();
        backend.phase = "awaiting_approval";
        ConnectedEnrollment.Update update = backend.resume().advance(
                true, null, null, null, null, (profile, receipt) -> fail("saved unapproved profile"));
        assertEquals(ConnectedEnrollment.Action.AWAIT_APPROVAL, update.action);
        assertEquals("candidate-id", update.candidate.approvalId);
        assertEquals(Arrays.asList("status"), backend.events);
    }

    @Test
    public void discoveryPollsButFailureIsTerminal() throws Exception {
        Backend backend = new Backend();
        backend.phase = "discovering";
        ConnectedEnrollment enrollment = backend.resume();
        ConnectedEnrollment.DurableSave noSave = (profile, receipt) -> fail("saved before enrollment");
        assertEquals(ConnectedEnrollment.Action.POLL,
                enrollment.advance(true, null, null, null, null, noSave).action);

        backend.phase = "failed";
        ConnectedEnrollment.Update update =
                enrollment.advance(true, null, null, null, null, noSave);
        assertEquals(ConnectedEnrollment.Action.TERMINAL, update.action);
        assertEquals("Pairing expired", update.failureMessage);
        assertEquals(Arrays.asList("status", "status"), backend.events);
    }

    private static final class Backend implements ConnectedEnrollment.Backend {
        final List<String> events = new ArrayList<>();
        boolean failAck;
        boolean exportable = true;
        boolean legacyArtifacts;
        String phase = "completed";

        ConnectedEnrollment resume() {
            return new ConnectedEnrollment("network", "operation", ConnectedEnrollment.Role.INVITER,
                    600, this);
        }

        @Override
        public PairRpc.Result call(String network, String request) throws P2pVpnException {
            assertEquals("network", network);
            JSONObject value = new JSONObject(request);
            JSONObject params = value.getJSONObject("params");
            assertEquals("operation", params.getString("operation_id"));
            switch (value.getString("method")) {
                case "pair_status":
                    events.add("status");
                    JSONObject status = new JSONObject().put("operation_id", "operation")
                            .put("role", "inviter").put("phase", phase);
                    if ("awaiting_approval".equals(phase)) {
                        status.put("candidate",
                                new JSONObject().put("approval_id", "candidate-id")
                                        .put("peer_id", "remote-peer")
                                        .put("public_key_fingerprint", "fingerprint"));
                    } else if ("completed".equals(phase)) {
                        status.put("artifacts_ready", exportable);
                    } else if ("failed".equals(phase)) {
                        status.put("failure", new JSONObject().put("message", "Pairing expired"));
                    }
                    return new PairRpc.Result("operation_status", status);
                case "pair_artifacts":
                    assertEquals("enrollment_v1", value.getString("accept_artifacts"));
                    events.add("artifacts");
                    JSONObject receipt = new JSONObject().put("transcript_sha256", DIGEST)
                            .put("remote_peer", "remote-peer").put("network_name", "network")
                            .put("local_peer", "phone-peer").put("role", "inviter")
                            .put("completed_at_unix_seconds", 1700000000L);
                    JSONObject artifacts = new JSONObject().put("assigned_vpn_ip", "192.0.2.1")
                            .put("additional_local_routes", new JSONArray())
                            .put("peer", new JSONObject().put("id", "remote-peer"))
                            .put("member_records", new JSONArray())
                            .put("membership_key_file", JSONObject.NULL);
                    if (legacyArtifacts) {
                        artifacts.put("instance_name", "network").put("network_name", "network")
                                .put("local_peer", "phone-peer");
                        artifacts = new JSONObject().put("nix", artifacts);
                    }
                    return new PairRpc.Result("artifacts", artifacts.put("receipt", receipt));
                case "pair_acknowledge":
                    assertEquals(DIGEST, params.getString("transcript_sha256"));
                    events.add("ack");
                    if (failAck) throw new P2pVpnException("runtime unavailable");
                    return new PairRpc.Result("acknowledged", new JSONObject());
                default:
                    throw new AssertionError(request);
            }
        }

        @Override
        public AndroidProfile apply(String config, JSONObject artifacts, String directory)
                throws P2pVpnException {
            assertEquals("original config", config);
            assertEquals("/private/runtime", directory);
            assertEquals(DIGEST, artifacts.getJSONObject("receipt").getString("transcript_sha256"));
            assertEquals(legacyArtifacts, artifacts.has("nix"));
            JSONObject enrollment = legacyArtifacts ? artifacts.getJSONObject("nix") : artifacts;
            assertEquals("192.0.2.1", enrollment.getString("assigned_vpn_ip"));
            assertEquals("remote-peer", enrollment.getJSONObject("peer").getString("id"));
            events.add("apply");
            JSONObject cidr = new JSONObject().put("address", "192.0.2.1").put("prefix_length", 32);
            return AndroidProfile.fromNative(new JSONObject().put("config_json", "paired config")
                    .put("network_name", "network").put("hostname", "phone").put("peer_id", "phone-peer")
                    .put("interface_name", "vpn0").put("mtu", 1400)
                    .put("addresses", new JSONArray().put(cidr)).put("routes", new JSONArray().put(cidr)));
        }
    }
}
