package example.aarsmoke;

import android.app.Activity;
import android.app.Instrumentation;
import android.os.Bundle;
import java.io.File;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.Base64;
import org.hermeticfoundation.p2pvpn.AndroidTunPlan;
import org.hermeticfoundation.p2pvpn.NativeBridge;
import org.hermeticfoundation.p2pvpn.PairingOperationId;
import org.json.JSONObject;

public final class Smoke extends Instrumentation {
    private static final String NETWORK = "aar-smoke";
    private static final String ORIGINAL = "before-rename";
    private static final String RENAMED = "after-rename";

    @Override
    public void onCreate(Bundle args) {
        super.onCreate(args);
        start();
    }

    @Override
    public void onStart() {
        Bundle result = new Bundle();
        try {
            String phase = value("status", NativeBridge.nativeStatus()).getString("phase");
            require("stopped".equals(phase), "cold status is " + phase);

            String operation = PairingOperationId.generate();
            byte[] decoded = Base64.getUrlDecoder().decode(operation);
            require(decoded.length == 16 && Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(decoded).equals(operation), "invalid pairing operation ID");
            require(!operation.equals(PairingOperationId.generate()), "reused pairing operation ID");

            JSONObject created = value("create", NativeBridge.nativeCreateProfile(NETWORK, ORIGINAL));
            String peer = created.getString("peer_id");
            require(!peer.isEmpty(), "create returned an empty peer ID");
            checkProfile("create", created, ORIGINAL, peer);

            String config = created.getString("config_json");
            checkProfile("inspect", value("inspect", NativeBridge.nativeInspectProfile(config)), ORIGINAL, peer);
            JSONObject renamed = value("rename", NativeBridge.nativeRenameProfile(config, RENAMED));
            checkProfile("rename", renamed, RENAMED, peer);
            JSONObject reopened = value("reinspect",
                    NativeBridge.nativeInspectProfile(renamed.getString("config_json")));
            checkProfile("reinspect", reopened, RENAMED, peer);

            JSONObject second = value("create second overlay",
                    NativeBridge.nativeCreateProfile("second-overlay", "second"));
            String request = AndroidTunPlan.encodeRequest("10.42.0.9", "fd42::9", Arrays.asList(
                    network("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", reopened),
                    network("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", second)));
            AndroidTunPlan plan = AndroidTunPlan.preflight(request);
            require(plan.mtu == Math.min(reopened.getInt("mtu"), second.getInt("mtu")), "wrong TUN MTU");
            require(plan.addresses.size() == 2, "unexpected TUN addresses");
            require(plan.addresses.get(0).inetAddress.equals(InetAddress.getByName("10.42.0.9"))
                    && plan.addresses.get(0).prefixLength == 32, "wrong presentation IPv4");
            require(plan.addresses.get(1).inetAddress.equals(InetAddress.getByName("fd42::9"))
                    && plan.addresses.get(1).prefixLength == 128, "wrong presentation IPv6");
            require(plan.routes.size() == 2, "wrong shared TUN routes");

            result.putString("stream", "\nPASS Android AAR preserves peer identity across rename"
                    + "\nPASS Android AAR preflights a shared TUN for two overlays\n");
            finish(Activity.RESULT_OK, result);
        } catch (Exception | AssertionError | LinkageError failure) {
            result.putString("stream", "\nFAIL " + failure + "\n");
            finish(Activity.RESULT_CANCELED, result);
        }
    }

    private AndroidTunPlan.Network network(String id, JSONObject profile) throws Exception {
        File directory = new File(getTargetContext().getNoBackupFilesDir(), id);
        return new AndroidTunPlan.Network(id, profile.getString("config_json"),
                new File(directory, "pairing-state.json").getAbsolutePath(),
                new File(directory, "membership-state.json").getAbsolutePath());
    }

    private static JSONObject value(String operation, String json) throws Exception {
        JSONObject envelope = new JSONObject(json);
        require(envelope.getBoolean("ok"), operation + " returned " + envelope.optString("error"));
        return envelope.getJSONObject("value");
    }

    private static void checkProfile(String operation, JSONObject profile, String hostname, String peer)
            throws Exception {
        require(NETWORK.equals(profile.getString("network_name")), operation + " changed the network");
        require(hostname.equals(profile.getString("hostname")), operation + " returned the wrong hostname");
        require(peer.equals(profile.getString("peer_id")), operation + " changed the peer ID");
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
