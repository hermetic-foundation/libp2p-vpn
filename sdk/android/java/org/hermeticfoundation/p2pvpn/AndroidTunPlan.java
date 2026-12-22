package org.hermeticfoundation.p2pvpn;

import java.util.Collections;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** The interface configuration for the enabled overlays sharing one Android TUN. */
public final class AndroidTunPlan {
    public static final class Network {
        public final String id;
        public final String configJson;
        public final String pairingStatePath;
        public final String membershipStatePath;

        public Network(String id, String configJson, String pairingStatePath, String membershipStatePath) {
            this.id = id;
            this.configJson = configJson;
            this.pairingStatePath = pairingStatePath;
            this.membershipStatePath = membershipStatePath;
        }
    }

    public final int mtu;
    public final List<AndroidProfile.Cidr> addresses;
    public final List<AndroidProfile.Cidr> routes;

    private AndroidTunPlan(int mtu, List<AndroidProfile.Cidr> addresses, List<AndroidProfile.Cidr> routes) {
        this.mtu = mtu;
        this.addresses = Collections.unmodifiableList(addresses);
        this.routes = Collections.unmodifiableList(routes);
    }

    /** Encodes the host's enabled overlays and private state locations, without opening a TUN. */
    public static String encodeRequest(String presentationIpv4, String presentationIpv6,
            List<Network> enabledNetworks) throws P2pVpnException {
        try {
            JSONArray networks = new JSONArray();
            for (Network network : enabledNetworks) {
                networks.put(new JSONObject().put("id", network.id)
                        .put("config_json", network.configJson)
                        .put("pairing_state_path", network.pairingStatePath)
                        .put("membership_state_path", network.membershipStatePath));
            }
            return new JSONObject().put("schema_version", 1)
                    .put("presentation_addresses", new JSONObject().put("ipv4", presentationIpv4)
                            .put("ipv6", presentationIpv6))
                    .put("networks", networks)
                    .toString();
        } catch (JSONException error) {
            throw new P2pVpnException("Failed to encode Android runtime start request", error);
        }
    }

    /** Validate before establishing the VPN. Pass the same request to nativeStartNetworks. */
    public static AndroidTunPlan preflight(String requestJson) throws P2pVpnException {
        JSONObject value = NativeResponse.objectValue(NativeBridge.nativeValidateStartNetworks(requestJson));
        try {
            return new AndroidTunPlan(value.getInt("mtu"),
                    AndroidProfile.parseCidrs(value.getJSONArray("addresses")),
                    AndroidProfile.parseCidrs(value.getJSONArray("routes")));
        } catch (JSONException error) {
            throw new P2pVpnException("Invalid native Android TUN plan", error);
        }
    }
}
