package org.hermeticfoundation.p2pvpn;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** An inspected overlay profile. Its configJson may contain private keys. */
public final class AndroidProfile {
    public final String configJson;
    public final String networkName;
    public final String hostname;
    public final String peerId;
    public final String interfaceName;
    public final int mtu;
    public final List<Cidr> addresses;
    public final List<Cidr> routes;

    private AndroidProfile(
            String configJson,
            String networkName,
            String hostname,
            String peerId,
            String interfaceName,
            int mtu,
            List<Cidr> addresses,
            List<Cidr> routes) {
        this.configJson = configJson;
        this.networkName = networkName;
        this.hostname = hostname;
        this.peerId = peerId;
        this.interfaceName = interfaceName;
        this.mtu = mtu;
        this.addresses = Collections.unmodifiableList(new ArrayList<>(addresses));
        this.routes = Collections.unmodifiableList(new ArrayList<>(routes));
    }

    public static AndroidProfile inspect(String configJson) throws P2pVpnException {
        return fromNative(NativeResponse.objectValue(NativeBridge.nativeInspectProfile(configJson)));
    }

    static AndroidProfile fromNative(JSONObject value) throws P2pVpnException {
        try {
            String configJson = requiredString(value, "config_json");
            String networkName = requiredString(value, "network_name");
            String hostname = requiredString(value, "hostname");
            String peerId = requiredString(value, "peer_id");
            String interfaceName = requiredString(value, "interface_name");
            int mtu = value.getInt("mtu");
            if (mtu < 576 || mtu > 65_535) {
                throw new P2pVpnException("Native profile contains an invalid MTU");
            }
            List<Cidr> addresses = parseCidrs(value.getJSONArray("addresses"));
            List<Cidr> routes = parseCidrs(value.getJSONArray("routes"));
            if (addresses.isEmpty() || routes.isEmpty()) {
                throw new P2pVpnException(
                        "Native profile does not contain overlay addresses and routes");
            }
            return new AndroidProfile(
                    configJson,
                    networkName,
                    hostname,
                    peerId,
                    interfaceName,
                    mtu,
                    addresses,
                    routes);
        } catch (JSONException error) {
            throw new P2pVpnException("Native profile is malformed", error);
        }
    }

    static List<Cidr> parseCidrs(JSONArray values)
            throws JSONException, P2pVpnException {
        List<Cidr> cidrs = new ArrayList<>(values.length());
        for (int index = 0; index < values.length(); index++) {
            JSONObject value = values.getJSONObject(index);
            String address = requiredString(value, "address");
            int prefixLength = value.getInt("prefix_length");
            cidrs.add(Cidr.parse(address, prefixLength));
        }
        return cidrs;
    }

    private static String requiredString(JSONObject value, String key)
            throws JSONException, P2pVpnException {
        String result = value.getString(key);
        if (result.isEmpty()) {
            throw new P2pVpnException("Native profile field is empty: " + key);
        }
        return result;
    }

    public static final class Cidr {
        public final String address;
        public final int prefixLength;
        public final InetAddress inetAddress;

        private Cidr(String address, int prefixLength, InetAddress inetAddress) {
            this.address = address;
            this.prefixLength = prefixLength;
            this.inetAddress = inetAddress;
        }

        static Cidr parse(String address, int prefixLength) throws P2pVpnException {
            try {
                InetAddress parsed = InetAddress.getByName(address);
                int maximum = parsed instanceof Inet4Address ? 32 : 128;
                if (prefixLength < 0 || prefixLength > maximum) {
                    throw new P2pVpnException("Native profile contains an invalid prefix length");
                }
                return new Cidr(address, prefixLength, parsed);
            } catch (UnknownHostException error) {
                throw new P2pVpnException("Native profile contains an invalid IP address", error);
            }
        }
    }
}
