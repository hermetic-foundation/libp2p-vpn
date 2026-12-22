package org.hermeticfoundation.p2pvpn;

import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.RouteInfo;
import android.os.Build;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicLong;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Available physical networks; preference changes do not revise surviving network leases. */
public final class PhysicalNetworkInventory {
    public static final int MAX_NETWORKS = 16;
    public static final int MAX_ADDRESSES = 64;
    public static final int MAX_ROUTES = 128;
    public static final int MAX_DNS_SERVERS = 8;
    public static final int MAX_BYTES = 131_072;

    public enum Kind {
        OTHER("other"),
        BLUETOOTH("bluetooth"),
        CELLULAR("cellular"),
        WIFI("wifi"),
        ETHERNET("ethernet");

        private final String label;

        Kind(String label) {
            this.label = label;
        }
    }

    public static final class Route implements Comparable<Route> {
        public final String destination;
        public final int prefixLength;
        public final String gateway;

        /** Null means the public API cannot reveal type, not that unicast was proven. */
        public static Route candidate(String destination, int prefixLength, String gateway, Boolean unicast) {
            if (Boolean.FALSE.equals(unicast)) return null;
            // Prefixes only nominate Networks. A Network-bound kernel probe must
            // still establish usability, including when route type is unknown.
            return new Route(destination, prefixLength, gateway);
        }

        public Route(String destination, int prefixLength, String gateway) {
            InetAddress address = numericAddress(destination);
            int bits = address.getAddress().length * 8;
            if (prefixLength < 0 || prefixLength > bits) {
                throw new IllegalArgumentException("Invalid physical route prefix");
            }
            byte[] network = address.getAddress();
            for (int bit = prefixLength; bit < bits; bit++) {
                network[bit / 8] &= ~(1 << (7 - bit % 8));
            }
            try {
                this.destination = InetAddress.getByAddress(network).getHostAddress();
            } catch (UnknownHostException impossible) {
                throw new IllegalArgumentException("Invalid physical route address", impossible);
            }
            this.prefixLength = prefixLength;
            InetAddress nextHop = gateway == null ? null : numericAddress(gateway);
            if (nextHop != null && nextHop.isAnyLocalAddress()) nextHop = null;
            if (nextHop != null && (nextHop.getAddress().length != network.length
                    || nextHop.isLoopbackAddress() || nextHop.isMulticastAddress())) {
                throw new IllegalArgumentException("Invalid physical route gateway");
            }
            this.gateway = nextHop == null ? null : nextHop.getHostAddress();
        }

        @Override
        public int compareTo(Route other) {
            int result = destination.compareTo(other.destination);
            if (result == 0) result = Integer.compare(prefixLength, other.prefixLength);
            if (result == 0) result = Objects.toString(gateway, "").compareTo(Objects.toString(other.gateway, ""));
            return result;
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Route && compareTo((Route) other) == 0;
        }

        @Override
        public int hashCode() {
            return Objects.hash(destination, prefixLength, gateway);
        }

        JSONObject toJson() throws JSONException {
            JSONObject result = new JSONObject();
            result.put("destination", destination);
            result.put("prefix_length", prefixLength);
            result.put("gateway", gateway == null ? JSONObject.NULL : gateway);
            return result;
        }
    }

    public static final class Data {
        public final Kind kind;
        public final String interfaceName;
        public final int interfaceIndex;
        public final boolean validated;
        public final List<String> addresses;
        public final List<Route> routes;
        public final List<String> dnsServers;
        public final boolean privateDnsActive;

        /** Converts Android's observed link into a record without registering any callbacks. */
        public static Data fromLinkProperties(Kind kind, boolean validated, LinkProperties properties)
                throws SocketException {
            String name = properties.getInterfaceName();
            NetworkInterface net = name == null ? null : NetworkInterface.getByName(name);
            if (net == null || net.getIndex() <= 0) {
                throw new IllegalArgumentException("Physical interface is unavailable");
            }
            List<LinkAddress> links = properties.getLinkAddresses();
            List<RouteInfo> routes = properties.getRoutes();
            List<InetAddress> dnsServers = properties.getDnsServers();
            if (links.size() > MAX_ADDRESSES || routes.size() > MAX_ROUTES
                    || dnsServers.size() > MAX_DNS_SERVERS) {
                throw new IllegalArgumentException("Physical interface exceeds inventory limits");
            }
            List<String> addresses = new ArrayList<>();
            for (LinkAddress link : links) {
                InetAddress address = link.getAddress();
                if (!address.isAnyLocalAddress() && !address.isLoopbackAddress()
                        && !address.isMulticastAddress()) {
                    addresses.add(unscopedAddress(address));
                }
            }
            List<Route> publishedRoutes = new ArrayList<>();
            for (RouteInfo route : routes) {
                Boolean unicast = Build.VERSION.SDK_INT >= 33
                        ? route.getType() == RouteInfo.RTN_UNICAST : null;
                Route candidate = Route.candidate(
                        unscopedAddress(route.getDestination().getAddress()),
                        route.getDestination().getPrefixLength(),
                        route.getGateway() == null ? null : unscopedAddress(route.getGateway()),
                        unicast);
                if (candidate != null) publishedRoutes.add(candidate);
            }
            List<String> publishedDns = new ArrayList<>();
            for (InetAddress server : dnsServers) {
                // The bound Network supplies scope for a link-local DNS server.
                publishedDns.add(unscopedAddress(server));
            }
            return new Data(kind, name, net.getIndex(), validated, addresses, publishedRoutes,
                    publishedDns, Build.VERSION.SDK_INT >= 28 && properties.isPrivateDnsActive());
        }

        public Data(Kind kind, String interfaceName, int interfaceIndex,
                boolean validated, List<String> addresses, List<Route> routes) {
            this(kind, interfaceName, interfaceIndex, validated, addresses, routes, Collections.emptyList());
        }

        public Data(Kind kind, String interfaceName, int interfaceIndex,
                boolean validated, List<String> addresses, List<Route> routes, List<String> dnsServers) {
            this(kind, interfaceName, interfaceIndex, validated, addresses, routes, dnsServers, false);
        }

        public Data(Kind kind, String interfaceName, int interfaceIndex,
                boolean validated, List<String> addresses, List<Route> routes, List<String> dnsServers,
                boolean privateDnsActive) {
            if (kind == null || interfaceName == null
                    || interfaceName.isEmpty() || interfaceName.length() > 64
                    || interfaceName.chars().anyMatch(Character::isISOControl)
                    || interfaceIndex <= 0 || addresses == null || routes == null || dnsServers == null
                    || addresses.size() > MAX_ADDRESSES || routes.size() > MAX_ROUTES
                    || dnsServers.size() > MAX_DNS_SERVERS) {
                throw new IllegalArgumentException("Invalid physical network record");
            }
            TreeSet<String> canonical = new TreeSet<>();
            for (String value : addresses) {
                InetAddress address = numericAddress(value);
                if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isMulticastAddress()) {
                    throw new IllegalArgumentException("Invalid physical source address");
                }
                canonical.add(address.getHostAddress());
            }
            TreeSet<Route> ordered = new TreeSet<>();
            for (Route route : routes) ordered.add(Objects.requireNonNull(route));
            List<String> canonicalDns = new ArrayList<>();
            for (String value : dnsServers) {
                InetAddress address = numericAddress(value);
                // InetAddress otherwise silently converts IPv4-mapped IPv6 to IPv4.
                if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isMulticastAddress()
                        || value.indexOf(':') >= 0 && address.getAddress().length != 16
                        || canonicalDns.contains(address.getHostAddress())) {
                    throw new IllegalArgumentException("Invalid or duplicate physical DNS server");
                }
                canonicalDns.add(address.getHostAddress());
            }
            this.kind = kind;
            this.interfaceName = interfaceName;
            this.interfaceIndex = interfaceIndex;
            this.validated = validated;
            this.addresses = Collections.unmodifiableList(new ArrayList<>(canonical));
            this.routes = Collections.unmodifiableList(new ArrayList<>(ordered));
            this.dnsServers = Collections.unmodifiableList(canonicalDns);
            this.privateDnsActive = privateDnsActive;
        }

        @Override
        public boolean equals(Object other) {
            if (!(other instanceof Data)) return false;
            Data value = (Data) other;
            return kind == value.kind && interfaceName.equals(value.interfaceName)
                    && interfaceIndex == value.interfaceIndex && validated == value.validated
                    && addresses.equals(value.addresses) && routes.equals(value.routes)
                    && dnsServers.equals(value.dnsServers) && privateDnsActive == value.privateDnsActive;
        }

        @Override
        public int hashCode() {
            return Objects.hash(kind, interfaceName, interfaceIndex, validated, addresses, routes,
                    dnsServers, privateDnsActive);
        }
    }

    public static final class Record {
        public final long networkHandle;
        // Fences delayed callbacks independently of first complete publication.
        private final long callbackToken;
        public final long incarnation;
        public final long revision;
        public final Data data;

        Record(long networkHandle, long callbackToken, long incarnation, long revision, Data data) {
            this.networkHandle = networkHandle;
            this.callbackToken = callbackToken;
            this.incarnation = incarnation;
            this.revision = revision;
            this.data = data;
        }

        JSONObject toJson() throws JSONException {
            JSONObject value = new JSONObject();
            value.put("network_handle", networkHandle);
            value.put("incarnation", incarnation);
            value.put("revision", revision);
            value.put("kind", data.kind.label);
            value.put("interface_name", data.interfaceName);
            value.put("interface_index", data.interfaceIndex);
            value.put("validated", data.validated);
            value.put("addresses", new JSONArray(data.addresses));
            JSONArray routes = new JSONArray();
            for (Route route : data.routes) routes.put(route.toJson());
            value.put("routes", routes);
            value.put("dns_servers", new JSONArray(data.dnsServers));
            value.put("private_dns_active", data.privateDnsActive);
            return value;
        }
    }

    public static final class Snapshot {
        public final long revision;
        public final Long preferredNetwork;
        public final List<Record> networks;
        private final String json;

        Snapshot(long revision, Long preferredNetwork, List<Record> networks) {
            this.revision = revision;
            this.preferredNetwork = preferredNetwork;
            this.networks = Collections.unmodifiableList(new ArrayList<>(networks));
            try {
                JSONObject value = new JSONObject();
                value.put("revision", revision);
                value.put("preferred_network", preferredNetwork == null ? JSONObject.NULL : preferredNetwork);
                JSONArray records = new JSONArray();
                for (Record record : networks) records.put(record.toJson());
                value.put("networks", records);
                json = value.toString();
                if (json.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
                    throw new IllegalArgumentException("Physical inventory exceeds byte limit");
                }
            } catch (JSONException error) {
                throw new IllegalStateException("Cannot encode physical inventory", error);
            }
        }

        public String toJson() { return json; }
    }

    private final AtomicLong revisions;
    private final AtomicLong incarnations;
    private final Map<Long, Record> available = new LinkedHashMap<>();
    private long revision;
    private Long preferred;
    private boolean withdrawn;

    public PhysicalNetworkInventory() { this(new AtomicLong(), new AtomicLong()); }

    /** Use shared counters when successive inventories publish to the same runtime. */
    public PhysicalNetworkInventory(AtomicLong revisions, AtomicLong incarnations) {
        this.revisions = revisions;
        this.incarnations = incarnations;
        revision = advance(revisions);
    }

    /** Returns a callback token, or zero when this network cannot be tracked. */
    public synchronized long available(long handle) {
        if (withdrawn) return 0;
        if (handle <= 0) throw new IllegalArgumentException("Invalid physical network handle");
        Record existing = available.get(handle);
        if (existing != null) return existing.callbackToken;
        if (available.size() == MAX_NETWORKS) return 0;
        long incarnation = advance(incarnations);
        revision = advance(revisions);
        available.put(handle, new Record(handle, incarnation, 0, revision, null));
        return incarnation;
    }

    public synchronized boolean update(long handle, long incarnation, Data data) {
        Record existing = current(handle, incarnation);
        if (existing == null || Objects.equals(existing.data, Objects.requireNonNull(data))) return false;
        revision = advance(revisions);
        // An incomplete record may finish after newer networks have already published.
        long publishedIncarnation = existing.data == null ? advance(incarnations) : existing.incarnation;
        available.put(handle, new Record(handle, incarnation, publishedIncarnation, revision, data));
        try {
            snapshot();
        } catch (IllegalArgumentException error) {
            // Withdraw this record rather than retaining stale routing/source proof.
            available.put(handle, new Record(handle, incarnation, 0, revision, null));
            throw error;
        }
        return true;
    }

    public synchronized boolean invalidate(long handle, long incarnation) {
        Record existing = current(handle, incarnation);
        if (existing == null || existing.data == null) return false;
        revision = advance(revisions);
        available.put(handle, new Record(handle, incarnation, 0, revision, null));
        return true;
    }

    public synchronized boolean lost(long handle, long incarnation) {
        if (current(handle, incarnation) == null) return false;
        available.remove(handle);
        if (Objects.equals(preferred, handle)) preferred = null;
        revision = advance(revisions);
        return true;
    }

    public synchronized boolean prefer(Long handle) {
        if (withdrawn) return false;
        if (handle != null && handle <= 0) throw new IllegalArgumentException("Invalid preferred network");
        if (Objects.equals(preferred, handle)) return false;
        preferred = handle;
        revision = advance(revisions);
        return true;
    }

    /** Permanently withdraws this producer and fences subsequent callbacks. */
    public synchronized Snapshot withdraw() {
        if (!withdrawn) {
            revision = advance(revisions);
            available.clear();
            preferred = null;
            withdrawn = true;
        }
        return snapshot();
    }

    public synchronized Snapshot snapshot() {
        List<Record> records = new ArrayList<>();
        Long publishedPreference = null;
        for (Record record : available.values()) {
            if (record.data != null) {
                records.add(record);
                if (Objects.equals(preferred, record.networkHandle)) publishedPreference = preferred;
            }
        }
        records.sort(Comparator.comparingLong(record -> record.incarnation));
        return new Snapshot(revision, publishedPreference, records);
    }

    private Record current(long handle, long incarnation) {
        Record record = available.get(handle);
        return record != null && record.callbackToken == incarnation ? record : null;
    }

    private static long advance(AtomicLong counter) {
        return counter.updateAndGet(value -> {
            if (value == Long.MAX_VALUE) throw new IllegalStateException("Physical inventory revision exhausted");
            return value + 1;
        });
    }

    private static String unscopedAddress(InetAddress address) {
        return address.getHostAddress().split("%", 2)[0];
    }

    private static InetAddress numericAddress(String value) {
        if (value == null || value.isEmpty() || value.length() > 45) {
            throw new IllegalArgumentException("Invalid numeric physical address");
        }
        boolean ipv6 = value.indexOf(':') >= 0;
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (!(character >= '0' && character <= '9') && character != '.'
                    && !(ipv6 && (character == ':' || character >= 'a' && character <= 'f'
                            || character >= 'A' && character <= 'F'))) {
                throw new IllegalArgumentException("Physical address must be numeric and unscoped");
            }
        }
        try {
            if (!ipv6) {
                String[] octets = value.split("\\.", -1);
                if (octets.length != 4) throw new IllegalArgumentException("Physical IPv4 address must have four octets");
                byte[] bytes = new byte[4];
                for (int index = 0; index < 4; index++) {
                    if (octets[index].isEmpty() || octets[index].length() > 3) {
                        throw new IllegalArgumentException("Invalid physical IPv4 octet");
                    }
                    int octet = Integer.parseInt(octets[index]);
                    if (octet > 255) throw new IllegalArgumentException("Invalid physical IPv4 octet");
                    bytes[index] = (byte) octet;
                }
                return InetAddress.getByAddress(bytes);
            }
            return InetAddress.getByName(value);
        } catch (UnknownHostException error) {
            throw new IllegalArgumentException("Invalid numeric physical address", error);
        }
    }
}
