package example.consumer;

import android.net.LinkProperties;
import java.util.Arrays;
import org.hermeticfoundation.p2pvpn.AndroidProfile;
import org.hermeticfoundation.p2pvpn.AndroidTunPlan;
import org.hermeticfoundation.p2pvpn.ConnectedEnrollment;
import org.hermeticfoundation.p2pvpn.NativeBridge;
import org.hermeticfoundation.p2pvpn.PairingOperationId;
import org.hermeticfoundation.p2pvpn.P2pVpnException;
import org.hermeticfoundation.p2pvpn.PhysicalNetworkInventory;

final class AndroidSdkConsumer {
    String newOperation() throws P2pVpnException {
        return PairingOperationId.generate();
    }

    void profile(String config, String artifacts, String stateDirectory) throws P2pVpnException {
        NativeBridge.nativeCreateProfile("example", "phone");
        AndroidProfile.inspect(config);
        NativeBridge.nativeRenameProfile(config, "other-phone");
        NativeBridge.nativeApplyPairingArtifacts(config, artifacts, stateDirectory);
    }

    void runtime(String request, int detachedTunFd, String inventory, String snapshot) {
        NativeBridge.nativeValidateStartNetworks(request);
        NativeBridge.nativeStartNetworks(request, detachedTunFd);
        NativeBridge.nativePhysicalNetworkInventoryChanged(inventory);
        NativeBridge.nativePhysicalNetworkChanged(snapshot);
        NativeBridge.nativeNetworkChanged();
        NativeBridge.nativeStatus();
        NativeBridge.nativeStop();
    }

    void startWithLifecycle(String request, int detachedTunFd, Runnable onStatusChanged) {
        NativeBridge.nativeStartNetworksWithListener(
                request, detachedTunFd, new LifecycleListener(onStatusChanged));
    }

    private static final class LifecycleListener implements Runnable {
        private final Runnable onStatusChanged;

        LifecycleListener(Runnable onStatusChanged) {
            this.onStatusChanged = onStatusChanged;
        }

        @Override
        public void run() {
            onStatusChanged.run();
        }
    }

    void membership(String networkId, String request, String memberPeer, String code) {
        NativeBridge.nativePairRpcForNetwork(networkId, request);
        NativeBridge.nativeJoinProfileByCode("join-1", code, "phone", "[]", "[]");
        NativeBridge.nativeCancelProfileJoin("join-1");
        NativeBridge.nativeRevokeMember(networkId, memberPeer);
        NativeBridge.nativeResignMembership(networkId);
    }

    AndroidTunPlan preflight(AndroidTunPlan.Network first, AndroidTunPlan.Network second)
            throws P2pVpnException {
        String request = AndroidTunPlan.encodeRequest(
                "10.42.0.9", "fd42::9", Arrays.asList(first, second));
        return AndroidTunPlan.preflight(request);
    }

    void inventory(PhysicalNetworkInventory producer, long handle, LinkProperties link)
            throws java.net.SocketException {
        long token = producer.available(handle);
        producer.update(handle, token, PhysicalNetworkInventory.Data.fromLinkProperties(
                PhysicalNetworkInventory.Kind.WIFI, true, link));
        producer.prefer(handle);
        NativeBridge.nativePhysicalNetworkInventoryChanged(producer.snapshot().toJson());
    }

    ConnectedEnrollment.Update resumeJoin(String networkId, String operationId,
            String persistedTranscript, String persistedPeer, String code, String config,
            String stateDirectory, ConnectedEnrollment.DurableSave save) throws P2pVpnException {
        ConnectedEnrollment.SavedReceipt saved = persistedTranscript == null ? null
                : ConnectedEnrollment.SavedReceipt.restore(persistedTranscript, persistedPeer);
        ConnectedEnrollment enrollment = new ConnectedEnrollment(
                networkId, operationId, ConnectedEnrollment.Role.JOINER, 600);
        return enrollment.advance(true, code, saved, config, stateDirectory, save);
    }
}
