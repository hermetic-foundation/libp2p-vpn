use futures::{FutureExt, StreamExt, channel::oneshot, future::pending};
use gloo_timers::future::TimeoutFuture;
#[cfg(feature = "relay-client")]
use smoltcp::phy::{Device, RxToken};
use wasm_bindgen::{closure::Closure, prelude::*};
use web_sys::AbortSignal;

#[cfg(feature = "relay-client")]
use super::{BehaviourEvent, IpDevice, PacketTarget, SwarmEvent, request_response};
use super::{BrowserVpn, Duration, Instant};

const MAX_TIMER_MS: u32 = i32::MAX as u32;

#[wasm_bindgen]
impl BrowserVpn {
    /// Drive one foreground turn. Returns a packet only when receiving on an
    /// authorized incoming relay circuit. A signal wake does not consume a
    /// swarm event. The optional host timeout is relative, in milliseconds.
    /// Abort and await this operation before calling another method on this peer.
    pub async fn wait_foreground(
        &mut self,
        signal: AbortSignal,
        receive_packet: bool,
        timeout_ms: Option<u32>,
    ) -> Result<Option<Vec<u8>>, JsError> {
        if signal.aborted() {
            return Ok(None);
        }
        if timeout_ms.is_some_and(|ms| ms > MAX_TIMER_MS) {
            return Err(JsError::new(
                "Foreground timeout exceeds the browser timer limit",
            ));
        }
        let host_deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms.into()));
        let (abort, _listener) = AbortListener::new(signal.clone())?;

        #[cfg(feature = "relay-client")]
        self.set_demand_waiting(true);
        let result = self
            .foreground_turn(&signal, abort, receive_packet, host_deadline)
            .await;
        #[cfg(feature = "relay-client")]
        self.set_demand_waiting(false);
        result
    }
}

impl BrowserVpn {
    async fn foreground_turn(
        &mut self,
        signal: &AbortSignal,
        abort: oneshot::Receiver<()>,
        receive_packet: bool,
        host_deadline: Option<Instant>,
    ) -> Result<Option<Vec<u8>>, JsError> {
        let now = Instant::now();
        let wall_ms = js_sys::Date::now();
        self.drive_foreground_work(receive_packet).await?;
        if signal.aborted() {
            return Ok(None);
        }
        let deadline = self
            .foreground_deadline(now, wall_ms)
            .into_iter()
            .chain(host_deadline)
            .min();
        let event = {
            let abort = abort.fuse();
            let timer = wait_until(deadline).fuse();
            let event = self.swarm.next().fuse();
            futures::pin_mut!(abort, timer, event);
            futures::select_biased! {
                _ = abort => return Ok(None),
                event = event => event,
                () = timer => None,
            }
        };
        if let Some(event) = event {
            #[cfg(feature = "relay-client")]
            if receive_packet
                && matches!(
                    &event,
                    SwarmEvent::Behaviour(BehaviourEvent::Packet(
                        request_response::Event::Message {
                            message: request_response::Message::Request { .. },
                            ..
                        },
                    ))
                )
                && self.relay_receive_mtu().is_some()
            {
                self.refresh_relay_authorization()?;
                if let Some(mtu) = self.relay_receive_mtu() {
                    let mut device = IpDevice::new(mtu).map_err(|error| JsError::new(&error))?;
                    let (target, selected_mtu) = if self.shared_relay() {
                        (PacketTarget::Reservation(&mut device), None)
                    } else {
                        (PacketTarget::Selected(&mut device), Some(mtu))
                    };
                    self.handle_swarm_event(event, Some(target), selected_mtu)
                        .await?;
                    let packet = device
                        .receive(smoltcp::time::Instant::from_millis(0))
                        .map(|(packet, _)| packet.consume(<[u8]>::to_vec));
                    return Ok(packet);
                }
            }
            self.handle_swarm_event(event, None, None).await?;
        } else {
            self.drive_foreground_work(receive_packet).await?;
        }
        Ok(None)
    }

    async fn drive_foreground_work(&mut self, receive_packet: bool) -> Result<(), JsError> {
        #[cfg(feature = "relay-client")]
        {
            if self.shared_relay() {
                return self.drive_event_work(None).await;
            }
            if receive_packet && self.relay_receive_mtu().is_some() {
                self.refresh_relay_authorization()?;
                return self.drive_event_work(None).await;
            }
        }
        #[cfg(not(feature = "relay-client"))]
        let _ = receive_packet;
        if self.stream_mtu().is_some() {
            self.refresh_peer_authorization()?;
        }
        self.drive_event_work(None).await
    }

    fn foreground_deadline(&self, now: Instant, wall_ms: f64) -> Option<Instant> {
        let checkpoint = self.checkpoint.as_ref().and_then(|checkpoint| {
            checkpoint
                .driver
                .foreground_deadline(self.swarm.behaviour().checkpoint.as_ref()?)
        });
        let deadlines = [
            self.membership_sync.as_ref().map(|sync| sync.deadline),
            self.foreground_authority_deadline(now, wall_ms),
            self.handoff_deadline(),
            checkpoint,
            #[cfg(feature = "relay-client")]
            self.checkpoint_code_deadline(),
            #[cfg(feature = "relay-client")]
            self.demand_deadline(),
        ];
        deadlines.into_iter().flatten().min()
    }

    fn foreground_authority_deadline(&self, now: Instant, wall_ms: f64) -> Option<Instant> {
        let refresh = self.stream_mtu().is_some();
        #[cfg(feature = "relay-client")]
        let refresh = refresh || self.shared_relay();
        if !refresh {
            return None;
        }
        let wall_seconds = (wall_ms / 1000.0) as u64;
        let next = if let Some(checkpoint) = &self.checkpoint {
            checkpoint
                .driver
                .state()
                .snapshot()
                .payload
                .members
                .iter()
                .filter_map(|member| member.expires_at_unix_seconds)
                .filter(|time| *time > wall_seconds)
                .min()
        } else {
            self.forwarder
                .member_records()
                .iter()
                .flat_map(|record| {
                    [
                        Some(record.payload.issued_at_unix_seconds),
                        record.payload.expires_at_unix_seconds,
                    ]
                })
                .flatten()
                .filter(|time| *time > wall_seconds)
                .min()
        }?;
        now.checked_add(Duration::from_secs_f64(
            (next as f64 * 1000.0 - wall_ms) / 1000.0,
        ))
    }
}

async fn wait_until(deadline: Option<Instant>) {
    let Some(deadline) = deadline else {
        return pending().await;
    };
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        let ms = remaining
            .as_nanos()
            .div_ceil(1_000_000)
            .min(MAX_TIMER_MS.into()) as u32;
        TimeoutFuture::new(ms).await;
    }
}

struct AbortListener {
    signal: AbortSignal,
    callback: Closure<dyn FnMut()>,
}

impl AbortListener {
    fn new(signal: AbortSignal) -> Result<(oneshot::Receiver<()>, Self), JsError> {
        let (sender, receiver) = oneshot::channel();
        let mut sender = Some(sender);
        let observed = signal.clone();
        let callback = Closure::new(move || {
            if observed.aborted()
                && let Some(sender) = sender.take()
            {
                let _ = sender.send(());
            }
        });
        signal
            .add_event_listener_with_callback("abort", callback.as_ref().unchecked_ref())
            .map_err(|_| JsError::new("Could not observe foreground abort signal"))?;
        Ok((receiver, Self { signal, callback }))
    }
}

impl Drop for AbortListener {
    fn drop(&mut self) {
        let _ = self
            .signal
            .remove_event_listener_with_callback("abort", self.callback.as_ref().unchecked_ref());
    }
}
