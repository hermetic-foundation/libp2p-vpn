// Copyright 2020 Parity Technologies (UK) Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

//! Generic request/response protocols.
//!
//! ## General Usage
//!
//! The [`Behaviour`] struct is a [`NetworkBehaviour`] that implements a generic
//! request/response protocol or protocol family, whereby each request is
//! sent over a new substream on a connection. `Behaviour` is generic
//! over the actual messages being sent, which are defined in terms of a
//! [`Codec`]. Creating a request/response protocol thus amounts
//! to providing an implementation of this trait which can then be
//! given to [`Behaviour::with_codec`]. Further configuration options are
//! available via the [`Config`].
//!
//! Requests are sent using [`Behaviour::send_request`] and the
//! responses received as [`Message::Response`] via
//! [`Event::Message`].
//!
//! Responses are sent using [`Behaviour::send_response`] upon
//! receiving a [`Message::Request`] via
//! [`Event::Message`].
//!
//! ## Predefined codecs
//!
//! In case your message types implement [`serde::Serialize`] and [`serde::Deserialize`],
//! you can use two predefined behaviours:
//!
//! - [`cbor::Behaviour`] for CBOR-encoded messages
//! - [`json::Behaviour`] for JSON-encoded messages
//!
//! ## Protocol Families
//!
//! A single [`Behaviour`] instance can be used with an entire
//! protocol family that share the same request and response types.
//! For that purpose, [`Codec::Protocol`] is typically
//! instantiated with a sum type.
//!
//! ## Limited Protocol Support
//!
//! It is possible to only support inbound or outbound requests for
//! a particular protocol. This is achieved by instantiating `Behaviour`
//! with protocols using [`ProtocolSupport::Inbound`] or
//! [`ProtocolSupport::Outbound`]. Any subset of protocols of a protocol
//! family can be configured in this way. Such protocols will not be
//! advertised during inbound respectively outbound protocol negotiation
//! on the substreams.

#![cfg_attr(docsrs, feature(doc_cfg, doc_auto_cfg))]

#[cfg(feature = "cbor")]
pub mod cbor;
mod codec;
mod handler;
#[cfg(feature = "json")]
pub mod json;

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt, io,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use web_time::Instant;

pub use codec::Codec;
use futures::{channel::oneshot, future::AbortHandle};
use handler::Handler;
pub use handler::ProtocolSupport;
use libp2p_core::{transport::PortUse, ConnectedPoint, Endpoint, Multiaddr};
use libp2p_identity::PeerId;
use libp2p_swarm::{
    behaviour::{AddressChange, ConnectionClosed, DialFailure, FromSwarm},
    dial_opts::DialOpts,
    ConnectionDenied, ConnectionHandler, ConnectionId, DialError, NetworkBehaviour, NotifyHandler,
    PeerAddresses, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use smallvec::SmallVec;

use crate::handler::{Cancellation, OutboundMessage};

/// An inbound request or response.
#[derive(Debug)]
pub enum Message<TRequest, TResponse, TChannelResponse = TResponse> {
    /// A request message.
    Request {
        /// The ID of this request.
        request_id: InboundRequestId,
        /// The request message.
        request: TRequest,
        /// The channel waiting for the response.
        ///
        /// If this channel is dropped instead of being used to send a response
        /// via [`Behaviour::send_response`], a [`Event::InboundFailure`]
        /// with [`InboundFailure::ResponseOmission`] is emitted.
        channel: ResponseChannel<TChannelResponse>,
    },
    /// A response message.
    Response {
        /// The ID of the request that produced this response.
        ///
        /// See [`Behaviour::send_request`].
        request_id: OutboundRequestId,
        /// The response message.
        response: TResponse,
    },
}

/// The events emitted by a request-response [`Behaviour`].
#[derive(Debug)]
pub enum Event<TRequest, TResponse, TChannelResponse = TResponse> {
    /// An incoming message (request or response).
    Message {
        /// The peer who sent the message.
        peer: PeerId,
        /// The connection used.
        connection_id: ConnectionId,
        /// The incoming message.
        message: Message<TRequest, TResponse, TChannelResponse>,
    },
    /// An outbound request failed.
    OutboundFailure {
        /// The peer to whom the request was sent.
        peer: PeerId,
        /// The connection used.
        connection_id: ConnectionId,
        /// The (local) ID of the failed request.
        request_id: OutboundRequestId,
        /// The error that occurred.
        error: OutboundFailure,
    },
    /// An inbound request failed.
    InboundFailure {
        /// The peer from whom the request was received.
        peer: PeerId,
        /// The connection used.
        connection_id: ConnectionId,
        /// The ID of the failed inbound request.
        request_id: InboundRequestId,
        /// The error that occurred.
        error: InboundFailure,
    },
    /// A response to an inbound request has been sent.
    ///
    /// When this event is received, the response has been flushed on
    /// the underlying transport connection.
    ResponseSent {
        /// The peer to whom the response was sent.
        peer: PeerId,
        /// The connection used.
        connection_id: ConnectionId,
        /// The ID of the inbound request whose response was sent.
        request_id: InboundRequestId,
    },
}

/// Possible failures occurring in the context of sending
/// an outbound request and receiving the response.
#[derive(Debug)]
pub enum OutboundFailure {
    /// The request could not be sent because a dialing attempt failed.
    DialFailure,
    /// The request timed out before a response was received.
    ///
    /// It is not known whether the request may have been
    /// received (and processed) by the remote peer.
    Timeout,
    /// The connection closed before a response was received.
    ///
    /// It is not known whether the request may have been
    /// received (and processed) by the remote peer.
    ConnectionClosed,
    /// The remote supports none of the requested protocols.
    UnsupportedProtocols,
    /// An IO failure happened on an outbound stream.
    Io(io::Error),
}

impl fmt::Display for OutboundFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutboundFailure::DialFailure => write!(f, "Failed to dial the requested peer"),
            OutboundFailure::Timeout => write!(f, "Timeout while waiting for a response"),
            OutboundFailure::ConnectionClosed => {
                write!(f, "Connection was closed before a response was received")
            }
            OutboundFailure::UnsupportedProtocols => {
                write!(f, "The remote supports none of the requested protocols")
            }
            OutboundFailure::Io(e) => write!(f, "IO error on outbound stream: {e}"),
        }
    }
}

impl std::error::Error for OutboundFailure {}

/// Possible failures occurring in the context of receiving an
/// inbound request and sending a response.
#[derive(Debug)]
pub enum InboundFailure {
    /// The inbound request timed out, either while reading the
    /// incoming request or before a response is sent, e.g. if
    /// [`Behaviour::send_response`] is not called in a
    /// timely manner.
    Timeout,
    /// The connection closed before a response could be send.
    ConnectionClosed,
    /// The local peer supports none of the protocols requested
    /// by the remote.
    UnsupportedProtocols,
    /// The local peer failed to respond to an inbound request
    /// due to the [`ResponseChannel`] being dropped instead of
    /// being passed to [`Behaviour::send_response`].
    ResponseOmission,
    /// An IO failure happened on an inbound stream.
    Io(io::Error),
}

impl fmt::Display for InboundFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InboundFailure::Timeout => {
                write!(f, "Timeout while receiving request or sending response")
            }
            InboundFailure::ConnectionClosed => {
                write!(f, "Connection was closed before a response could be sent")
            }
            InboundFailure::UnsupportedProtocols => write!(
                f,
                "The local peer supports none of the protocols requested by the remote"
            ),
            InboundFailure::ResponseOmission => write!(
                f,
                "The response channel was dropped without sending a response to the remote"
            ),
            InboundFailure::Io(e) => write!(f, "IO error on inbound stream: {e}"),
        }
    }
}

impl std::error::Error for InboundFailure {}

/// A channel for sending a response to an inbound request.
///
/// See [`Behaviour::send_response`].
#[derive(Debug)]
pub struct ResponseChannel<TResponse> {
    sender: oneshot::Sender<TResponse>,
}

impl<TResponse> ResponseChannel<TResponse> {
    /// Checks whether the response channel is still open, i.e.
    /// the `Behaviour` is still waiting for a
    /// a response to be sent via [`Behaviour::send_response`]
    /// and this response channel.
    ///
    /// If the response channel is no longer open then the inbound
    /// request timed out waiting for the response.
    pub fn is_open(&self) -> bool {
        !self.sender.is_canceled()
    }
}

/// The ID of an inbound request.
///
/// Note: [`InboundRequestId`]'s uniqueness is only guaranteed between
/// inbound requests of the same originating [`Behaviour`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InboundRequestId(u64);

impl fmt::Display for InboundRequestId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The ID of an outbound request.
///
/// Note: [`OutboundRequestId`]'s uniqueness is only guaranteed between
/// outbound requests of the same originating [`Behaviour`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OutboundRequestId(u64);

impl fmt::Display for OutboundRequestId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The configuration for a `Behaviour` protocol.
#[derive(Debug, Clone)]
pub struct Config {
    request_timeout: Duration,
    max_concurrent_streams: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(10),
            max_concurrent_streams: 100,
        }
    }
}

impl Config {
    /// Sets the timeout for inbound and outbound requests.
    #[deprecated(note = "Use `Config::with_request_timeout` for one-liner constructions.")]
    pub fn set_request_timeout(&mut self, v: Duration) -> &mut Self {
        self.request_timeout = v;
        self
    }

    /// Sets the timeout for inbound and outbound requests.
    pub fn with_request_timeout(mut self, v: Duration) -> Self {
        self.request_timeout = v;
        self
    }

    /// Sets the upper bound for the number of concurrent inbound + outbound streams.
    pub fn with_max_concurrent_streams(mut self, num_streams: usize) -> Self {
        self.max_concurrent_streams = num_streams;
        self
    }
}

/// A request/response protocol for some message codec.
pub struct Behaviour<TCodec>
where
    TCodec: Codec + Clone + Send + 'static,
{
    /// The supported inbound protocols.
    inbound_protocols: SmallVec<[TCodec::Protocol; 2]>,
    /// The supported outbound protocols.
    outbound_protocols: SmallVec<[TCodec::Protocol; 2]>,
    /// The next (local) request ID.
    next_outbound_request_id: OutboundRequestId,
    /// The next (inbound) request ID.
    next_inbound_request_id: Arc<AtomicU64>,
    /// The protocol configuration.
    config: Config,
    /// The protocol codec for reading and writing requests and responses.
    codec: TCodec,
    /// Pending events to return from `poll`.
    pending_events:
        VecDeque<ToSwarm<Event<TCodec::Request, TCodec::Response>, OutboundMessage<TCodec>>>,
    /// The currently connected peers, their pending outbound and inbound responses and their
    /// known, reachable addresses, if any.
    connected: HashMap<PeerId, SmallVec<[Connection; 2]>>,
    /// Externally managed addresses via `add_address` and `remove_address`.
    addresses: PeerAddresses,
    /// Requests that have not yet been sent and are waiting for a connection
    /// to be established.
    pending_outbound_requests: HashMap<PeerId, SmallVec<[OutboundMessage<TCodec>; 10]>>,
    /// Avoid polling cancellation signals when only legacy requests are queued.
    pending_cancellable_requests: usize,
}

impl<TCodec> Behaviour<TCodec>
where
    TCodec: Codec + Default + Clone + Send + 'static,
{
    /// Creates a new `Behaviour` for the given protocols and configuration, using [`Default`] to
    /// construct the codec.
    pub fn new<I>(protocols: I, cfg: Config) -> Self
    where
        I: IntoIterator<Item = (TCodec::Protocol, ProtocolSupport)>,
    {
        Self::with_codec(TCodec::default(), protocols, cfg)
    }
}

impl<TCodec> Behaviour<TCodec>
where
    TCodec: Codec + Clone + Send + 'static,
{
    /// Creates a new `Behaviour` for the given
    /// protocols, codec and configuration.
    pub fn with_codec<I>(codec: TCodec, protocols: I, cfg: Config) -> Self
    where
        I: IntoIterator<Item = (TCodec::Protocol, ProtocolSupport)>,
    {
        let mut inbound_protocols = SmallVec::new();
        let mut outbound_protocols = SmallVec::new();
        for (p, s) in protocols {
            if s.inbound() {
                inbound_protocols.push(p.clone());
            }
            if s.outbound() {
                outbound_protocols.push(p.clone());
            }
        }
        Behaviour {
            inbound_protocols,
            outbound_protocols,
            next_outbound_request_id: OutboundRequestId(1),
            next_inbound_request_id: Arc::new(AtomicU64::new(1)),
            config: cfg,
            codec,
            pending_events: VecDeque::new(),
            connected: HashMap::new(),
            pending_outbound_requests: HashMap::new(),
            pending_cancellable_requests: 0,
            addresses: PeerAddresses::default(),
        }
    }

    /// Initiates sending a request.
    ///
    /// If the targeted peer is currently not connected, a dialing
    /// attempt is initiated and the request is sent as soon as a
    /// connection is established.
    ///
    /// > **Note**: In order for such a dialing attempt to succeed,
    /// > the `RequestResponse` protocol must either be embedded
    /// > in another `NetworkBehaviour` that provides peer and
    /// > address discovery, or known addresses of peers must be
    /// > managed via [`libp2p_swarm::Swarm::add_peer_address`].
    /// > Addresses are automatically removed when dial attempts
    /// > to them fail.
    /// > Alternatively, [`Behaviour::send_request_with_addresses`]
    /// > can be used.
    pub fn send_request(&mut self, peer: &PeerId, request: TCodec::Request) -> OutboundRequestId {
        self.send_request_with_addresses(peer, request, Vec::new())
    }

    /// Like [`Behaviour::send_request`], but with an absolute monotonic deadline.
    ///
    /// Expired requests do not open a new substream or invoke the request codec.
    /// The complete write, close, and response operation is bounded by the earlier
    /// of this deadline and the configured request timeout. Expiry is reported
    /// through the normal [`Event::OutboundFailure`] with [`OutboundFailure::Timeout`].
    /// Queued work retains its native request ID until a normal terminal event;
    /// the deadline does not cancel a pending dial.
    pub fn send_request_with_deadline(
        &mut self,
        peer: &PeerId,
        request: TCodec::Request,
        deadline: Instant,
    ) -> OutboundRequestId {
        self.send_request_with_options(peer, request, Vec::new(), Some(deadline), None)
    }

    /// Initiates sending a request on exactly the established connection to `peer`.
    ///
    /// Returns the original request unchanged if `connection_id` is not an
    /// established connection to `peer`, without allocating a request ID or
    /// queueing any work. This method never dials or selects another connection,
    /// even if the selected connection closes before the request is sent.
    /// It bypasses [`Behaviour::set_connection_outbound_enabled`].
    /// Once accepted, the request uses the normal pending-request bookkeeping
    /// and terminal events, including [`OutboundFailure::ConnectionClosed`].
    ///
    /// The absolute monotonic deadline has the same semantics as
    /// [`Behaviour::send_request_with_deadline`]. An already expired deadline
    /// is accepted and reported asynchronously as [`OutboundFailure::Timeout`].
    pub fn send_request_on_connection_with_deadline(
        &mut self,
        peer: &PeerId,
        connection_id: ConnectionId,
        request: TCodec::Request,
        deadline: Instant,
    ) -> Result<OutboundRequestId, TCodec::Request> {
        self.send_request_on_connection_with_options(peer, connection_id, request, deadline, None)
    }

    /// Like [`Behaviour::send_request_on_connection_with_deadline`], with local
    /// cancellation as described by [`Behaviour::send_request_cancellable`].
    ///
    /// Returns the original request if the exact connection is not established.
    /// Cancellation never retries the request on another connection or dials.
    /// The request remains owned until its normal terminal event is emitted.
    pub fn send_request_on_connection_cancellable(
        &mut self,
        peer: &PeerId,
        connection_id: ConnectionId,
        request: TCodec::Request,
        deadline: Instant,
    ) -> Result<(OutboundRequestId, AbortHandle), TCodec::Request> {
        let (handle, registration) = AbortHandle::new_pair();
        self.send_request_on_connection_with_options(
            peer,
            connection_id,
            request,
            deadline,
            Some(Cancellation::new(registration)),
        )
        .map(|request_id| (request_id, handle))
    }

    fn send_request_on_connection_with_options(
        &mut self,
        peer: &PeerId,
        connection_id: ConnectionId,
        request: TCodec::Request,
        deadline: Instant,
        cancellation: Option<Cancellation<TCodec>>,
    ) -> Result<OutboundRequestId, TCodec::Request> {
        let Some(connection) = self
            .connected
            .get_mut(peer)
            .and_then(|connections| connections.iter_mut().find(|c| c.id == connection_id))
        else {
            return Err(request);
        };

        let request_id = self.next_outbound_request_id;
        self.next_outbound_request_id.0 += 1;
        connection.pending_outbound_responses.insert(request_id);
        self.pending_events.push_back(ToSwarm::NotifyHandler {
            peer_id: *peer,
            handler: NotifyHandler::One(connection_id),
            event: OutboundMessage {
                request_id,
                request,
                protocols: self.outbound_protocols.clone(),
                deadline: Some(deadline),
                cancellation,
            },
        });

        Ok(request_id)
    }

    /// Like [`Behaviour::send_request_with_deadline`], with local cancellation.
    ///
    /// Calling [`AbortHandle::abort`] wakes and removes queued work or stops the
    /// active write, close, and response operation. A request already negotiating
    /// a substream remains owned until negotiation completes or fails, without
    /// invoking the request codec after cancellation.
    /// Cancellation emits the normal [`Event::OutboundFailure`] for the original
    /// request ID with [`OutboundFailure::Io`] and [`io::ErrorKind::Interrupted`].
    /// The caller must retain native ownership until the terminal event arrives.
    /// Dropping the handle does not cancel the request.
    pub fn send_request_cancellable(
        &mut self,
        peer: &PeerId,
        request: TCodec::Request,
        deadline: Instant,
    ) -> (OutboundRequestId, AbortHandle) {
        let (handle, registration) = AbortHandle::new_pair();
        let request_id = self.send_request_with_options(
            peer,
            request,
            Vec::new(),
            Some(deadline),
            Some(Cancellation::new(registration)),
        );
        (request_id, handle)
    }

    /// Like [`Behaviour::send_request`], but additionally using the provided addresses
    /// if a connection needs to be established.
    pub fn send_request_with_addresses(
        &mut self,
        peer: &PeerId,
        request: TCodec::Request,
        addresses: Vec<Multiaddr>,
    ) -> OutboundRequestId {
        self.send_request_with_options(peer, request, addresses, None, None)
    }

    fn send_request_with_options(
        &mut self,
        peer: &PeerId,
        request: TCodec::Request,
        addresses: Vec<Multiaddr>,
        deadline: Option<Instant>,
        cancellation: Option<Cancellation<TCodec>>,
    ) -> OutboundRequestId {
        let request_id = self.next_outbound_request_id();
        let request = OutboundMessage {
            request_id,
            request,
            protocols: self.outbound_protocols.clone(),
            deadline,
            cancellation,
        };

        if let Some(mut request) = self.try_send_request(peer, request) {
            let opts = DialOpts::peer_id(*peer)
                .addresses(addresses)
                .extend_addresses_through_behaviour()
                .build();
            if let Some(cancellation) = &mut request.cancellation {
                cancellation.connection_id = Some(opts.connection_id());
                self.pending_cancellable_requests += 1;
            }
            self.pending_events.push_back(ToSwarm::Dial { opts });
            self.pending_outbound_requests
                .entry(*peer)
                .or_default()
                .push(request);
        }

        request_id
    }

    /// Initiates sending a response to an inbound request.
    ///
    /// If the [`ResponseChannel`] is already closed due to a timeout or the
    /// connection being closed, the response is returned as an `Err` for
    /// further handling. Once the response has been successfully sent on the
    /// corresponding connection, [`Event::ResponseSent`] is
    /// emitted. In all other cases [`Event::InboundFailure`]
    /// will be or has been emitted.
    ///
    /// The provided `ResponseChannel` is obtained from an inbound
    /// [`Message::Request`].
    pub fn send_response(
        &mut self,
        ch: ResponseChannel<TCodec::Response>,
        rs: TCodec::Response,
    ) -> Result<(), TCodec::Response> {
        ch.sender.send(rs)
    }

    /// Adds a known address for a peer that can be used for
    /// dialing attempts by the `Swarm`, i.e. is returned
    /// by [`NetworkBehaviour::handle_pending_outbound_connection`].
    ///
    /// Addresses added in this way are only removed by `remove_address`.
    ///
    /// Returns true if the address was added, false otherwise (i.e. if the
    /// address is already in the list).
    #[deprecated(note = "Use `Swarm::add_peer_address` instead.")]
    pub fn add_address(&mut self, peer: &PeerId, address: Multiaddr) -> bool {
        self.addresses.add(*peer, address)
    }

    /// Removes an address of a peer previously added via [`Behaviour::add_address`].
    #[deprecated(note = "Will be removed with the next breaking release and won't be replaced.")]
    pub fn remove_address(&mut self, peer: &PeerId, address: &Multiaddr) {
        self.addresses.remove(peer, address);
    }

    /// Controls whether future unpinned requests may select this connection.
    ///
    /// Each established connection is enabled by default. Exact-connection
    /// sends bypass this flag, and already queued or in-flight work is unchanged.
    /// If no connections are enabled, unpinned requests use the existing
    /// dial-and-queue path instead of selecting a disabled connection.
    /// Re-enabling a connection does not move requests from that dial queue.
    /// Returns `false` if this exact connection to `peer` is not established,
    /// without changing any state, and `true` otherwise.
    pub fn set_connection_outbound_enabled(
        &mut self,
        peer: &PeerId,
        connection_id: ConnectionId,
        enabled: bool,
    ) -> bool {
        let Some(connection) = self.get_connection_mut(peer, connection_id) else {
            return false;
        };
        connection.outbound_enabled = enabled;
        true
    }

    /// Whether ordinary outbound work may use this established connection.
    pub fn connection_outbound_enabled(&self, peer: &PeerId, id: ConnectionId) -> bool {
        self.connected.get(peer).is_some_and(|connections| {
            connections
                .iter()
                .any(|connection| connection.id == id && connection.outbound_enabled)
        })
    }

    /// Pick an eligible established connection without opening a new one.
    pub fn enabled_outbound_connection(&self, peer: &PeerId) -> Option<ConnectionId> {
        self.connected
            .get(peer)?
            .iter()
            .find(|connection| connection.outbound_enabled)
            .map(|connection| connection.id)
    }

    /// Checks whether a peer is currently connected.
    pub fn is_connected(&self, peer: &PeerId) -> bool {
        if let Some(connections) = self.connected.get(peer) {
            !connections.is_empty()
        } else {
            false
        }
    }

    /// Checks whether an outbound request to the peer with the provided
    /// [`PeerId`] initiated by [`Behaviour::send_request`] is still
    /// pending, i.e. waiting for a response.
    pub fn is_pending_outbound(&self, peer: &PeerId, request_id: &OutboundRequestId) -> bool {
        // Check if request is already sent on established connection.
        let est_conn = self
            .connected
            .get(peer)
            .map(|cs| {
                cs.iter()
                    .any(|c| c.pending_outbound_responses.contains(request_id))
            })
            .unwrap_or(false);
        // Check if request is still pending to be sent.
        let pen_conn = self
            .pending_outbound_requests
            .get(peer)
            .map(|rps| rps.iter().any(|rp| rp.request_id == *request_id))
            .unwrap_or(false);

        est_conn || pen_conn
    }

    /// Checks whether an inbound request from the peer with the provided
    /// [`PeerId`] is still pending, i.e. waiting for a response by the local
    /// node through [`Behaviour::send_response`].
    pub fn is_pending_inbound(&self, peer: &PeerId, request_id: &InboundRequestId) -> bool {
        self.connected
            .get(peer)
            .map(|cs| {
                cs.iter()
                    .any(|c| c.pending_inbound_responses.contains(request_id))
            })
            .unwrap_or(false)
    }

    /// Whether this peer still owns queued or in-flight request/response work.
    ///
    /// Includes inbound reply channels, disconnected outbound queues, and peer
    /// notifications not yet returned by `poll`, even if the corresponding I/O
    /// has completed. Includes active codec I/O before a request is decoded.
    /// This read-only query does not poll, dial, or allocate.
    pub fn has_pending_requests(&self, peer: &PeerId) -> bool {
        self.pending_outbound_requests
            .get(peer)
            .is_some_and(|requests| !requests.is_empty())
            || self.connected.get(peer).is_some_and(|connections| {
                connections.iter().any(|connection| {
                    connection.active_streams.load(Ordering::Acquire) > 0
                        || !connection.pending_outbound_responses.is_empty()
                        || !connection.pending_inbound_responses.is_empty()
                })
            })
            || self.pending_events.iter().any(|event| match event {
                ToSwarm::GenerateEvent(
                    Event::Message { peer: owner, .. }
                    | Event::OutboundFailure { peer: owner, .. }
                    | Event::InboundFailure { peer: owner, .. }
                    | Event::ResponseSent { peer: owner, .. },
                ) => owner == peer,
                ToSwarm::NotifyHandler { peer_id: owner, .. } => owner == peer,
                _ => false,
            })
    }

    /// Whether this exact connection to `peer` still owns request/response work.
    ///
    /// Includes pending inbound and outbound responses, active codec I/O before
    /// a request is decoded, and notifications not yet returned by `poll`.
    /// Queued notifications remain included after the connection closes.
    /// Work on other connections and requests waiting for a dial are excluded.
    /// This read-only query does not poll, dial, or allocate.
    pub fn has_pending_requests_on_connection(
        &self,
        peer: &PeerId,
        connection_id: ConnectionId,
    ) -> bool {
        self.connected.get(peer).is_some_and(|connections| {
            connections.iter().any(|connection| {
                connection.id == connection_id
                    && (connection.active_streams.load(Ordering::Acquire) > 0
                        || !connection.pending_outbound_responses.is_empty()
                        || !connection.pending_inbound_responses.is_empty())
            })
        }) || self.pending_events.iter().any(|event| match event {
            ToSwarm::GenerateEvent(
                Event::Message {
                    peer: owner,
                    connection_id: id,
                    ..
                }
                | Event::OutboundFailure {
                    peer: owner,
                    connection_id: id,
                    ..
                }
                | Event::InboundFailure {
                    peer: owner,
                    connection_id: id,
                    ..
                }
                | Event::ResponseSent {
                    peer: owner,
                    connection_id: id,
                    ..
                },
            ) => owner == peer && *id == connection_id,
            ToSwarm::NotifyHandler {
                peer_id: owner,
                handler: NotifyHandler::One(id),
                ..
            } => owner == peer && *id == connection_id,
            _ => false,
        })
    }

    /// Whether requests or dial actions are still selecting a connection. Such
    /// work can depend on a relay underlay before Swarm admits the native dial.
    pub fn has_pending_connection_requests(&self) -> bool {
        self.pending_outbound_requests
            .values()
            .any(|requests| !requests.is_empty())
            || self
                .pending_events
                .iter()
                .any(|event| matches!(event, ToSwarm::Dial { .. }))
    }

    /// Whether any peer owns queued or in-flight work, including active codecs
    /// and terminal notifications not yet returned by `poll`.
    pub fn has_any_pending_requests(&self) -> bool {
        self.has_pending_connection_requests()
            || self.connected.values().flatten().any(|connection| {
                connection.active_streams.load(Ordering::Acquire) > 0
                    || !connection.pending_outbound_responses.is_empty()
                    || !connection.pending_inbound_responses.is_empty()
            })
            || self.pending_events.iter().any(|event| {
                matches!(
                    event,
                    ToSwarm::GenerateEvent(_) | ToSwarm::NotifyHandler { .. }
                )
            })
    }

    /// Returns the next outbound request ID.
    fn next_outbound_request_id(&mut self) -> OutboundRequestId {
        let request_id = self.next_outbound_request_id;
        self.next_outbound_request_id.0 += 1;
        request_id
    }

    /// Tries to send a request by queueing an appropriate event to be
    /// emitted to the `Swarm`. If the peer has no enabled connection,
    /// the given request is returned unchanged.
    fn try_send_request(
        &mut self,
        peer: &PeerId,
        request: OutboundMessage<TCodec>,
    ) -> Option<OutboundMessage<TCodec>> {
        if let Some(connections) = self.connected.get_mut(peer) {
            let enabled_count = connections.iter().filter(|c| c.outbound_enabled).count();
            if enabled_count == 0 {
                return Some(request);
            }
            let ix = (request.request_id.0 as usize) % enabled_count;
            let conn = connections
                .iter_mut()
                .filter(|c| c.outbound_enabled)
                .nth(ix)
                .expect("Index is within the enabled connection count.");
            conn.pending_outbound_responses.insert(request.request_id);
            self.pending_events.push_back(ToSwarm::NotifyHandler {
                peer_id: *peer,
                handler: NotifyHandler::One(conn.id),
                event: request,
            });
            None
        } else {
            Some(request)
        }
    }

    /// Remove pending outbound response for the given peer and connection.
    ///
    /// Returns `true` if the provided connection to the given peer is still
    /// alive and the [`OutboundRequestId`] was previously present and is now removed.
    /// Returns `false` otherwise.
    fn remove_pending_outbound_response(
        &mut self,
        peer: &PeerId,
        connection_id: ConnectionId,
        request: OutboundRequestId,
    ) -> bool {
        self.get_connection_mut(peer, connection_id)
            .map(|c| c.pending_outbound_responses.remove(&request))
            .unwrap_or(false)
    }

    /// Remove pending inbound response for the given peer and connection.
    ///
    /// Returns `true` if the provided connection to the given peer is still
    /// alive and the [`InboundRequestId`] was previously present and is now removed.
    /// Returns `false` otherwise.
    fn remove_pending_inbound_response(
        &mut self,
        peer: &PeerId,
        connection_id: ConnectionId,
        request: InboundRequestId,
    ) -> bool {
        self.get_connection_mut(peer, connection_id)
            .map(|c| c.pending_inbound_responses.remove(&request))
            .unwrap_or(false)
    }

    /// Returns a mutable reference to the connection in `self.connected`
    /// corresponding to the given [`PeerId`] and [`ConnectionId`].
    fn get_connection_mut(
        &mut self,
        peer: &PeerId,
        connection_id: ConnectionId,
    ) -> Option<&mut Connection> {
        self.connected
            .get_mut(peer)
            .and_then(|connections| connections.iter_mut().find(|c| c.id == connection_id))
    }

    fn on_address_change(
        &mut self,
        AddressChange {
            peer_id,
            connection_id,
            new,
            ..
        }: AddressChange,
    ) {
        let new_address = match new {
            ConnectedPoint::Dialer { address, .. } => Some(address.clone()),
            ConnectedPoint::Listener { .. } => None,
        };
        let connections = self
            .connected
            .get_mut(&peer_id)
            .expect("Address change can only happen on an established connection.");

        let connection = connections
            .iter_mut()
            .find(|c| c.id == connection_id)
            .expect("Address change can only happen on an established connection.");
        connection.remote_address = new_address;
    }

    fn on_connection_closed(
        &mut self,
        ConnectionClosed {
            peer_id,
            connection_id,
            remaining_established,
            ..
        }: ConnectionClosed,
    ) {
        let connections = self
            .connected
            .get_mut(&peer_id)
            .expect("Expected some established connection to peer before closing.");

        let connection = connections
            .iter()
            .position(|c| c.id == connection_id)
            .map(|p: usize| connections.remove(p))
            .expect("Expected connection to be established before closing.");

        debug_assert_eq!(connections.is_empty(), remaining_established == 0);
        if connections.is_empty() {
            self.connected.remove(&peer_id);
        }

        for request_id in connection.pending_inbound_responses {
            self.pending_events
                .push_back(ToSwarm::GenerateEvent(Event::InboundFailure {
                    peer: peer_id,
                    connection_id,
                    request_id,
                    error: InboundFailure::ConnectionClosed,
                }));
        }

        for request_id in connection.pending_outbound_responses {
            self.pending_events
                .push_back(ToSwarm::GenerateEvent(Event::OutboundFailure {
                    peer: peer_id,
                    connection_id,
                    request_id,
                    error: OutboundFailure::ConnectionClosed,
                }));
        }
    }

    fn on_dial_failure(
        &mut self,
        DialFailure {
            peer_id,
            connection_id,
            error,
        }: DialFailure,
    ) {
        if let DialError::DialPeerConditionFalse(_) = error {
            // Dial-condition fails because there is already another ongoing dial.
            return;
        }
        if let Some(peer) = peer_id {
            // If there are pending outgoing requests when a dial failure occurs,
            // no enabled connection was available when they were queued. Pending
            // outgoing requests are drained when a connection is established.
            // Thus these requests must be considered failed, even if there is
            // another, concurrent dialing attempt ongoing.
            if let Some(pending) = self.pending_outbound_requests.remove(&peer) {
                for request in pending {
                    if request.cancellation.is_some() {
                        self.pending_cancellable_requests -= 1;
                    }
                    self.pending_events
                        .push_back(ToSwarm::GenerateEvent(Event::OutboundFailure {
                            peer,
                            connection_id,
                            request_id: request.request_id,
                            error: if request.is_cancelled() {
                                OutboundFailure::Io(handler::cancelled_error())
                            } else {
                                OutboundFailure::DialFailure
                            },
                        }));
                }
            }
        }
    }

    /// Preloads a new [`Handler`] with requests that are
    /// waiting to be sent to the newly connected peer.
    fn preload_new_handler(
        &mut self,
        handler: &mut Handler<TCodec>,
        peer: PeerId,
        connection_id: ConnectionId,
        remote_address: Option<Multiaddr>,
    ) {
        let mut connection = Connection::new(
            connection_id,
            remote_address,
            handler.active_streams.clone(),
        );

        if let Some(pending_requests) = self.pending_outbound_requests.remove(&peer) {
            for request in pending_requests {
                if request.cancellation.is_some() {
                    self.pending_cancellable_requests -= 1;
                }
                connection
                    .pending_outbound_responses
                    .insert(request.request_id);
                handler.on_behaviour_event(request);
            }
        }

        self.connected.entry(peer).or_default().push(connection);
    }
}

impl<TCodec> NetworkBehaviour for Behaviour<TCodec>
where
    TCodec: Codec + Send + Clone + 'static,
{
    type ConnectionHandler = Handler<TCodec>;
    type ToSwarm = Event<TCodec::Request, TCodec::Response>;

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let mut handler = Handler::new(
            self.inbound_protocols.clone(),
            self.codec.clone(),
            self.config.request_timeout,
            self.next_inbound_request_id.clone(),
            self.config.max_concurrent_streams,
        );

        self.preload_new_handler(&mut handler, peer, connection_id, None);

        Ok(handler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        _addresses: &[Multiaddr],
        _effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        let Some(peer) = maybe_peer else {
            return Ok(vec![]);
        };

        let mut addresses = Vec::new();
        if let Some(connections) = self.connected.get(&peer) {
            addresses.extend(connections.iter().filter_map(|c| c.remote_address.clone()))
        }

        let cached_addrs = self.addresses.get(&peer);
        addresses.extend(cached_addrs);

        Ok(addresses)
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        remote_address: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let mut handler = Handler::new(
            self.inbound_protocols.clone(),
            self.codec.clone(),
            self.config.request_timeout,
            self.next_inbound_request_id.clone(),
            self.config.max_concurrent_streams,
        );

        self.preload_new_handler(
            &mut handler,
            peer,
            connection_id,
            Some(remote_address.clone()),
        );

        Ok(handler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        self.addresses.on_swarm_event(&event);
        match event {
            FromSwarm::ConnectionEstablished(_) => {}
            FromSwarm::ConnectionClosed(connection_closed) => {
                self.on_connection_closed(connection_closed)
            }
            FromSwarm::AddressChange(address_change) => self.on_address_change(address_change),
            FromSwarm::DialFailure(dial_failure) => self.on_dial_failure(dial_failure),
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {
            handler::Event::Response {
                request_id,
                response,
            } => {
                let removed =
                    self.remove_pending_outbound_response(&peer, connection_id, request_id);
                debug_assert!(
                    removed,
                    "Expect request_id to be pending before receiving response.",
                );

                let message = Message::Response {
                    request_id,
                    response,
                };
                self.pending_events
                    .push_back(ToSwarm::GenerateEvent(Event::Message {
                        peer,
                        connection_id,
                        message,
                    }));
            }
            handler::Event::Request {
                request_id,
                request,
                sender,
            } => match self.get_connection_mut(&peer, connection_id) {
                Some(connection) => {
                    let inserted = connection.pending_inbound_responses.insert(request_id);
                    debug_assert!(inserted, "Expect id of new request to be unknown.");

                    let channel = ResponseChannel { sender };
                    let message = Message::Request {
                        request_id,
                        request,
                        channel,
                    };
                    self.pending_events
                        .push_back(ToSwarm::GenerateEvent(Event::Message {
                            peer,
                            connection_id,
                            message,
                        }));
                }
                None => {
                    tracing::debug!("Connection ({connection_id}) closed after `Event::Request` ({request_id}) has been emitted.");
                }
            },
            handler::Event::ResponseSent(request_id) => {
                let removed =
                    self.remove_pending_inbound_response(&peer, connection_id, request_id);
                debug_assert!(
                    removed,
                    "Expect request_id to be pending before response is sent."
                );

                self.pending_events
                    .push_back(ToSwarm::GenerateEvent(Event::ResponseSent {
                        peer,
                        connection_id,
                        request_id,
                    }));
            }
            handler::Event::ResponseOmission(request_id) => {
                let removed =
                    self.remove_pending_inbound_response(&peer, connection_id, request_id);
                debug_assert!(
                    removed,
                    "Expect request_id to be pending before response is omitted.",
                );

                self.pending_events
                    .push_back(ToSwarm::GenerateEvent(Event::InboundFailure {
                        peer,
                        connection_id,
                        request_id,
                        error: InboundFailure::ResponseOmission,
                    }));
            }
            handler::Event::OutboundTimeout(request_id) => {
                let removed =
                    self.remove_pending_outbound_response(&peer, connection_id, request_id);
                debug_assert!(
                    removed,
                    "Expect request_id to be pending before request times out."
                );

                self.pending_events
                    .push_back(ToSwarm::GenerateEvent(Event::OutboundFailure {
                        peer,
                        connection_id,
                        request_id,
                        error: OutboundFailure::Timeout,
                    }));
            }
            handler::Event::OutboundUnsupportedProtocols(request_id) => {
                let removed =
                    self.remove_pending_outbound_response(&peer, connection_id, request_id);
                debug_assert!(
                    removed,
                    "Expect request_id to be pending before failing to connect.",
                );

                self.pending_events
                    .push_back(ToSwarm::GenerateEvent(Event::OutboundFailure {
                        peer,
                        connection_id,
                        request_id,
                        error: OutboundFailure::UnsupportedProtocols,
                    }));
            }
            handler::Event::OutboundStreamFailed { request_id, error } => {
                let removed =
                    self.remove_pending_outbound_response(&peer, connection_id, request_id);
                debug_assert!(removed, "Expect request_id to be pending upon failure");

                self.pending_events
                    .push_back(ToSwarm::GenerateEvent(Event::OutboundFailure {
                        peer,
                        connection_id,
                        request_id,
                        error: OutboundFailure::Io(error),
                    }))
            }
            handler::Event::InboundTimeout(request_id) => {
                let removed =
                    self.remove_pending_inbound_response(&peer, connection_id, request_id);

                if removed {
                    self.pending_events
                        .push_back(ToSwarm::GenerateEvent(Event::InboundFailure {
                            peer,
                            connection_id,
                            request_id,
                            error: InboundFailure::Timeout,
                        }));
                } else {
                    // This happens when timeout is emitted before `read_request` finishes.
                    tracing::debug!(
                        "Inbound request timeout for an unknown request_id ({request_id})"
                    );
                }
            }
            handler::Event::InboundStreamFailed { request_id, error } => {
                let removed =
                    self.remove_pending_inbound_response(&peer, connection_id, request_id);

                if removed {
                    self.pending_events
                        .push_back(ToSwarm::GenerateEvent(Event::InboundFailure {
                            peer,
                            connection_id,
                            request_id,
                            error: InboundFailure::Io(error),
                        }));
                } else {
                    // This happens when `read_request` fails.
                    tracing::debug!("Inbound failure is reported for an unknown request_id ({request_id}): {error}");
                }
            }
        }
    }

    #[tracing::instrument(level = "trace", name = "NetworkBehaviour::poll", skip(self))]
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        if self.pending_cancellable_requests > 0 {
            for (peer, requests) in &mut self.pending_outbound_requests {
                let mut index = 0;
                while index < requests.len() {
                    let cancelled_connection =
                        requests[index]
                            .cancellation
                            .as_mut()
                            .and_then(|cancellation| {
                                if cancellation.poll_cancelled(cx) {
                                    cancellation.connection_id
                                } else {
                                    None
                                }
                            });
                    let Some(connection_id) = cancelled_connection else {
                        index += 1;
                        continue;
                    };
                    let request = requests.remove(index);
                    self.pending_cancellable_requests -= 1;
                    self.pending_events.retain(|event| {
                        !matches!(event, ToSwarm::Dial { opts } if opts.connection_id() == connection_id)
                    });
                    self.pending_events
                        .push_back(ToSwarm::GenerateEvent(Event::OutboundFailure {
                            peer: *peer,
                            connection_id,
                            request_id: request.request_id,
                            error: OutboundFailure::Io(handler::cancelled_error()),
                        }));
                }
            }
            self.pending_outbound_requests
                .retain(|_, requests| !requests.is_empty());
        }
        if let Some(ev) = self.pending_events.pop_front() {
            return Poll::Ready(ev);
        } else if self.pending_events.capacity() > EMPTY_QUEUE_SHRINK_THRESHOLD {
            self.pending_events.shrink_to_fit();
        }

        Poll::Pending
    }
}

/// Internal threshold for when to shrink the capacity
/// of empty queues. If the capacity of an empty queue
/// exceeds this threshold, the associated memory is
/// released.
const EMPTY_QUEUE_SHRINK_THRESHOLD: usize = 100;

/// Internal information tracked for an established connection.
struct Connection {
    id: ConnectionId,
    outbound_enabled: bool,
    active_streams: Arc<AtomicUsize>,
    remote_address: Option<Multiaddr>,
    /// Pending outbound responses where corresponding inbound requests have
    /// been received on this connection and emitted via `poll` but have not yet
    /// been answered.
    pending_outbound_responses: HashSet<OutboundRequestId>,
    /// Pending inbound responses for previously sent requests on this
    /// connection.
    pending_inbound_responses: HashSet<InboundRequestId>,
}

impl Connection {
    fn new(
        id: ConnectionId,
        remote_address: Option<Multiaddr>,
        active_streams: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            id,
            outbound_enabled: true,
            active_streams,
            remote_address,
            pending_outbound_responses: Default::default(),
            pending_inbound_responses: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use futures::{prelude::*, task::noop_waker_ref};
    use libp2p_swarm::handler::ConnectionHandlerEvent;

    use super::*;

    #[derive(Clone, Default)]
    struct TestCodec;

    #[derive(Debug, PartialEq, Eq)]
    struct Request(Vec<u8>);

    // These tests exercise queueing and handler preflight, never codec I/O.
    #[async_trait]
    impl Codec for TestCodec {
        type Protocol = &'static str;
        type Request = Request;
        type Response = ();

        async fn read_request<T>(&mut self, _: &Self::Protocol, _: &mut T) -> io::Result<Request>
        where
            T: AsyncRead + Unpin + Send,
        {
            panic!("unexpected request read")
        }

        async fn read_response<T>(&mut self, _: &Self::Protocol, _: &mut T) -> io::Result<()>
        where
            T: AsyncRead + Unpin + Send,
        {
            panic!("unexpected response read")
        }

        async fn write_request<T>(
            &mut self,
            _: &Self::Protocol,
            _: &mut T,
            _: Request,
        ) -> io::Result<()>
        where
            T: AsyncWrite + Unpin + Send,
        {
            panic!("unexpected request write")
        }

        async fn write_response<T>(
            &mut self,
            _: &Self::Protocol,
            _: &mut T,
            _: (),
        ) -> io::Result<()>
        where
            T: AsyncWrite + Unpin + Send,
        {
            panic!("unexpected response write")
        }
    }

    fn new_behaviour() -> Behaviour<TestCodec> {
        Behaviour::new(
            [
                ("/test/1", ProtocolSupport::Full),
                ("/inbound-only/1", ProtocolSupport::Inbound),
            ],
            Config::default(),
        )
    }

    fn establish(
        behaviour: &mut Behaviour<TestCodec>,
        peer: PeerId,
        connection_id: ConnectionId,
    ) -> Handler<TestCodec> {
        let address = "/memory/1".parse().unwrap();
        behaviour
            .handle_established_inbound_connection(connection_id, peer, &address, &address)
            .unwrap()
    }

    #[test]
    fn exact_send_rejects_missing_or_mismatched_connections_without_side_effects() {
        let mut behaviour = new_behaviour();
        let peer = PeerId::random();
        let other_peer = PeerId::random();
        let connection_id = ConnectionId::new_unchecked(1);
        let missing_id = ConnectionId::new_unchecked(2);
        let deadline = Instant::now() + Duration::from_secs(60);

        assert_eq!(
            behaviour.send_request_on_connection_with_deadline(
                &peer,
                connection_id,
                Request(vec![1]),
                deadline,
            ),
            Err(Request(vec![1]))
        );
        let _handler = establish(&mut behaviour, peer, connection_id);

        for (target, id) in [(peer, missing_id), (other_peer, connection_id)] {
            for cancellable in [false, true] {
                let request = Request(vec![1, 2, 3]);
                let allocation = request.0.as_ptr();
                let result = if cancellable {
                    behaviour
                        .send_request_on_connection_cancellable(&target, id, request, deadline)
                        .map(|(request_id, _)| request_id)
                } else {
                    behaviour
                        .send_request_on_connection_with_deadline(&target, id, request, deadline)
                };
                let returned = result.unwrap_err();
                assert_eq!(returned, Request(vec![1, 2, 3]));
                assert_eq!(returned.0.as_ptr(), allocation);
            }
        }

        assert_eq!(behaviour.next_outbound_request_id, OutboundRequestId(1));
        assert!(behaviour.pending_events.is_empty());
        assert!(behaviour.pending_outbound_requests.is_empty());
        assert_eq!(behaviour.pending_cancellable_requests, 0);
        assert!(!behaviour.has_any_pending_requests());
        let mut cx = Context::from_waker(noop_waker_ref());
        assert!(NetworkBehaviour::poll(&mut behaviour, &mut cx).is_pending());
    }

    #[test]
    fn exact_send_targets_only_the_requested_connection_and_tracks_responses() {
        let mut behaviour = new_behaviour();
        let peer = PeerId::random();
        let first = ConnectionId::new_unchecked(1);
        let second = ConnectionId::new_unchecked(2);
        let _first_handler = establish(&mut behaviour, peer, first);
        let _second_handler = establish(&mut behaviour, peer, second);
        let deadline = Instant::now() + Duration::from_secs(60);

        // Both choices differ from the legacy request-ID-based selection.
        for (index, target) in [first, second].into_iter().enumerate() {
            let request_id = behaviour
                .send_request_on_connection_with_deadline(
                    &peer,
                    target,
                    Request(vec![index as u8]),
                    deadline,
                )
                .unwrap();
            assert_eq!(request_id, OutboundRequestId(index as u64 + 1));
            assert!(behaviour.is_pending_outbound(&peer, &request_id));
            for id in [first, second] {
                assert_eq!(
                    behaviour
                        .get_connection_mut(&peer, id)
                        .unwrap()
                        .pending_outbound_responses
                        .contains(&request_id),
                    id == target
                );
                assert_eq!(
                    behaviour.has_pending_requests_on_connection(&peer, id),
                    id == target
                );
            }

            match behaviour.pending_events.pop_front().unwrap() {
                ToSwarm::NotifyHandler {
                    peer_id,
                    handler: NotifyHandler::One(id),
                    event,
                } => {
                    assert_eq!(peer_id, peer);
                    assert_eq!(id, target);
                    assert_eq!(event.request_id, request_id);
                    assert_eq!(event.request, Request(vec![index as u8]));
                    assert_eq!(event.deadline, Some(deadline));
                    assert_eq!(event.protocols.as_slice(), &["/test/1"]);
                    assert!(event.cancellation.is_none());
                }
                event => panic!("Unexpected event: {event:?}"),
            }

            behaviour.on_connection_handler_event(
                peer,
                target,
                handler::Event::Response {
                    request_id,
                    response: (),
                },
            );
            assert!(!behaviour.is_pending_outbound(&peer, &request_id));
            assert!(behaviour.has_pending_requests_on_connection(&peer, target));
            assert!(matches!(
                behaviour.pending_events.pop_front(),
                Some(ToSwarm::GenerateEvent(Event::Message {
                    peer: owner,
                    connection_id: id,
                    message: Message::Response { request_id: rid, .. },
                })) if owner == peer && id == target && rid == request_id
            ));
            assert!(!behaviour.has_pending_requests_on_connection(&peer, target));
        }

        assert!(behaviour.pending_events.is_empty());
        assert!(behaviour.pending_outbound_requests.is_empty());
        assert!(!behaviour.has_any_pending_requests());
    }

    fn assert_exact_request_stops_before_substream(cancelled: bool) {
        let mut behaviour = new_behaviour();
        let peer = PeerId::random();
        let connection_id = ConnectionId::new_unchecked(1);
        let mut handler = establish(&mut behaviour, peer, connection_id);
        let request = Request(vec![1]);
        let request_id = if cancelled {
            let (request_id, abort) = behaviour
                .send_request_on_connection_cancellable(
                    &peer,
                    connection_id,
                    request,
                    Instant::now() + Duration::from_secs(60),
                )
                .unwrap();
            abort.abort();
            request_id
        } else {
            behaviour
                .send_request_on_connection_with_deadline(
                    &peer,
                    connection_id,
                    request,
                    Instant::now(),
                )
                .unwrap()
        };
        let mut cx = Context::from_waker(noop_waker_ref());
        match NetworkBehaviour::poll(&mut behaviour, &mut cx) {
            Poll::Ready(ToSwarm::NotifyHandler {
                peer_id,
                handler: NotifyHandler::One(id),
                event,
            }) => {
                assert_eq!(peer_id, peer);
                assert_eq!(id, connection_id);
                handler.on_behaviour_event(event);
            }
            event => panic!("Unexpected event: {event:?}"),
        }
        assert!(behaviour.is_pending_outbound(&peer, &request_id));
        match ConnectionHandler::poll(&mut handler, &mut cx) {
            Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(event)) => {
                behaviour.on_connection_handler_event(peer, connection_id, event);
            }
            event => panic!("Unexpected handler event: {event:?}"),
        }
        assert!(!behaviour.is_pending_outbound(&peer, &request_id));
        assert!(behaviour.has_pending_requests_on_connection(&peer, connection_id));
        match NetworkBehaviour::poll(&mut behaviour, &mut cx) {
            Poll::Ready(ToSwarm::GenerateEvent(Event::OutboundFailure {
                peer: owner,
                connection_id: id,
                request_id: rid,
                error,
            })) => {
                assert_eq!(owner, peer);
                assert_eq!(id, connection_id);
                assert_eq!(rid, request_id);
                if cancelled {
                    assert!(
                        matches!(error, OutboundFailure::Io(e) if e.kind() == io::ErrorKind::Interrupted)
                    );
                } else {
                    assert!(matches!(error, OutboundFailure::Timeout));
                }
            }
            event => panic!("Unexpected event: {event:?}"),
        }
        assert!(!behaviour.has_pending_requests_on_connection(&peer, connection_id));
        assert!(!behaviour.has_any_pending_requests());
        assert!(ConnectionHandler::poll(&mut handler, &mut cx).is_pending());
        assert!(NetworkBehaviour::poll(&mut behaviour, &mut cx).is_pending());
    }

    #[test]
    fn expired_exact_request_times_out_without_opening_a_substream() {
        assert_exact_request_stops_before_substream(false);
    }

    #[test]
    fn cancelled_exact_request_stops_without_opening_a_substream() {
        assert_exact_request_stops_before_substream(true);
    }

    #[test]
    fn exact_send_does_not_reroute_when_the_connection_closes() {
        let mut behaviour = new_behaviour();
        let peer = PeerId::random();
        let closed = ConnectionId::new_unchecked(1);
        let healthy = ConnectionId::new_unchecked(2);
        let _closed_handler = establish(&mut behaviour, peer, closed);
        let _healthy_handler = establish(&mut behaviour, peer, healthy);
        let deadline = Instant::now() + Duration::from_secs(60);
        let request_id = behaviour
            .send_request_on_connection_with_deadline(&peer, closed, Request(vec![1]), deadline)
            .unwrap();
        let endpoint = ConnectedPoint::Listener {
            local_addr: "/memory/1".parse().unwrap(),
            send_back_addr: "/memory/2".parse().unwrap(),
        };
        behaviour.on_swarm_event(FromSwarm::ConnectionClosed(ConnectionClosed {
            peer_id: peer,
            connection_id: closed,
            endpoint: &endpoint,
            cause: None,
            remaining_established: 1,
        }));

        assert!(behaviour.is_connected(&peer));
        assert!(!behaviour.is_pending_outbound(&peer, &request_id));
        assert!(behaviour.has_pending_requests_on_connection(&peer, closed));
        assert!(!behaviour.has_pending_requests_on_connection(&peer, healthy));
        assert_eq!(
            behaviour.send_request_on_connection_with_deadline(
                &peer,
                closed,
                Request(vec![2]),
                deadline,
            ),
            Err(Request(vec![2]))
        );
        assert!(matches!(
            behaviour.pending_events.pop_front(),
            Some(ToSwarm::NotifyHandler { handler: NotifyHandler::One(id), .. }) if id == closed
        ));
        assert!(behaviour.has_pending_requests_on_connection(&peer, closed));
        assert!(matches!(
            behaviour.pending_events.pop_front(),
            Some(ToSwarm::GenerateEvent(Event::OutboundFailure {
                peer: owner,
                connection_id: id,
                request_id: rid,
                error: OutboundFailure::ConnectionClosed,
            })) if owner == peer && id == closed && rid == request_id
        ));
        assert!(!behaviour.has_pending_requests_on_connection(&peer, closed));
        assert!(!behaviour.has_any_pending_requests());
    }

    #[test]
    fn exact_connection_busy_query_tracks_active_streams_and_inbound_work() {
        let mut behaviour = new_behaviour();
        let peer = PeerId::random();
        let other_peer = PeerId::random();
        let connection_id = ConnectionId::new_unchecked(1);
        let other_id = ConnectionId::new_unchecked(2);
        let handler = establish(&mut behaviour, peer, connection_id);
        let _other_handler = establish(&mut behaviour, peer, other_id);

        assert!(!behaviour.has_pending_requests_on_connection(&peer, connection_id));
        handler.active_streams.store(1, Ordering::Release);
        assert!(behaviour.has_pending_requests_on_connection(&peer, connection_id));
        assert!(!behaviour.has_pending_requests_on_connection(&peer, other_id));
        assert!(!behaviour.has_pending_requests_on_connection(&other_peer, connection_id));
        handler.active_streams.store(0, Ordering::Release);
        assert!(!behaviour.has_pending_requests_on_connection(&peer, connection_id));

        let request_id = InboundRequestId(1);
        let (sender, _receiver) = oneshot::channel();
        behaviour.on_connection_handler_event(
            peer,
            connection_id,
            handler::Event::Request {
                request_id,
                request: Request(vec![1]),
                sender,
            },
        );
        assert!(behaviour.has_pending_requests_on_connection(&peer, connection_id));
        let request_event = behaviour.pending_events.pop_front().unwrap();
        assert!(behaviour.has_pending_requests_on_connection(&peer, connection_id));
        assert!(!behaviour.has_pending_requests_on_connection(&peer, other_id));
        assert!(!behaviour.has_pending_requests_on_connection(&other_peer, connection_id));
        behaviour.on_connection_handler_event(
            peer,
            connection_id,
            handler::Event::ResponseSent(request_id),
        );
        assert!(behaviour.has_pending_requests_on_connection(&peer, connection_id));
        assert!(matches!(
            behaviour.pending_events.pop_front(),
            Some(ToSwarm::GenerateEvent(Event::ResponseSent { .. }))
        ));
        assert!(!behaviour.has_pending_requests_on_connection(&peer, connection_id));
        drop(request_event);
    }

    #[test]
    fn legacy_send_still_dials_and_is_not_exact_connection_work() {
        let mut behaviour = new_behaviour();
        let peer = PeerId::random();
        let request_id = behaviour.send_request(&peer, Request(vec![1]));
        let dial_id = match behaviour.pending_events.front().unwrap() {
            ToSwarm::Dial { opts } => opts.connection_id(),
            event => panic!("Unexpected event: {event:?}"),
        };

        assert!(behaviour.is_pending_outbound(&peer, &request_id));
        assert!(behaviour.has_pending_connection_requests());
        assert!(!behaviour.has_pending_requests_on_connection(&peer, dial_id));
        assert_eq!(
            behaviour.send_request_on_connection_with_deadline(
                &peer,
                dial_id,
                Request(vec![2]),
                Instant::now() + Duration::from_secs(60),
            ),
            Err(Request(vec![2]))
        );
        assert_eq!(behaviour.next_outbound_request_id, OutboundRequestId(2));
        assert_eq!(behaviour.pending_events.len(), 1);
        let queued = &behaviour.pending_outbound_requests[&peer];
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].request_id, request_id);
        assert_eq!(queued[0].request, Request(vec![1]));
        assert!(queued[0].deadline.is_none());
        assert!(queued[0].cancellation.is_none());
    }

    #[test]
    fn unpinned_sends_skip_disabled_connections_but_exact_sends_bypass_the_flag() {
        let mut behaviour = new_behaviour();
        let peer = PeerId::random();
        let other_peer = PeerId::random();
        let first = ConnectionId::new_unchecked(1);
        let candidate = ConnectionId::new_unchecked(2);
        let third = ConnectionId::new_unchecked(3);
        let missing = ConnectionId::new_unchecked(4);
        let _first_handler = establish(&mut behaviour, peer, first);
        let _candidate_handler = establish(&mut behaviour, peer, candidate);
        let _third_handler = establish(&mut behaviour, peer, third);

        assert!(!behaviour.set_connection_outbound_enabled(&peer, missing, false));
        assert!(!behaviour.set_connection_outbound_enabled(&other_peer, candidate, false));
        for expected in [candidate, third, first] {
            behaviour.send_request(&peer, Request(vec![1]));
            assert!(matches!(
                behaviour.pending_events.pop_front(),
                Some(ToSwarm::NotifyHandler { handler: NotifyHandler::One(id), .. })
                    if id == expected
            ));
        }

        assert!(behaviour.has_pending_requests_on_connection(&peer, candidate));
        assert!(behaviour.set_connection_outbound_enabled(&peer, candidate, false));
        assert!(behaviour.has_pending_requests_on_connection(&peer, candidate));
        for expected in [first, third] {
            behaviour.send_request(&peer, Request(vec![2]));
            assert!(matches!(
                behaviour.pending_events.pop_front(),
                Some(ToSwarm::NotifyHandler { handler: NotifyHandler::One(id), .. })
                    if id == expected
            ));
        }

        let request_id = behaviour
            .send_request_on_connection_with_deadline(
                &peer,
                candidate,
                Request(vec![3]),
                Instant::now() + Duration::from_secs(60),
            )
            .unwrap();
        assert!(behaviour.is_pending_outbound(&peer, &request_id));
        assert!(matches!(
            behaviour.pending_events.pop_front(),
            Some(ToSwarm::NotifyHandler { handler: NotifyHandler::One(id), .. })
                if id == candidate
        ));

        assert!(behaviour.set_connection_outbound_enabled(&peer, candidate, true));
        behaviour.send_request(&peer, Request(vec![4]));
        assert!(matches!(
            behaviour.pending_events.pop_front(),
            Some(ToSwarm::NotifyHandler { handler: NotifyHandler::One(id), .. })
                if id == candidate
        ));
        assert!(behaviour.pending_events.is_empty());
        assert!(behaviour.pending_outbound_requests.is_empty());
    }

    #[test]
    fn unpinned_send_with_all_connections_disabled_uses_the_dial_queue() {
        let mut behaviour = new_behaviour();
        let peer = PeerId::random();
        let connection_id = ConnectionId::new_unchecked(1);
        let _handler = establish(&mut behaviour, peer, connection_id);
        assert!(behaviour.set_connection_outbound_enabled(&peer, connection_id, false));

        let request_id = behaviour.send_request(&peer, Request(vec![1]));
        assert!(behaviour.is_pending_outbound(&peer, &request_id));
        assert!(!behaviour.has_pending_requests_on_connection(&peer, connection_id));
        assert_eq!(behaviour.pending_outbound_requests[&peer].len(), 1);
        assert!(matches!(
            behaviour.pending_events.pop_front(),
            Some(ToSwarm::Dial { .. })
        ));
        assert!(behaviour.pending_events.is_empty());
        assert!(behaviour
            .get_connection_mut(&peer, connection_id)
            .unwrap()
            .pending_outbound_responses
            .is_empty());
    }
}
