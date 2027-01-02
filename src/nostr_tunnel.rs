//! BIP324 sessions with makers known by their `npub`, carried over Nostr
//! relays.
//!
//! Such a maker publishes no network address. Each side holds a loopback
//! socket whose bytes travel as ephemeral Nostr events, so the BIP324
//! handshake, the maker's session signature and every swap message run over
//! it unchanged. Each event is NIP-44 encrypted to the peer and signed by its
//! sender: a relay learns who talks to whom and when, never what, and cannot
//! answer in the maker's name, since only the key the maker's bond commits to
//! reads a taker's opening and signs the replies. Every frame goes to every
//! relay. Sequence numbers, acks and retransmits restore the byte stream when
//! a relay drops, repeats or reorders events, and a session whose data stays
//! unacknowledged for [`GIVE_UP`] is reset.

use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    convert::TryInto,
    io::{self, ErrorKind, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bitcoin::Network;
use crossbeam_channel::{bounded, never, select, tick, Receiver, RecvTimeoutError, Sender};
use nostr::{
    event::{Event, EventBuilder, Kind, Tag, TagStandard},
    filter::{Filter, MatchEventOptions},
    key::{Keys, PublicKey},
    message::{ClientMessage, RelayMessage, SubscriptionId},
    nips::nip44,
    types::Timestamp,
    util::JsonUtil,
};
use tungstenite::{stream::MaybeTlsStream, Message, WebSocket};

use crate::{
    bip324_stream::BIP324_PREAMBLE,
    maker::nostr::{connect_relay_over, NostrRoute},
};

/// Bytes of the stream one event carries.
const CHUNK: usize = 16 * 1024;
/// Frames a side may have unacknowledged before it stops reading its socket.
const WINDOW: usize = 32;
/// Frames held ahead of a gap; later ones are dropped and come again.
const REORDER_LIMIT: usize = 2 * WINDOW;
/// The wait before a frame is first sent again; it doubles up to
/// [`RETRANSMIT_MAX`].
const RETRANSMIT_FIRST: Duration = Duration::from_secs(1);
/// The longest wait between two sends of one frame.
const RETRANSMIT_MAX: Duration = Duration::from_secs(8);
/// How long a frame may go unacknowledged before its session is reset.
pub(crate) const GIVE_UP: Duration = Duration::from_secs(120);
/// How long a session outlives the end of this side's stream: time for its
/// last frames to be acknowledged, short of [`GIVE_UP`], so a peer cannot hold
/// a maker's session slot long after the maker has closed the connection.
const LINGER: Duration = Duration::from_secs(20);
/// How often a session looks for frames due again.
const TICK: Duration = Duration::from_millis(250);
/// How long a relay link waits on its socket before sending what is queued.
const RELAY_POLL: Duration = Duration::from_millis(50);
/// How long a write to a relay may make no progress before the link drops and
/// reconnects.
const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a relay may stay silent before the link pings it.
const RELAY_PING_AFTER: Duration = Duration::from_secs(20);
/// How long a relay may stay silent, pinged or not, before the link takes the
/// connection for dead and reconnects: a connection left half-open delivers
/// no error to a link with nothing to send.
const RELAY_SILENCE: Duration = Duration::from_secs(50);
/// Events dated further back are ignored. Wide enough for the clocks of a
/// taker and a maker to disagree; a replayed frame changes nothing.
const MAX_EVENT_AGE_SECS: u64 = 600;
/// Events dated further ahead are ignored.
const MAX_EVENT_SKEW_SECS: u64 = 300;
/// The NIP-40 lifetime of an event, past which relays may drop it.
const EVENT_EXPIRY_SECS: u64 = 120;
/// Sessions a maker serves at once.
const MAX_SESSIONS: usize = 64;
/// Ended sessions a maker remembers, so their late frames open nothing.
const ENDED_MEMORY: usize = 1024;
/// Frames a link sends before it reads again, so a backlog cannot hold back
/// the acknowledgements that would let its sessions stop retransmitting.
const RELAY_SEND_BATCH: usize = 32;
/// Messages a link reads, when they are ready, before it sends again: more
/// than a batch draws in relay replies, so those cannot pile up ahead of the
/// acknowledgements behind them. The reads also stop after [`RELAY_POLL`], so
/// a relay that keeps sending cannot hold queued frames back.
const RELAY_READ_BATCH: usize = 4 * RELAY_SEND_BATCH;
/// Frames queued for one relay while it is down; further ones are dropped.
const RELAY_QUEUE: usize = 1024;
/// Events received but not yet taken by a session.
const INBOUND_QUEUE: usize = 1024;
/// How long a maker waits for its own listener to accept a session.
const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a write to the local socket may block before the session resets.
const LOCAL_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a maker waits for a relay connection.
const MAKER_RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// The ephemeral event kind carrying sessions on `network`.
pub(crate) fn tunnel_kind(network: Network) -> Kind {
    Kind::Custom(match network {
        Network::Bitcoin => 23790,
        Network::Signet => 23791,
        Network::Regtest => 23792,
        Network::Testnet => 23793,
        Network::Testnet4 => 23794,
    })
}

/// Names one session between a taker key and a maker.
type SessionId = [u8; 16];

/// What a frame carries.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Body {
    /// Bytes of the sender's stream, the `seq`th frame of it.
    Data { seq: u32, bytes: Vec<u8> },
    /// The sender's stream ends after frame `seq - 1`.
    Fin { seq: u32 },
    /// Only the acknowledgement the frame carries.
    Ack,
    /// The sender has dropped the session.
    Reset,
}

/// One event's content, before encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Frame {
    session: SessionId,
    /// Every frame of the peer's stream below this one has arrived.
    ack: u32,
    body: Body,
}

impl Frame {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(25 + CHUNK);
        out.extend_from_slice(&self.session);
        out.extend_from_slice(&self.ack.to_be_bytes());
        match &self.body {
            Body::Data { seq, bytes } => {
                out.push(0);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(bytes);
            }
            Body::Fin { seq } => {
                out.push(1);
                out.extend_from_slice(&seq.to_be_bytes());
            }
            Body::Ack => out.push(2),
            Body::Reset => out.push(3),
        }
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let session = bytes.get(..16)?.try_into().ok()?;
        let ack = u32::from_be_bytes(bytes.get(16..20)?.try_into().ok()?);
        let tag = *bytes.get(20)?;
        let rest = &bytes[21..];
        let seq = || -> Option<u32> { Some(u32::from_be_bytes(rest.get(..4)?.try_into().ok()?)) };
        let body = match tag {
            0 if (5..=4 + CHUNK).contains(&rest.len()) => Body::Data {
                seq: seq()?,
                bytes: rest[4..].to_vec(),
            },
            1 if rest.len() == 4 => Body::Fin { seq: seq()? },
            2 if rest.is_empty() => Body::Ack,
            3 if rest.is_empty() => Body::Reset,
            _ => return None,
        };
        Some(Self { session, ack, body })
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `frame` as an event `keys` signs, readable only by `to`.
fn seal(keys: &Keys, to: &PublicKey, kind: Kind, frame: &Frame) -> Option<Event> {
    let content = nip44::encrypt(keys.secret_key(), to, frame.encode(), nip44::Version::V2).ok()?;
    let expiry = Timestamp::from_secs(now_secs() + EVENT_EXPIRY_SECS);
    EventBuilder::new(kind, content)
        .tag(Tag::public_key(*to))
        .tag(Tag::from_standardized(TagStandard::Expiration(expiry)))
        .sign_with_keys(keys)
        .ok()
}

/// The frame `event` carries for `keys`, if it decrypts to one.
fn unseal(keys: &Keys, event: &Event) -> Option<Frame> {
    let plain = nip44::decrypt_to_bytes(keys.secret_key(), &event.pubkey, &event.content).ok()?;
    Frame::decode(&plain)
}

/// A frame sent and not yet acknowledged.
struct Pending {
    body: Body,
    first_sent: Instant,
    last_sent: Instant,
    wait: Duration,
}

/// What a received frame gives the local socket.
#[derive(Debug, Default, PartialEq, Eq)]
struct Delivery {
    bytes: Vec<u8>,
    fin: bool,
    reset: bool,
    ack_owed: bool,
}

/// Both directions of one session's byte stream.
struct Reliable {
    next_seq: u32,
    unacked: BTreeMap<u32, Pending>,
    recv_next: u32,
    ahead: BTreeMap<u32, Body>,
    fin_sent: Option<Instant>,
    fin_received: bool,
    heard_back: bool,
}

impl Reliable {
    fn new() -> Self {
        Self {
            next_seq: 0,
            unacked: BTreeMap::new(),
            recv_next: 0,
            ahead: BTreeMap::new(),
            fin_sent: None,
            fin_received: false,
            heard_back: false,
        }
    }

    fn track(&mut self, body: impl FnOnce(u32) -> Body, now: Instant) -> Body {
        let seq = self.next_seq;
        self.next_seq += 1;
        let body = body(seq);
        self.unacked.insert(
            seq,
            Pending {
                body: body.clone(),
                first_sent: now,
                last_sent: now,
                wait: RETRANSMIT_FIRST,
            },
        );
        body
    }

    fn send_bytes(&mut self, bytes: Vec<u8>, now: Instant) -> Body {
        self.track(|seq| Body::Data { seq, bytes }, now)
    }

    fn send_fin(&mut self, now: Instant) -> Body {
        self.fin_sent = Some(now);
        self.track(|seq| Body::Fin { seq }, now)
    }

    fn receive(&mut self, frame: Frame) -> Delivery {
        self.unacked.retain(|seq, _| *seq >= frame.ack);
        self.heard_back |= frame.ack > 0;
        let mut out = Delivery::default();
        let seq = match &frame.body {
            Body::Ack => return out,
            Body::Reset => {
                out.reset = true;
                return out;
            }
            Body::Data { seq, .. } | Body::Fin { seq } => *seq,
        };
        out.ack_owed = true;
        if self.fin_received || seq < self.recv_next {
            return out;
        }
        if seq > self.recv_next {
            if self.ahead.len() < REORDER_LIMIT {
                self.ahead.insert(seq, frame.body);
            }
            return out;
        }
        let mut next = Some(frame.body);
        while let Some(body) = next {
            self.recv_next += 1;
            match body {
                Body::Data { bytes, .. } => out.bytes.extend(bytes),
                _ => {
                    self.fin_received = true;
                    out.fin = true;
                    self.ahead.clear();
                    break;
                }
            }
            next = self.ahead.remove(&self.recv_next);
        }
        out
    }

    /// The oldest unacknowledged frame, once its wait is over. Frames after
    /// it wait their turn: the peer keeps what arrived past a gap, so filling
    /// the gap acknowledges them, and the next one missing becomes the oldest.
    fn due(&mut self, now: Instant) -> Option<Body> {
        let oldest = self.unacked.values_mut().next()?;
        if now.saturating_duration_since(oldest.last_sent) < oldest.wait {
            return None;
        }
        oldest.last_sent = now;
        oldest.wait = (oldest.wait * 2).min(RETRANSMIT_MAX);
        Some(oldest.body.clone())
    }

    /// Whether a frame has gone unacknowledged for [`GIVE_UP`], or the
    /// session has not finished within [`LINGER`] of this side ending its
    /// stream, whatever the peer has acknowledged.
    fn stalled(&self, now: Instant) -> bool {
        let unacked = self
            .unacked
            .values()
            .next()
            .is_some_and(|oldest| now.saturating_duration_since(oldest.first_sent) >= GIVE_UP);
        let lingered = !self.finished()
            && self
                .fin_sent
                .is_some_and(|at| now.saturating_duration_since(at) >= LINGER);
        unacked || lingered
    }

    fn window_open(&self) -> bool {
        self.unacked.len() < WINDOW
    }

    fn finished(&self) -> bool {
        self.fin_sent.is_some() && self.fin_received && self.unacked.is_empty()
    }

    /// Whether the peer has acknowledged any frame of this side's stream.
    /// A peer that has not cannot have completed a BIP324 handshake, whose
    /// later bytes depend on this side's first ones.
    fn heard_back(&self) -> bool {
        self.heard_back
    }
}

/// Reads `socket` in chunks into `chunks`, then `None` once it ends.
fn pump_socket(mut socket: TcpStream, chunks: Sender<Option<Vec<u8>>>) {
    loop {
        let mut buf = vec![0; CHUNK];
        match socket.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                buf.truncate(n);
                if chunks.send(Some(buf)).is_err() {
                    return;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
                ) => {}
            Err(_) => break,
        }
    }
    let _ = chunks.send(None);
}

/// What wakes a session.
enum Wake {
    Local(Option<Vec<u8>>),
    Peer(Option<Frame>),
    Tick,
}

/// Carries `local`'s bytes to the peer as frames `send` delivers, and the
/// peer's frames from `inbound` back to `local`, until both streams have
/// ended, either side resets, the session [stalls](Reliable::stalled), or a
/// write to `local` blocks for `write_timeout`.
fn run_session(
    local: TcpStream,
    session: SessionId,
    inbound: Receiver<Frame>,
    send: impl Fn(Frame),
    write_timeout: Duration,
) {
    let (chunks_tx, chunks_rx) = bounded(2);
    let pump = local
        .set_write_timeout(Some(write_timeout))
        .and_then(|()| local.try_clone())
        .and_then(|reader| {
            thread::Builder::new()
                .name("nostr-session-pump".to_string())
                .spawn(move || pump_socket(reader, chunks_tx))
        })
        .map(|pump| (pump, chunks_rx));
    carry(local, pump, session, inbound, send);
}

/// The thread reading a session's local socket, and the chunks it reads.
type Pump = (thread::JoinHandle<()>, Receiver<Option<Vec<u8>>>);

/// Runs a [session](run_session) once `pump` reads its local socket. A session
/// whose pump could not start is reset at once, as nothing would ever end it.
fn carry(
    local: TcpStream,
    pump: io::Result<Pump>,
    session: SessionId,
    inbound: Receiver<Frame>,
    send: impl Fn(Frame),
) {
    let Ok((pump, chunks_rx)) = pump else {
        send(Frame {
            session,
            ack: 0,
            body: Body::Reset,
        });
        return;
    };
    let mut writer = local;
    let ticker = tick(TICK);
    let paused = never();
    let mut link = Reliable::new();
    let mut reading = true;
    let reset = |link: &Reliable| Frame {
        session,
        ack: link.recv_next,
        body: Body::Reset,
    };

    loop {
        let source = if reading && link.window_open() {
            &chunks_rx
        } else {
            &paused
        };
        let wake = select! {
            recv(source) -> chunk => Wake::Local(chunk.ok().flatten()),
            recv(inbound) -> frame => Wake::Peer(frame.ok()),
            recv(ticker) -> _ => Wake::Tick,
        };
        let now = Instant::now();
        match wake {
            Wake::Local(Some(bytes)) => {
                let body = link.send_bytes(bytes, now);
                send(Frame {
                    session,
                    ack: link.recv_next,
                    body,
                });
            }
            Wake::Local(None) if !link.heard_back() => {
                send(reset(&link));
                break;
            }
            Wake::Local(None) => {
                reading = false;
                let body = link.send_fin(now);
                send(Frame {
                    session,
                    ack: link.recv_next,
                    body,
                });
            }
            Wake::Peer(None) => break,
            Wake::Peer(Some(first)) => {
                let mut ack_owed = false;
                let mut ended = false;
                for frame in std::iter::once(first).chain(inbound.try_iter()) {
                    let delivery = link.receive(frame);
                    if delivery.reset {
                        ended = true;
                        break;
                    }
                    if !delivery.bytes.is_empty() && writer.write_all(&delivery.bytes).is_err() {
                        send(reset(&link));
                        ended = true;
                        break;
                    }
                    if delivery.fin {
                        let _ = writer.shutdown(Shutdown::Write);
                    }
                    ack_owed |= delivery.ack_owed;
                }
                if ended {
                    break;
                }
                if ack_owed {
                    send(Frame {
                        session,
                        ack: link.recv_next,
                        body: Body::Ack,
                    });
                }
            }
            Wake::Tick => {
                if link.stalled(now) {
                    log::debug!("Nostr session stalled; resetting it");
                    send(reset(&link));
                    break;
                }
                if let Some(body) = link.due(now) {
                    send(Frame {
                        session,
                        ack: link.recv_next,
                        body,
                    });
                }
            }
        }
        if link.finished() {
            break;
        }
    }
    let _ = writer.shutdown(Shutdown::Both);
    drop(chunks_rx);
    let _ = pump.join();
}

/// Connections to every relay, each kept by its own thread, sharing one
/// subscription. Events go to every relay; verified, fresh ones matching the
/// subscription come back on `inbound`. Dropping it ends the connections.
struct RelayHub {
    links: Vec<Sender<String>>,
    inbound: Receiver<Event>,
    subscribed: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
}

impl RelayHub {
    fn start(
        relays: &[String],
        route: &NostrRoute,
        filter: Filter,
        connect_timeout: Duration,
    ) -> Self {
        let (inbound_tx, inbound) = bounded(INBOUND_QUEUE);
        let subscribed = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut links = Vec::with_capacity(relays.len());
        for relay in relays {
            let (outbound_tx, outbound) = bounded(RELAY_QUEUE);
            let link = RelayLink {
                relay: relay.clone(),
                route: route.clone(),
                filter: filter.clone(),
                outbound,
                inbound: inbound_tx.clone(),
                subscribed: subscribed.clone(),
                shutdown: shutdown.clone(),
                connect_timeout,
            };
            match thread::Builder::new()
                .name(format!("nostr-link-{relay}"))
                .spawn(move || link.run())
            {
                Ok(_) => links.push(outbound_tx),
                Err(e) => log::warn!("Cannot start a Nostr relay link to {relay}: {e}"),
            }
        }
        Self {
            links,
            inbound,
            subscribed,
            shutdown,
        }
    }

    fn publish(&self, event: Event) {
        let json = ClientMessage::event(event).as_json();
        for link in &self.links {
            let _ = link.try_send(json.clone());
        }
    }

    /// Whether a relay has taken the subscription by `deadline`.
    fn wait_subscribed(&self, deadline: Instant) -> bool {
        while self.subscribed.load(Ordering::SeqCst) == 0 {
            if Instant::now() >= deadline || self.links.is_empty() {
                return false;
            }
            thread::sleep(Duration::from_millis(20));
        }
        true
    }
}

impl Drop for RelayHub {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

/// A relay's TCP stream whose reads fail with `WouldBlock` once `until` has
/// passed. A websocket read returns only a whole message, so without this a
/// relay that keeps sending parts of one could hold it past a read phase.
struct ReadDeadline {
    tcp: TcpStream,
    until: Rc<Cell<Option<Instant>>>,
}

impl Read for ReadDeadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self
            .until
            .get()
            .is_some_and(|until| Instant::now() >= until)
        {
            return Err(ErrorKind::WouldBlock.into());
        }
        self.tcp.read(buf)
    }
}

impl Write for ReadDeadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// A websocket to a relay, its reads bounded by a [`ReadDeadline`].
type RelaySocket = WebSocket<MaybeTlsStream<ReadDeadline>>;

/// One relay connection of a [`RelayHub`], reconnected until shutdown.
struct RelayLink {
    relay: String,
    route: NostrRoute,
    filter: Filter,
    outbound: Receiver<String>,
    inbound: Sender<Event>,
    subscribed: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    connect_timeout: Duration,
}

impl RelayLink {
    fn run(self) {
        let mut backoff = Duration::from_secs(1);
        while !self.shutdown.load(Ordering::SeqCst) {
            let read_until = Rc::new(Cell::new(None));
            let deadline = |tcp| ReadDeadline {
                tcp,
                until: read_until.clone(),
            };
            match connect_relay_over(&self.relay, &self.route, self.connect_timeout, deadline) {
                Ok(socket) => {
                    backoff = Duration::from_secs(1);
                    if let Err(e) = self.serve(socket, &read_until) {
                        log::debug!("Nostr relay link to {} dropped: {e}", self.relay);
                    }
                }
                Err(e) => log::warn!("Cannot reach Nostr relay {}: {e}", self.relay),
            }
            let until = Instant::now() + backoff;
            while Instant::now() < until && !self.shutdown.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(100));
            }
            backoff = (backoff * 2).min(Duration::from_secs(10));
        }
    }

    fn serve(
        &self,
        mut socket: RelaySocket,
        read_until: &Cell<Option<Instant>>,
    ) -> tungstenite::Result<()> {
        let tcp = match socket.get_mut() {
            MaybeTlsStream::Plain(stream) => Some(&mut stream.tcp),
            MaybeTlsStream::Rustls(tls) => Some(&mut tls.sock.tcp),
            _ => None,
        };
        if let Some(tcp) = tcp {
            tcp.set_read_timeout(Some(RELAY_POLL))?;
            tcp.set_write_timeout(Some(RELAY_WRITE_TIMEOUT))?;
        }
        let since = Timestamp::from_secs(now_secs().saturating_sub(MAX_EVENT_AGE_SECS));
        let request = ClientMessage::req(
            SubscriptionId::generate(),
            vec![self.filter.clone().since(since)],
        );
        socket.send(Message::Text(request.as_json().into()))?;
        let mut counted = false;
        let result = self.pump(&mut socket, read_until, &mut counted);
        if counted {
            self.subscribed.fetch_sub(1, Ordering::SeqCst);
        }
        let _ = socket.close(None);
        result
    }

    fn pump(
        &self,
        socket: &mut RelaySocket,
        read_until: &Cell<Option<Instant>>,
        counted: &mut bool,
    ) -> tungstenite::Result<()> {
        let mut heard = Instant::now();
        let mut pinged = false;
        while !self.shutdown.load(Ordering::SeqCst) {
            for json in self.outbound.try_iter().take(RELAY_SEND_BATCH) {
                socket.send(Message::Text(json.into()))?;
                if self.shutdown.load(Ordering::SeqCst) {
                    return Ok(());
                }
            }
            let until = Instant::now() + RELAY_POLL;
            read_until.set(Some(until));
            for _ in 0..RELAY_READ_BATCH {
                match socket.read() {
                    Ok(message) => {
                        heard = Instant::now();
                        pinged = false;
                        self.take(message, counted)?;
                        if heard >= until {
                            break;
                        }
                    }
                    Err(tungstenite::Error::Io(e))
                        if matches!(
                            e.kind(),
                            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                        ) =>
                    {
                        let silent = heard.elapsed();
                        if silent >= RELAY_SILENCE {
                            return Err(io::Error::new(
                                ErrorKind::TimedOut,
                                format!("relay silent for {}s", silent.as_secs()),
                            )
                            .into());
                        }
                        if !pinged && silent >= RELAY_PING_AFTER {
                            socket.send(Message::Ping(Default::default()))?;
                            pinged = true;
                        }
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    fn take(&self, message: Message, counted: &mut bool) -> tungstenite::Result<()> {
        let text = match message {
            Message::Text(text) => text,
            Message::Close(_) => return Err(tungstenite::Error::ConnectionClosed),
            _ => return Ok(()),
        };
        match RelayMessage::from_json(text.as_str()) {
            Ok(RelayMessage::Event { event, .. }) => {
                let event = event.into_owned();
                if is_fresh(&event)
                    && self.filter.match_event(&event, MatchEventOptions::new())
                    && event.verify().is_ok()
                {
                    let _ = self.inbound.try_send(event);
                }
            }
            Ok(RelayMessage::EndOfStoredEvents(_)) if !*counted => {
                *counted = true;
                self.subscribed.fetch_add(1, Ordering::SeqCst);
            }
            Ok(RelayMessage::Ok {
                status: false,
                message,
                ..
            }) => log::debug!("Nostr relay {} refused an event: {message}", self.relay),
            Ok(RelayMessage::Closed { message, .. }) => {
                return Err(io::Error::other(format!("subscription closed: {message}")).into())
            }
            _ => {}
        }
        Ok(())
    }
}

fn is_fresh(event: &Event) -> bool {
    let now = now_secs();
    let at = event.created_at.as_secs();
    now.saturating_sub(MAX_EVENT_AGE_SECS) <= at && at <= now.saturating_add(MAX_EVENT_SKEW_SECS)
}

/// A connected socket pair on loopback: one end for the caller, one for the
/// session that carries its bytes.
fn loopback_pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let local = TcpStream::connect(listener.local_addr()?)?;
    let expected = local.local_addr()?;
    loop {
        let (bridge, from) = listener.accept()?;
        if from == expected {
            local.set_nodelay(true)?;
            bridge.set_nodelay(true)?;
            return Ok((local, bridge));
        }
    }
}

/// How a taker opens sessions with makers known by their `npub`.
#[derive(Debug, Clone)]
pub(crate) struct RelayDialer {
    relays: Vec<String>,
    route: NostrRoute,
    network: Network,
}

impl RelayDialer {
    /// Sessions over `relays`, reached over `route`.
    pub(crate) fn new(relays: Vec<String>, route: NostrRoute, network: Network) -> Self {
        Self {
            relays,
            route,
            network,
        }
    }

    /// The route one session's relay connections take. Through Tor each
    /// session gets SOCKS credentials of its own, so Tor's default
    /// `IsolateSOCKSAuth` puts it on a circuit no other session shares, and a
    /// relay cannot link the sessions of one swap by their circuit.
    fn session_route(&self) -> NostrRoute {
        match &self.route {
            NostrRoute::Tor { socks_port, .. } => NostrRoute::Tor {
                socks_port: *socks_port,
                auth_password: format!("{:032x}", secp256k1::rand::random::<u128>()),
            },
            NostrRoute::Direct => NostrRoute::Direct,
        }
    }

    /// A loopback socket whose bytes reach `maker` over the relays, under a
    /// key made for this session alone. Fails when no relay has taken the
    /// session's subscription within `timeout`.
    pub(crate) fn connect(&self, maker: PublicKey, timeout: Duration) -> io::Result<TcpStream> {
        let keys = Keys::generate();
        let session: SessionId = secp256k1::rand::random();
        let kind = tunnel_kind(self.network);
        let filter = Filter::new()
            .kind(kind)
            .author(maker)
            .pubkey(keys.public_key());
        let hub = Arc::new(RelayHub::start(
            &self.relays,
            &self.session_route(),
            filter,
            timeout,
        ));
        if !hub.wait_subscribed(Instant::now() + timeout) {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "no Nostr relay took the session's subscription",
            ));
        }
        let (local, bridge) = loopback_pair()?;
        thread::Builder::new()
            .name("nostr-session".to_string())
            .spawn(move || {
                let (frames_tx, frames) = bounded(INBOUND_QUEUE);
                let done = Arc::new(AtomicBool::new(false));
                let feeder = {
                    let (hub, keys, done) = (hub.clone(), keys.clone(), done.clone());
                    thread::Builder::new()
                        .name("nostr-session-feed".to_string())
                        .spawn(move || feed(&hub.inbound, &keys, maker, session, &frames_tx, &done))
                };
                if feeder.is_ok() {
                    run_session(
                        bridge,
                        session,
                        frames,
                        |frame| {
                            if let Some(event) = seal(&keys, &maker, kind, &frame) {
                                hub.publish(event);
                            }
                        },
                        LOCAL_WRITE_TIMEOUT,
                    );
                }
                done.store(true, Ordering::SeqCst);
                if let Ok(feeder) = feeder {
                    let _ = feeder.join();
                }
            })?;
        Ok(local)
    }
}

/// Hands a taker session the frames `maker` sends it among the relays'
/// `inbound` events, until `done` is set or the session stops taking them.
/// `done` is checked between events too, so a relay that never falls quiet
/// cannot keep the feed, and with it the session's relay links, alive.
fn feed(
    inbound: &Receiver<Event>,
    keys: &Keys,
    maker: PublicKey,
    session: SessionId,
    frames: &Sender<Frame>,
    done: &AtomicBool,
) {
    while !done.load(Ordering::SeqCst) {
        match inbound.recv_timeout(Duration::from_millis(500)) {
            Ok(event) if event.pubkey == maker => {
                let frame = unseal(keys, &event).filter(|frame| frame.session == session);
                if let Some(frame) = frame {
                    if frames.send(frame).is_err() {
                        return;
                    }
                }
            }
            Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Whether `frame` may open a session: the first frame of a stream that
/// starts as BIP324 does, never in the plaintext framing.
fn opens_bip324(frame: &Frame) -> bool {
    match &frame.body {
        Body::Data { seq: 0, bytes } if frame.ack == 0 => {
            let n = bytes.len().min(BIP324_PREAMBLE.len());
            bytes[..n] == BIP324_PREAMBLE[..n]
        }
        _ => false,
    }
}

/// What a maker does with a frame of a session it is not serving.
#[derive(Debug, PartialEq, Eq)]
enum Admission {
    /// Start the session.
    Open,
    /// Answer with a reset.
    Refuse,
    /// Drop the frame. The opening frame may still be on its way, and the
    /// taker sends it again until it is acknowledged.
    Wait,
    /// Remember the session as ended without answering: its taker cancelled
    /// it, so an opening still on its way must not start it.
    Forget,
}

fn admit(frame: &Frame, ended: bool) -> Admission {
    match &frame.body {
        Body::Reset => Admission::Forget,
        _ if ended => Admission::Refuse,
        _ if opens_bip324(frame) => Admission::Open,
        Body::Data { seq: 0, .. } => Admission::Refuse,
        _ => Admission::Wait,
    }
}

/// Sessions a maker has ended, so late frames of theirs open nothing.
struct Ended {
    order: VecDeque<(PublicKey, SessionId)>,
    set: HashSet<(PublicKey, SessionId)>,
}

impl Ended {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            set: HashSet::new(),
        }
    }

    fn insert(&mut self, key: (PublicKey, SessionId)) {
        if self.set.insert(key) {
            self.order.push_back(key);
            if self.order.len() > ENDED_MEMORY {
                if let Some(old) = self.order.pop_front() {
                    self.set.remove(&old);
                }
            }
        }
    }

    fn contains(&self, key: &(PublicKey, SessionId)) -> bool {
        self.set.contains(key)
    }
}

/// A session a maker has started: where its frames go, and whether it is over.
type Started = (Sender<Frame>, Arc<AtomicBool>);

/// The sessions a maker serves, and those it has ended or refused.
struct Sessions {
    open: HashMap<(PublicKey, SessionId), Started>,
    ended: Ended,
}

impl Sessions {
    fn new() -> Self {
        Self {
            open: HashMap::new(),
            ended: Ended::new(),
        }
    }

    /// Forgets the open sessions that are over, remembering them as ended.
    fn reap(&mut self) {
        let ended = &mut self.ended;
        self.open.retain(|key, (_, done)| {
            let live = !done.load(Ordering::SeqCst);
            if !live {
                ended.insert(*key);
            }
            live
        });
    }

    /// Hands `frame` of session `key` to that session, or to a new one
    /// `start` begins. Returns the reset to answer with when the session is
    /// refused, which is then remembered as ended so no later copy of its
    /// opening starts it. A session its taker resets before it starts is
    /// remembered as ended too, with no answer.
    fn route(
        &mut self,
        key: (PublicKey, SessionId),
        frame: Frame,
        start: impl FnOnce(Frame) -> io::Result<Started>,
    ) -> Option<Frame> {
        if let Some((session, _)) = self.open.get(&key) {
            let _ = session.try_send(frame);
            return None;
        }
        let refuse = Frame {
            session: frame.session,
            ack: 0,
            body: Body::Reset,
        };
        match admit(&frame, self.ended.contains(&key)) {
            Admission::Wait => return None,
            Admission::Forget => {
                self.ended.insert(key);
                return None;
            }
            Admission::Refuse => {}
            Admission::Open if self.open.len() >= MAX_SESSIONS => {
                log::warn!("Refusing a Nostr session: {MAX_SESSIONS} are open");
            }
            Admission::Open => match start(frame) {
                Ok(started) => {
                    self.open.insert(key, started);
                    return None;
                }
                Err(e) => log::warn!("Cannot start a Nostr session: {e}"),
            },
        }
        self.ended.insert(key);
        Some(refuse)
    }
}

/// Serves takers that reach this maker by its `npub`. Each session the relays
/// carry becomes a connection to the maker's own listener on `local_port`,
/// as an onion service forwards one, and must open with BIP324. Returns once
/// `shutdown` is set.
pub(crate) fn serve_sessions(
    keys: Keys,
    relays: &[String],
    route: &NostrRoute,
    network: Network,
    local_port: u16,
    shutdown: &AtomicBool,
) {
    let kind = tunnel_kind(network);
    let filter = Filter::new().kind(kind).pubkey(keys.public_key());
    let hub = Arc::new(RelayHub::start(
        relays,
        route,
        filter,
        MAKER_RELAY_CONNECT_TIMEOUT,
    ));
    let listener = SocketAddr::from(([127, 0, 0, 1], local_port));
    let mut sessions = Sessions::new();
    let reply = |to: &PublicKey, frame: Frame| {
        if let Some(event) = seal(&keys, to, kind, &frame) {
            hub.publish(event);
        }
    };

    while !shutdown.load(Ordering::SeqCst) {
        sessions.reap();
        let event = match hub.inbound.recv_timeout(Duration::from_millis(500)) {
            Ok(event) => event,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let Some(frame) = unseal(&keys, &event) else {
            continue;
        };
        let taker = event.pubkey;
        let refused = sessions.route((taker, frame.session), frame, |frame| {
            let session = frame.session;
            let local = TcpStream::connect_timeout(&listener, LOCAL_CONNECT_TIMEOUT)?;
            let _ = local.set_nodelay(true);
            let (frames_tx, frames) = bounded(INBOUND_QUEUE);
            let _ = frames_tx.try_send(frame);
            let done = Arc::new(AtomicBool::new(false));
            let (hub, keys, finished) = (hub.clone(), keys.clone(), done.clone());
            thread::Builder::new()
                .name("nostr-session".to_string())
                .spawn(move || {
                    run_session(
                        local,
                        session,
                        frames,
                        |frame| {
                            if let Some(event) = seal(&keys, &taker, kind, &frame) {
                                hub.publish(event);
                            }
                        },
                        LOCAL_WRITE_TIMEOUT,
                    );
                    finished.store(true, Ordering::SeqCst);
                })?;
            Ok((frames_tx, done))
        });
        if let Some(refuse) = refused {
            reply(&taker, refuse);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bip324_stream::{Bip324Stream, PeerStream};
    use crossbeam_channel::unbounded;

    fn data(seq: u32, bytes: &[u8]) -> Frame {
        Frame {
            session: [7; 16],
            ack: 0,
            body: Body::Data {
                seq,
                bytes: bytes.to_vec(),
            },
        }
    }

    #[test]
    fn compat_tunnel_kinds_are_ephemeral_and_frozen() {
        for (network, kind) in [
            (Network::Bitcoin, 23790),
            (Network::Signet, 23791),
            (Network::Regtest, 23792),
            (Network::Testnet, 23793),
            (Network::Testnet4, 23794),
        ] {
            assert_eq!(tunnel_kind(network), Kind::Custom(kind));
            assert!((20_000..30_000).contains(&kind));
        }
    }

    #[test]
    fn frames_round_trip_and_malformed_ones_are_refused() {
        let frames = [
            data(3, b"hello"),
            data(0, &[0xff; CHUNK]),
            Frame {
                session: [1; 16],
                ack: 9,
                body: Body::Fin { seq: 4 },
            },
            Frame {
                session: [2; 16],
                ack: u32::MAX,
                body: Body::Ack,
            },
            Frame {
                session: [3; 16],
                ack: 0,
                body: Body::Reset,
            },
        ];
        for frame in frames {
            assert_eq!(Frame::decode(&frame.encode()), Some(frame));
        }
        let mut oversized = data(0, &[0; CHUNK]).encode();
        oversized.push(0);
        let mut ack_with_tail = Frame {
            session: [0; 16],
            ack: 0,
            body: Body::Ack,
        }
        .encode();
        ack_with_tail.push(0);
        for bad in [
            Vec::new(),
            vec![0; 20],
            data(0, b"").encode(),
            oversized,
            ack_with_tail,
            {
                let mut unknown = data(0, b"x").encode();
                unknown[20] = 9;
                unknown
            },
        ] {
            assert_eq!(Frame::decode(&bad), None);
        }
    }

    /// Only the recipient opens a frame, and a changed event fails its
    /// signature check before anyone tries.
    #[test]
    fn only_the_recipient_reads_a_frame() {
        let (taker, maker, stranger) = (Keys::generate(), Keys::generate(), Keys::generate());
        let kind = tunnel_kind(Network::Regtest);
        let frame = data(0, b"secret");
        let event = seal(&taker, &maker.public_key(), kind, &frame).unwrap();
        assert!(event.verify().is_ok());
        assert_eq!(event.pubkey, taker.public_key());
        assert!(!event.content.contains("secret"));
        assert_eq!(unseal(&maker, &event), Some(frame));
        assert_eq!(unseal(&stranger, &event), None);

        let mut forged = event.clone();
        forged.pubkey = stranger.public_key();
        assert!(forged.verify().is_err());
    }

    #[test]
    fn frames_arrive_in_order_once_whatever_the_relays_do() {
        let mut link = Reliable::new();
        assert_eq!(link.receive(data(1, b"b")).bytes, b"");
        let repeat = link.receive(data(1, b"b"));
        assert!(repeat.ack_owed && repeat.bytes.is_empty());
        assert_eq!(link.receive(data(0, b"a")).bytes, b"ab");
        assert_eq!(link.recv_next, 2);
        assert_eq!(link.receive(data(0, b"a")).bytes, b"");
        let fin = link.receive(Frame {
            session: [7; 16],
            ack: 0,
            body: Body::Fin { seq: 2 },
        });
        assert!(fin.fin && fin.bytes.is_empty());
        assert_eq!(link.receive(data(3, b"late")).bytes, b"");
        let reset = link.receive(Frame {
            session: [7; 16],
            ack: 0,
            body: Body::Reset,
        });
        assert!(reset.reset);
    }

    #[test]
    fn the_oldest_unacknowledged_frame_comes_again_slower_until_the_session_gives_up() {
        let start = Instant::now();
        let mut link = Reliable::new();
        link.send_bytes(b"a".to_vec(), start);
        link.send_bytes(b"b".to_vec(), start);
        let first = || Body::Data {
            seq: 0,
            bytes: b"a".to_vec(),
        };
        assert_eq!(link.due(start), None);
        assert_eq!(link.due(start + RETRANSMIT_FIRST), Some(first()));
        assert_eq!(link.due(start + RETRANSMIT_FIRST * 2), None);
        assert_eq!(link.due(start + RETRANSMIT_FIRST * 3), Some(first()));

        link.receive(Frame {
            session: [7; 16],
            ack: 1,
            body: Body::Ack,
        });
        assert_eq!(link.unacked.len(), 1);
        assert_eq!(
            link.due(start + RETRANSMIT_FIRST * 3),
            Some(Body::Data {
                seq: 1,
                bytes: b"b".to_vec()
            })
        );
        assert!(!link.stalled(start + GIVE_UP - Duration::from_millis(1)));
        assert!(link.stalled(start + GIVE_UP));

        let mut full = Reliable::new();
        for _ in 0..WINDOW {
            assert!(full.window_open());
            full.send_bytes(b"x".to_vec(), start);
        }
        assert!(!full.window_open());
    }

    /// A side that has ended its stream, its end acknowledged, gives up on a
    /// peer that never ends its own, so the session does not hold its slot.
    #[test]
    fn a_session_whose_peer_never_ends_its_stream_gives_up() {
        let start = Instant::now();
        let mut link = Reliable::new();
        link.send_fin(start);
        link.receive(Frame {
            session: [7; 16],
            ack: 1,
            body: Body::Ack,
        });
        assert!(link.unacked.is_empty());
        assert!(!link.finished());
        assert!(!link.stalled(start + LINGER - Duration::from_millis(1)));
        assert!(link.stalled(start + LINGER));

        link.receive(Frame {
            session: [7; 16],
            ack: 1,
            body: Body::Fin { seq: 0 },
        });
        assert!(link.finished());
        assert!(!link.stalled(start + GIVE_UP));
    }

    /// A local socket that stops reading cannot hold the session: the write
    /// gives up after its timeout and the session resets.
    #[test]
    fn a_local_socket_that_stops_reading_resets_the_session() {
        let (_unread, bridge) = loopback_pair().unwrap();
        let (frames_tx, frames) = unbounded();
        let (sent_tx, sent) = unbounded();
        let session = [7; 16];
        let bridge = thread::spawn(move || {
            run_session(
                bridge,
                session,
                frames,
                |f| {
                    let _ = sent_tx.send(f);
                },
                Duration::from_millis(200),
            )
        });
        let chunk = vec![0u8; CHUNK];
        for seq in 0..1024 {
            if frames_tx.send(data(seq, &chunk)).is_err() {
                break;
            }
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        let reset = loop {
            match sent.recv_deadline(deadline) {
                Ok(frame) if frame.body == Body::Reset => break true,
                Ok(_) => {}
                Err(_) => break false,
            }
        };
        assert!(reset);
        drop(frames_tx);
        bridge.join().unwrap();
    }

    /// A relay's event with any timestamp, the largest included, is judged
    /// fresh or not without overflowing.
    #[test]
    fn a_frame_ahead_of_the_session_opening_waits_for_it() {
        let ahead = data(1, &[0; 32]);
        assert_eq!(admit(&ahead, false), Admission::Wait);
        assert_eq!(admit(&data(0, &BIP324_PREAMBLE), false), Admission::Open);
        let fin = Frame {
            body: Body::Fin { seq: 1 },
            ..data(0, &[])
        };
        assert_eq!(admit(&fin, false), Admission::Wait);
        let reset = Frame {
            body: Body::Reset,
            ..data(0, &[])
        };
        assert_eq!(admit(&reset, false), Admission::Forget);
        assert_eq!(admit(&reset, true), Admission::Forget);
        assert_eq!(admit(&data(0, &[0, 0, 0, 5]), false), Admission::Refuse);
        assert_eq!(admit(&ahead, true), Admission::Refuse);
        assert_eq!(admit(&data(0, &BIP324_PREAMBLE), true), Admission::Refuse);
    }

    #[test]
    fn a_session_whose_peer_never_answers_ends_with_its_local_socket() {
        let (local, bridge) = loopback_pair().unwrap();
        let (frames_tx, frames) = unbounded::<Frame>();
        let (sent_tx, sent) = unbounded();
        let (done_tx, done) = unbounded();
        let session = [7; 16];
        thread::spawn(move || {
            run_session(
                bridge,
                session,
                frames,
                |f| {
                    let _ = sent_tx.send(f);
                },
                LOCAL_WRITE_TIMEOUT,
            );
            let _ = done_tx.send(());
        });
        (&local).write_all(&BIP324_PREAMBLE).unwrap();
        let first = sent.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(first.body, Body::Data { seq: 0, .. }));
        drop(local);
        assert!(
            done.recv_timeout(Duration::from_secs(5)).is_ok(),
            "the session outlived its local socket though the peer never answered"
        );
        assert!(sent.try_iter().any(|f| f.body == Body::Reset));
        drop(frames_tx);
    }

    #[test]
    fn a_session_whose_peer_acknowledges_blindly_ends_soon_after_its_local_socket() {
        let (local, bridge) = loopback_pair().unwrap();
        let (frames_tx, frames) = unbounded::<Frame>();
        let (sent_tx, sent) = unbounded();
        let (done_tx, done) = unbounded();
        let session = [7; 16];
        thread::spawn(move || {
            run_session(
                bridge,
                session,
                frames,
                |f| {
                    let _ = sent_tx.send(f);
                },
                LOCAL_WRITE_TIMEOUT,
            );
            let _ = done_tx.send(());
        });
        (&local).write_all(&BIP324_PREAMBLE).unwrap();
        let first = sent.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(first.body, Body::Data { seq: 0, .. }));
        frames_tx
            .send(Frame {
                session,
                ack: 1,
                body: Body::Ack,
            })
            .unwrap();
        thread::sleep(Duration::from_millis(200));
        drop(local);
        assert!(
            done.recv_timeout(LINGER + Duration::from_secs(5)).is_ok(),
            "a blind acknowledgement kept the session past its linger"
        );
        assert!(sent.try_iter().any(|f| f.body == Body::Reset));
        drop(frames_tx);
    }

    #[test]
    fn each_session_route_is_a_tor_circuit_of_its_own() {
        let dialer = |route: NostrRoute| RelayDialer::new(Vec::new(), route, Network::Regtest);
        let tor = dialer(NostrRoute::Tor {
            socks_port: 9050,
            auth_password: "configured".to_string(),
        });
        let password = |route: NostrRoute| match route {
            NostrRoute::Tor {
                socks_port: 9050,
                auth_password,
            } => auth_password,
            other => panic!("a session left the Tor proxy: {:?}", other),
        };
        let (first, second) = (password(tor.session_route()), password(tor.session_route()));
        assert!(!first.is_empty() && !second.is_empty());
        assert_ne!(first, second, "two sessions shared a Tor circuit");
        assert_ne!(first, "configured");
        assert_eq!(
            dialer(NostrRoute::Direct).session_route(),
            NostrRoute::Direct
        );
    }

    #[cfg(not(feature = "integration-test"))]
    fn socks_credentials(proxy: &mut TcpStream) -> Option<(String, String)> {
        let mut head = [0u8; 2];
        proxy.read_exact(&mut head).ok()?;
        let mut methods = vec![0u8; head[1] as usize];
        proxy.read_exact(&mut methods).ok()?;
        proxy.write_all(&[5, 2]).ok()?;
        let field = |proxy: &mut TcpStream| {
            let mut len = [0u8; 1];
            proxy.read_exact(&mut len).ok()?;
            let mut value = vec![0u8; len[0] as usize];
            proxy.read_exact(&mut value).ok()?;
            String::from_utf8(value).ok()
        };
        let mut version = [0u8; 1];
        proxy.read_exact(&mut version).ok()?;
        let username = field(proxy)?;
        let password = field(proxy)?;
        let _ = proxy.write_all(&[1, 1]);
        Some((username, password))
    }

    #[cfg(not(feature = "integration-test"))]
    #[test]
    fn each_session_reaches_the_relays_on_a_tor_circuit_of_its_own() {
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_port = proxy.local_addr().unwrap().port();
        let (seen_tx, seen) = unbounded();
        thread::spawn(move || {
            for stream in proxy.incoming() {
                let Ok(mut stream) = stream else { return };
                if let Some(credentials) = socks_credentials(&mut stream) {
                    if seen_tx.send(credentials).is_err() {
                        return;
                    }
                }
            }
        });
        let dialer = RelayDialer::new(
            vec!["ws://relay.example".to_string()],
            NostrRoute::Tor {
                socks_port,
                auth_password: "configured".to_string(),
            },
            Network::Regtest,
        );
        let maker = Keys::generate().public_key();
        let wait = Duration::from_millis(500);

        assert!(dialer.connect(maker, wait).is_err());
        let (host, first) = seen.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(host, "relay.example");
        assert!(dialer.connect(maker, wait).is_err());
        let deadline = Instant::now() + Duration::from_secs(5);
        let second = loop {
            match seen.recv_deadline(deadline) {
                Ok((_, password)) if password != first => break Some(password),
                Ok(_) => {}
                Err(_) => break None,
            }
        };
        assert!(
            second.is_some(),
            "two sessions reached the relay under the same SOCKS credentials"
        );
        let direct = RelayDialer::new(vec![], NostrRoute::Direct, Network::Regtest);
        assert_eq!(direct.session_route(), NostrRoute::Direct);
    }

    fn opening(session: SessionId) -> Frame {
        Frame {
            session,
            ack: 0,
            body: Body::Data {
                seq: 0,
                bytes: BIP324_PREAMBLE.to_vec(),
            },
        }
    }

    #[test]
    fn a_session_feed_ends_while_a_relay_keeps_sending() {
        let (events_tx, events) = bounded(1);
        let stranger = Keys::generate();
        let noise = EventBuilder::new(Kind::Custom(1), "noise")
            .sign_with_keys(&stranger)
            .unwrap();
        let flood = thread::spawn(move || {
            let mut last = Instant::now();
            let mut longest_gap = Duration::ZERO;
            while events_tx.send(noise.clone()).is_ok() {
                let now = Instant::now();
                longest_gap = longest_gap.max(now - last);
                last = now;
            }
            longest_gap
        });
        let (frames, _taken) = unbounded();
        let done = Arc::new(AtomicBool::new(false));
        let (ended_tx, ended) = unbounded();
        {
            let done = done.clone();
            let keys = Keys::generate();
            let maker = Keys::generate().public_key();
            thread::spawn(move || {
                feed(&events, &keys, maker, [7; 16], &frames, &done);
                let _ = ended_tx.send(());
            });
        }
        thread::sleep(Duration::from_millis(200));
        done.store(true, Ordering::SeqCst);
        assert!(
            ended.recv_timeout(Duration::from_secs(2)).is_ok(),
            "the feed outlived its session while a relay kept sending"
        );
        let longest_gap = flood.join().unwrap();
        assert!(
            longest_gap < Duration::from_millis(400),
            "the relay paused {:?}, long enough for a feed that checks only when idle to end",
            longest_gap
        );
    }

    #[test]
    fn a_session_cancelled_before_its_opening_arrives_never_starts() {
        let taker = Keys::generate().public_key();
        let mut sessions = Sessions::new();
        let started = std::cell::Cell::new(0);
        let start = |_: Frame| -> io::Result<Started> {
            started.set(started.get() + 1);
            Ok((unbounded().0, Arc::new(AtomicBool::new(false))))
        };
        let reset = Frame {
            session: [7; 16],
            ack: 0,
            body: Body::Reset,
        };
        assert!(sessions.route((taker, [7; 16]), reset, start).is_none());
        sessions.route((taker, [7; 16]), opening([7; 16]), start);
        assert_eq!(started.get(), 0, "a cancelled session started");
        assert!(sessions
            .route((taker, [8; 16]), opening([8; 16]), start)
            .is_none());
        assert_eq!(started.get(), 1);
    }

    #[test]
    fn a_refused_session_stays_refused() {
        let taker = Keys::generate().public_key();
        let mut sessions = Sessions::new();
        let started = std::cell::RefCell::new(Vec::new());
        let start = |_: Frame| -> io::Result<Started> {
            let done = Arc::new(AtomicBool::new(false));
            started.borrow_mut().push(done.clone());
            Ok((unbounded().0, done))
        };
        let fail = |_: Frame| -> io::Result<Started> { Err(io::Error::other("no listener")) };
        let refused = |reply: Option<Frame>| reply.is_some_and(|f| f.body == Body::Reset);

        for i in 0..MAX_SESSIONS as u8 {
            assert!(sessions
                .route((taker, [i; 16]), opening([i; 16]), start)
                .is_none());
        }
        assert!(refused(sessions.route(
            (taker, [200; 16]),
            opening([200; 16]),
            start
        )));
        started.borrow()[0].store(true, Ordering::SeqCst);
        sessions.reap();
        assert!(refused(sessions.route(
            (taker, [200; 16]),
            opening([200; 16]),
            start
        )));

        assert!(refused(sessions.route(
            (taker, [201; 16]),
            opening([201; 16]),
            fail
        )));
        assert!(refused(sessions.route(
            (taker, [201; 16]),
            opening([201; 16]),
            start
        )));

        let plaintext = Frame {
            session: [202; 16],
            ..data(0, &[0, 0, 0, 5])
        };
        assert!(refused(sessions.route(
            (taker, [202; 16]),
            plaintext,
            start
        )));
        assert!(refused(sessions.route(
            (taker, [202; 16]),
            opening([202; 16]),
            start
        )));

        assert_eq!(started.borrow().len(), MAX_SESSIONS);
        assert!(sessions
            .route((taker, [203; 16]), opening([203; 16]), start)
            .is_none());
        assert_eq!(started.borrow().len(), MAX_SESSIONS + 1);
    }

    #[test]
    fn a_session_whose_pump_cannot_start_resets_at_once() {
        let (_local, bridge) = loopback_pair().unwrap();
        let (frames_tx, frames) = unbounded::<Frame>();
        let (sent_tx, sent) = unbounded();
        let (done_tx, done) = unbounded();
        thread::spawn(move || {
            carry(
                bridge,
                Err(io::Error::other("no thread")),
                [7; 16],
                frames,
                |f| {
                    let _ = sent_tx.send(f);
                },
            );
            let _ = done_tx.send(());
        });
        assert!(
            done.recv_timeout(Duration::from_secs(5)).is_ok(),
            "a session without a pump ran on"
        );
        assert!(sent.try_iter().any(|f| f.body == Body::Reset));
        drop(frames_tx);
    }

    #[test]
    fn a_relay_that_stops_reading_is_reconnected() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = format!("ws://{}", listener.local_addr().unwrap());
        let (accepted_tx, accepted) = unbounded();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let Ok(socket) = tungstenite::accept(stream) else {
                    return;
                };
                if accepted_tx.send(socket).is_err() {
                    return;
                }
            }
        });
        let hub = RelayHub::start(
            &[relay],
            &NostrRoute::Direct,
            Filter::new(),
            Duration::from_secs(5),
        );
        let _stalled = accepted.recv_timeout(Duration::from_secs(10)).unwrap();
        let event = "x".repeat(1 << 20);
        for _ in 0..64 {
            let _ = hub.links[0].try_send(event.clone());
        }
        assert!(
            accepted
                .recv_timeout(4 * RELAY_WRITE_TIMEOUT + Duration::from_secs(30))
                .is_ok(),
            "the link stayed on a relay that stopped reading"
        );
    }

    #[test]
    fn a_relay_gone_silent_is_reconnected_and_one_answering_pings_is_kept() {
        let relay = |answers_pings: bool| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("ws://{}", listener.local_addr().unwrap());
            let (accepted_tx, accepted) = unbounded();
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    let Ok(mut socket) = tungstenite::accept(stream) else {
                        return;
                    };
                    if accepted_tx.send(()).is_err() {
                        return;
                    }
                    if answers_pings {
                        thread::spawn(move || while socket.read().is_ok() {});
                    } else {
                        thread::spawn(move || {
                            let _held = socket;
                            thread::sleep(Duration::from_secs(600));
                        });
                    }
                }
            });
            (url, accepted)
        };
        let (silent, silent_accepted) = relay(false);
        let (answering, answering_accepted) = relay(true);
        let _hub = RelayHub::start(
            &[silent, answering],
            &NostrRoute::Direct,
            Filter::new(),
            Duration::from_secs(5),
        );
        let timeout = Duration::from_secs(10);
        silent_accepted.recv_timeout(timeout).unwrap();
        answering_accepted.recv_timeout(timeout).unwrap();
        assert!(
            silent_accepted
                .recv_timeout(RELAY_SILENCE + Duration::from_secs(30))
                .is_ok(),
            "the link stayed on a relay that went silent"
        );
        assert!(
            answering_accepted
                .recv_timeout(Duration::from_secs(5))
                .is_err(),
            "the link dropped a relay that answered its pings"
        );
    }

    #[test]
    fn a_dropped_hub_abandons_the_frames_still_queued() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = format!("ws://{}", listener.local_addr().unwrap());
        let (accepted_tx, accepted) = unbounded();
        let (dropped_tx, dropped) = unbounded::<()>();
        let (received_tx, received) = unbounded();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            accepted_tx.send(()).unwrap();
            let mut frames = 0;
            while frames < 20 {
                match socket.read() {
                    Ok(Message::Text(text)) if text.len() > 1000 => frames += 1,
                    Ok(_) => {}
                    Err(_) => break,
                }
                thread::sleep(Duration::from_millis(50));
            }
            let _ = dropped.recv();
            while let Ok(message) = socket.read() {
                if matches!(message, Message::Text(text) if text.len() > 1000) {
                    frames += 1;
                }
            }
            received_tx.send(frames).unwrap();
        });
        let hub = RelayHub::start(
            &[relay],
            &NostrRoute::Direct,
            Filter::new(),
            Duration::from_secs(5),
        );
        accepted.recv_timeout(Duration::from_secs(10)).unwrap();
        let frame = "x".repeat(1 << 16);
        for _ in 0..RELAY_QUEUE {
            hub.links[0].try_send(frame.clone()).unwrap();
        }
        thread::sleep(Duration::from_secs(2));
        drop(hub);
        dropped_tx.send(()).unwrap();
        let frames = received.recv_timeout(Duration::from_secs(60)).unwrap();
        assert!(
            frames < RELAY_QUEUE / 2,
            "a dropped hub still sent {} of its {} queued frames",
            frames,
            RELAY_QUEUE
        );
    }

    #[test]
    fn a_relay_link_reads_while_a_backlog_drains() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = format!("ws://{}", listener.local_addr().unwrap());
        let (accepted_tx, accepted) = unbounded();
        let (queued_tx, queued) = unbounded::<()>();
        let sent = EventBuilder::new(tunnel_kind(Network::Regtest), "")
            .sign_with_keys(&Keys::generate())
            .unwrap();
        let event = sent.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            let Ok(Message::Text(request)) = socket.read() else {
                return;
            };
            let Ok(ClientMessage::Req {
                subscription_id, ..
            }) = ClientMessage::from_json(request.as_str())
            else {
                return;
            };
            let subscription_id = subscription_id.into_owned();
            accepted_tx.send(()).unwrap();
            let _ = queued.recv();
            while !matches!(socket.read(), Ok(Message::Text(text)) if text.len() > 1000) {}
            for _ in 0..RELAY_QUEUE / 2 {
                let reply = RelayMessage::ok(event.id, true, "");
                socket.send(Message::Text(reply.as_json().into())).unwrap();
            }
            let message = RelayMessage::event(subscription_id, event);
            socket
                .send(Message::Text(message.as_json().into()))
                .unwrap();
            while socket.read().is_ok() {
                thread::sleep(Duration::from_millis(50));
            }
        });
        let hub = RelayHub::start(
            &[relay],
            &NostrRoute::Direct,
            Filter::new(),
            Duration::from_secs(5),
        );
        accepted.recv_timeout(Duration::from_secs(10)).unwrap();
        let frame = "x".repeat(1 << 14);
        for _ in 0..RELAY_QUEUE {
            hub.links[0].try_send(frame.clone()).unwrap();
        }
        queued_tx.send(()).unwrap();
        let received = hub.inbound.recv_timeout(Duration::from_secs(20));
        assert_eq!(
            received.map(|event| event.id),
            Ok(sent.id),
            "the link left an event behind relay replies while its backlog drained"
        );
    }

    #[test]
    fn a_relay_link_sends_between_a_steady_trickle_of_relay_messages() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = format!("ws://{}", listener.local_addr().unwrap());
        let (accepted_tx, accepted) = unbounded();
        let (received_tx, received) = unbounded();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            if !matches!(socket.read(), Ok(Message::Text(_))) {
                return;
            }
            socket
                .get_mut()
                .set_read_timeout(Some(Duration::from_millis(40)))
                .unwrap();
            accepted_tx.send(()).unwrap();
            loop {
                let notice = RelayMessage::notice("busy");
                if socket.send(Message::Text(notice.as_json().into())).is_err() {
                    return;
                }
                match socket.read() {
                    Ok(Message::Text(text)) if text.as_str() == "queued" => {
                        let _ = received_tx.send(Instant::now());
                    }
                    Ok(_) => {}
                    Err(tungstenite::Error::Io(e))
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                    Err(_) => return,
                }
            }
        });
        let hub = RelayHub::start(
            &[relay],
            &NostrRoute::Direct,
            Filter::new(),
            Duration::from_secs(5),
        );
        accepted.recv_timeout(Duration::from_secs(10)).unwrap();
        thread::sleep(Duration::from_millis(500));
        let queued = Instant::now();
        hub.links[0].try_send("queued".to_string()).unwrap();
        let arrived = received.recv_timeout(Duration::from_secs(10)).unwrap();
        let waited = arrived - queued;
        assert!(
            waited < Duration::from_secs(1),
            "a queued frame waited {:?} behind a steady trickle of relay messages",
            waited
        );
    }

    #[test]
    fn a_relay_link_sends_and_stops_while_a_relay_trickles_one_unfinished_message() {
        use tungstenite::protocol::frame::{
            coding::{Data, OpCode},
            Frame,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = format!("ws://{}", listener.local_addr().unwrap());
        let (accepted_tx, accepted) = unbounded();
        let (received_tx, received) = unbounded();
        let (closed_tx, closed) = unbounded();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            if !matches!(socket.read(), Ok(Message::Text(_))) {
                return;
            }
            socket
                .get_mut()
                .set_read_timeout(Some(Duration::from_millis(20)))
                .unwrap();
            accepted_tx.send(()).unwrap();
            let mut opcode = OpCode::Data(Data::Text);
            loop {
                let fragment = Frame::message(Vec::new(), opcode, false);
                opcode = OpCode::Data(Data::Continue);
                if socket.send(Message::Frame(fragment)).is_err() {
                    break;
                }
                match socket.read() {
                    Ok(Message::Text(text)) if text.as_str() == "queued" => {
                        let _ = received_tx.send(());
                    }
                    Ok(Message::Close(_)) => break,
                    Ok(_) => {}
                    Err(tungstenite::Error::Io(e))
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                    Err(_) => break,
                }
            }
            let _ = closed_tx.send(());
        });
        let hub = RelayHub::start(
            &[relay],
            &NostrRoute::Direct,
            Filter::new(),
            Duration::from_secs(5),
        );
        accepted.recv_timeout(Duration::from_secs(10)).unwrap();
        thread::sleep(Duration::from_millis(500));
        hub.links[0].try_send("queued".to_string()).unwrap();
        assert!(
            received.recv_timeout(Duration::from_secs(5)).is_ok(),
            "a queued frame waited behind a message the relay never finished"
        );
        drop(hub);
        assert!(
            closed.recv_timeout(Duration::from_secs(5)).is_ok(),
            "a dropped hub kept its link reading a message the relay never finished"
        );
    }

    #[test]
    fn a_relay_link_passes_on_only_events_its_subscription_asked_for() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = format!("ws://{}", listener.local_addr().unwrap());
        let ours = Keys::generate().public_key();
        let author = Keys::generate();
        let kind = tunnel_kind(Network::Regtest);
        let event = |kind: Kind, to: PublicKey| {
            EventBuilder::new(kind, "")
                .tag(Tag::public_key(to))
                .sign_with_keys(&author)
                .unwrap()
        };
        let unasked = vec![
            event(Kind::TextNote, ours),
            event(kind, Keys::generate().public_key()),
        ];
        let asked = event(kind, ours);
        let sent = asked.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            let Ok(Message::Text(request)) = socket.read() else {
                return;
            };
            let Ok(ClientMessage::Req {
                subscription_id, ..
            }) = ClientMessage::from_json(request.as_str())
            else {
                return;
            };
            for event in unasked.into_iter().chain(std::iter::once(sent)) {
                let message = RelayMessage::event(subscription_id.clone().into_owned(), event);
                socket
                    .send(Message::Text(message.as_json().into()))
                    .unwrap();
            }
            while socket.read().is_ok() {}
        });
        let hub = RelayHub::start(
            &[relay],
            &NostrRoute::Direct,
            Filter::new().kind(kind).pubkey(ours),
            Duration::from_secs(5),
        );
        let first = hub.inbound.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(
            first.id, asked.id,
            "an event the subscription did not ask for got through"
        );
        assert!(hub
            .inbound
            .recv_timeout(Duration::from_millis(500))
            .is_err());
    }

    #[test]
    fn freshness_holds_for_any_timestamp() {
        let keys = Keys::generate();
        let at = |secs: u64| {
            EventBuilder::new(tunnel_kind(Network::Regtest), "")
                .custom_created_at(Timestamp::from(secs))
                .sign_with_keys(&keys)
                .unwrap()
        };
        let now = now_secs();
        assert!(is_fresh(&at(now)));
        assert!(!is_fresh(&at(u64::MAX)));
        assert!(!is_fresh(&at(0)));
        assert!(!is_fresh(&at(now + MAX_EVENT_SKEW_SECS + 60)));
        assert!(!is_fresh(&at(now - MAX_EVENT_AGE_SECS - 60)));
    }

    #[test]
    fn a_session_opens_only_as_bip324() {
        assert!(opens_bip324(&data(0, &BIP324_PREAMBLE)));
        assert!(opens_bip324(&data(0, &BIP324_PREAMBLE[..1])));
        assert!(!opens_bip324(&data(0, &[0, 0, 0, 5])));
        assert!(!opens_bip324(&data(1, &BIP324_PREAMBLE)));
        let mut acked = data(0, &BIP324_PREAMBLE);
        acked.ack = 1;
        assert!(!opens_bip324(&acked));
    }

    /// A relay that drops about a quarter of the frames, repeats about one in
    /// eight and holds about one in eight back behind the next, by a fixed
    /// pseudo-random sequence from `seed`.
    fn lossy_relay(frames: Receiver<Frame>, to: Sender<Frame>, seed: u64) {
        thread::spawn(move || {
            let mut state = seed;
            let mut roll = move || {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (state >> 33) % 8
            };
            let mut held = None;
            for frame in frames.iter() {
                match roll() {
                    0 | 1 => continue,
                    2 => {
                        held = Some(frame);
                        continue;
                    }
                    _ => {}
                }
                let repeat = (roll() == 0).then(|| frame.clone());
                for frame in std::iter::once(frame).chain(repeat).chain(held.take()) {
                    if to.send(frame).is_err() {
                        return;
                    }
                }
            }
        });
    }

    /// A BIP324 session, its maker signature check and a message larger than
    /// several frames all pass through two sessions joined by a lossy relay.
    #[test]
    fn bip324_runs_over_a_lossy_relay() {
        let (taker_socket, taker_bridge) = loopback_pair().unwrap();
        let (maker_socket, maker_bridge) = loopback_pair().unwrap();
        let (to_maker_tx, to_maker_rx) = bounded(INBOUND_QUEUE);
        let (to_taker_tx, to_taker_rx) = bounded(INBOUND_QUEUE);
        let (maker_in_tx, maker_in) = bounded(INBOUND_QUEUE);
        let (taker_in_tx, taker_in) = bounded(INBOUND_QUEUE);
        lossy_relay(to_maker_rx, maker_in_tx, 1);
        lossy_relay(to_taker_rx, taker_in_tx, 2);
        let session = [5; 16];
        let taker_bridge = thread::spawn(move || {
            run_session(
                taker_bridge,
                session,
                taker_in,
                |f| {
                    let _ = to_maker_tx.send(f);
                },
                LOCAL_WRITE_TIMEOUT,
            )
        });
        let maker_bridge = thread::spawn(move || {
            run_session(
                maker_bridge,
                session,
                maker_in,
                |f| {
                    let _ = to_taker_tx.send(f);
                },
                LOCAL_WRITE_TIMEOUT,
            )
        });

        let big: Vec<u8> = (0..3 * CHUNK + 17).map(|i| i as u8).collect();
        let maker = thread::spawn({
            let big = big.clone();
            move || {
                maker_socket
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                let mut maker = PeerStream::accept(
                    maker_socket,
                    Network::Regtest,
                    Instant::now() + Duration::from_secs(30),
                )
                .unwrap();
                assert!(maker.is_encrypted());
                let request: Vec<u8> = maker.read_message().unwrap();
                assert_eq!(request, big);
                maker.send_message(&b"reply".to_vec()).unwrap();
            }
        });
        taker_socket
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut taker = Bip324Stream::new(
            taker_socket,
            Network::Regtest,
            bip324::Role::Initiator,
            Some(Instant::now() + Duration::from_secs(30)),
        )
        .unwrap();
        taker.send_message(&big).unwrap();
        let reply: Vec<u8> = taker.read_message().unwrap();
        assert_eq!(reply, b"reply");
        maker.join().unwrap();
        drop(taker);
        taker_bridge.join().unwrap();
        maker_bridge.join().unwrap();
    }
}
