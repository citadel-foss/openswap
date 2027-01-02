//! BIP324 transport layer for OpenSwap's peer-to-peer communication.
//!
//! [`Bip324Stream`] runs the BIP324 handshake over a connected `TcpStream` and
//! then carries one CBOR message per genuine BIP324 packet.
//!
//! Both the Taker (as BIP324 *initiator*) and the Maker (as BIP324 *responder*)
//! speak through this module. [`PeerStream`] also carries the plaintext framing
//! of releases before BIP324, which a maker still serves on the same port. The stream does its own packet framing on top of
//! the crate's ciphers so that it can cap packet sizes before allocating and
//! bound how long a peer may take to deliver a packet, the same way the
//! plaintext framing did.

use std::{
    io::{self, BufReader, ErrorKind, Read, Write},
    net::TcpStream,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use bip324::{
    io::ProtocolSessionReader, InboundCipher, OutboundCipher, PacketType, SessionId,
    NUM_HEADER_BYTES, NUM_LENGTH_BYTES,
};
use bitcoin::{
    secp256k1::{ecdsa::Signature, Message, Secp256k1},
    Network, PublicKey,
};
use serde::{de::DeserializeOwned, Serialize};

use crate::{error::NetError, utill::MAX_RPC_MESSAGE_SIZE};

/// Maximum time to finish a packet after its first byte arrives.
pub(crate) const MESSAGE_ASSEMBLY_TIMEOUT: Duration = Duration::from_secs(60);

/// What a BIP324 initiator sends before its handshake. Every plaintext frame
/// starts with a zero byte, since frames are capped far below 2^24 bytes, so a
/// maker tells the two apart by the first byte and serves both on one port. A
/// maker that predates BIP324 reads these bytes as an oversized length and
/// closes the connection before it allocates anything.
pub(crate) const BIP324_PREAMBLE: [u8; 4] = [0xff, b'3', b'2', b'4'];

/// Poly1305 tag appended to every BIP324 packet.
const NUM_TAG_BYTES: usize = 16;

/// Largest packet (header + contents + tag) we accept from a peer.
const MAX_PACKET_LEN: usize = MAX_RPC_MESSAGE_SIZE + NUM_HEADER_BYTES + NUM_TAG_BYTES;

/// Errors specific to the BIP324 transport and its authentication handshake.
#[derive(Debug)]
pub enum Bip324Error {
    /// The BIP324 handshake or a packet read/write failed.
    ProtocolError(bip324::io::ProtocolError),
    /// A received packet failed to decrypt or authenticate.
    Cipher(bip324::Error),
    /// The maker's Hello did not carry a `session_id_sig`.
    MissingSessionIdSig,
    /// The maker's `session_id_sig` did not verify against its tweakable key.
    SessionIdSigInvalid(bitcoin::secp256k1::Error),
    /// The peer cleanly disconnected (EOF / connection closed).
    ConnectionClosed,
    /// The peer did not deliver the handshake or a packet before its deadline.
    ReadDeadlineExpired,
    /// A connection that is not plaintext did not open with the BIP324 preamble.
    UnexpectedPreamble,
}

impl From<bip324::io::ProtocolError> for Bip324Error {
    fn from(value: bip324::io::ProtocolError) -> Self {
        match value {
            bip324::io::ProtocolError::Io(ref e, _) if is_deadline_expired(e) => {
                Self::ReadDeadlineExpired
            }
            // `RetryV1` is the BIP324 crate's way of reporting that the remote
            // closed the stream, so map it to a dedicated variant.
            bip324::io::ProtocolError::Io(_, bip324::io::ProtocolFailureSuggestion::RetryV1) => {
                Self::ConnectionClosed
            }
            _ => Self::ProtocolError(value),
        }
    }
}

/// Marker carried inside the `io::Error` a [`DeadlineReader`] returns once its
/// deadline has passed, so it can't be mistaken for an idle read timeout.
#[derive(Debug)]
struct DeadlineExpired;

impl std::fmt::Display for DeadlineExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("read deadline expired")
    }
}

impl std::error::Error for DeadlineExpired {}

fn is_deadline_expired(e: &io::Error) -> bool {
    e.get_ref()
        .is_some_and(|inner| inner.is::<DeadlineExpired>())
}

/// Shared absolute deadline for the socket reads behind a [`Bip324Stream`].
type SharedDeadline = Arc<Mutex<Option<Instant>>>;

/// Reads from the socket, bounding every read by the shared deadline when one
/// is set and by the socket's own read timeout otherwise.
struct DeadlineReader {
    socket: TcpStream,
    deadline: SharedDeadline,
    idle_timeout: Option<Duration>,
    /// The read timeout last set on the socket, to skip redundant syscalls.
    applied: Option<Option<Duration>>,
}

impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let deadline = *self.deadline.lock().unwrap_or_else(PoisonError::into_inner);
        let timeout = match deadline {
            Some(deadline) => Some(
                deadline
                    .checked_duration_since(Instant::now())
                    .ok_or_else(|| io::Error::other(DeadlineExpired))?
                    .max(Duration::from_millis(1)),
            ),
            None => self.idle_timeout,
        };
        if self.applied != Some(timeout) {
            // A socket the peer has already shut down can refuse the option
            // (EINVAL on macOS). The read below then reports the close itself.
            if self.socket.set_read_timeout(timeout).is_ok() {
                self.applied = Some(timeout);
            }
        }
        match self.socket.read(buf) {
            Err(e)
                if deadline.is_some()
                    && matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                Err(io::Error::other(DeadlineExpired))
            }
            other => other,
        }
    }
}

/// An encrypted transport channel to a peer.
///
/// Carries one CBOR-encoded message per genuine BIP324 packet.
pub struct Bip324Stream {
    reader: ProtocolSessionReader<BufReader<DeadlineReader>>,
    writer: TcpStream,
    inbound: InboundCipher,
    outbound: OutboundCipher,
    session_id: SessionId,
    deadline: SharedDeadline,
    /// The socket's read timeout, which is also the wait between messages.
    idle_timeout: Option<Duration>,
    /// Taker only: the maker's signature over `session_id`, from its Hello.
    maker_session_sig: Option<Signature>,
}

impl std::fmt::Debug for Bip324Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bip324Stream").finish_non_exhaustive()
    }
}

impl Bip324Stream {
    /// Run the BIP324 handshake over a connected TCP stream.
    ///
    /// With a `deadline`, the whole handshake must finish before it. Without
    /// one, each read is bounded only by the socket's read timeout, which is
    /// also the idle timeout used later between messages.
    pub fn new(
        stream: TcpStream,
        network: Network,
        role: bip324::Role,
        deadline: Option<Instant>,
    ) -> Result<Self, NetError> {
        let deadline = Arc::new(Mutex::new(deadline));
        let idle_timeout = stream.read_timeout()?;
        let mut reader = BufReader::new(DeadlineReader {
            idle_timeout,
            applied: None,
            socket: stream.try_clone()?,
            deadline: deadline.clone(),
        });
        let mut writer = stream;
        match role {
            bip324::Role::Initiator => {
                writer.write_all(&BIP324_PREAMBLE)?;
            }
            bip324::Role::Responder => {
                let mut preamble = [0u8; BIP324_PREAMBLE.len()];
                read_exact_from(&mut reader, &mut preamble, true)?;
                if preamble != BIP324_PREAMBLE {
                    return Err(Bip324Error::UnexpectedPreamble.into());
                }
            }
        }
        let (inbound, outbound, reader, session_id) = bip324::io::handshake(
            network.magic(),
            role,
            None,
            None, // no garbage or decoys
            reader,
            &mut writer,
        )
        .map_err(Bip324Error::from)?;
        *deadline.lock().unwrap_or_else(PoisonError::into_inner) = None;

        Ok(Self {
            reader,
            writer,
            inbound,
            outbound,
            session_id,
            deadline,
            idle_timeout,
            maker_session_sig: None,
        })
    }

    /// The wait between messages, from the socket's read timeout.
    #[cfg(test)]
    pub(crate) fn idle_timeout(&self) -> Option<Duration> {
        self.idle_timeout
    }

    /// The BIP324 session id, unique to this connection.
    pub(crate) fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Read the next genuine message and decode it as `T`.
    pub fn read_message<T: DeserializeOwned>(&mut self) -> Result<T, NetError> {
        Ok(serde_cbor::from_slice(&self.read_frame(None)?)?)
    }

    /// Read the next genuine message's raw bytes.
    ///
    /// The first byte must arrive before `deadline` when one is given, or else
    /// within the socket's idle read timeout; that timeout is returned as a
    /// plain `WouldBlock`/`TimedOut` IO error and leaves the stream usable.
    /// With a `deadline`, decoys are read until it passes; without one, they
    /// end the idle wait like silence would.
    /// Once a packet has started, the rest of it must arrive within
    /// `MESSAGE_ASSEMBLY_TIMEOUT` (60s, and before `deadline`), or the read fails
    /// with [`Bip324Error::ReadDeadlineExpired`].
    pub fn read_frame(&mut self, deadline: Option<Instant>) -> Result<Vec<u8>, NetError> {
        let result = self.read_frame_inner(deadline);
        self.set_deadline(None);
        result
    }

    fn read_frame_inner(&mut self, deadline: Option<Instant>) -> Result<Vec<u8>, NetError> {
        let started = Instant::now();
        // Without a caller deadline, the idle wait is one absolute window, so
        // a decoy resumes it rather than restarting it.
        let idle_end = self.idle_timeout.map(|t| started + t);
        loop {
            let mut len_bytes = [0u8; NUM_LENGTH_BYTES];
            read_frame_start(
                &mut self.reader,
                &self.deadline,
                &mut len_bytes,
                deadline,
                idle_end,
                MESSAGE_ASSEMBLY_TIMEOUT,
            )?;

            let packet_len = self.inbound.decrypt_packet_len(len_bytes);
            if packet_len > MAX_PACKET_LEN {
                return Err(NetError::MessageTooLarge);
            }
            let mut packet = vec![0u8; packet_len];
            self.read_exact(&mut packet, false)?;

            let (packet_type, mut plaintext) = self
                .inbound
                .decrypt_to_vec(&packet, None)
                .map_err(Bip324Error::Cipher)?;
            match packet_type {
                // We never send decoys, but they are valid BIP324 traffic.
                // Decoys are not activity: once they fill an idle period,
                // report it as one so the caller rechecks inactivity.
                PacketType::Decoy => {
                    if deadline.is_none()
                        && self.idle_timeout.is_some_and(|t| started.elapsed() >= t)
                    {
                        return Err(NetError::IO(ErrorKind::TimedOut.into()));
                    }
                }
                PacketType::Genuine => {
                    plaintext.drain(..NUM_HEADER_BYTES);
                    return Ok(plaintext);
                }
            }
        }
    }

    fn read_exact(&mut self, buf: &mut [u8], at_boundary: bool) -> Result<(), NetError> {
        read_exact_from(&mut self.reader, buf, at_boundary)
    }

    fn set_deadline(&self, deadline: Option<Instant>) {
        set_shared_deadline(&self.deadline, deadline);
    }

    /// Serialize a message to CBOR and send it as a genuine BIP324 packet.
    pub fn send_message(&mut self, message: &impl Serialize) -> Result<(), NetError> {
        self.send_frame(&serde_cbor::ser::to_vec(message)?)
    }

    /// Send already-encoded message bytes as one genuine BIP324 packet.
    pub(crate) fn send_frame(&mut self, frame: &[u8]) -> Result<(), NetError> {
        if frame.len() > MAX_RPC_MESSAGE_SIZE {
            return Err(NetError::MessageTooLarge);
        }
        let packet = self
            .outbound
            .encrypt_to_vec(frame, PacketType::Genuine, None);
        self.writer.write_all(&packet)?;
        self.writer.flush()?;
        Ok(())
    }

    /// Encrypt a small genuine packet but write only its first `n` bytes, to
    /// simulate a peer that stalls mid-packet.
    #[cfg(test)]
    pub(crate) fn send_partial_for_test(&mut self, n: usize) {
        let packet = self
            .outbound
            .encrypt_to_vec(b"partial", PacketType::Genuine, None);
        self.writer.write_all(&packet[..n]).unwrap();
        self.writer.flush().unwrap();
    }

    /// Encrypt `message` as one genuine packet and write it one byte every
    /// `gap`, to simulate a peer that trickles a reply. Stops once the
    /// reader hangs up.
    #[cfg(test)]
    pub(crate) fn send_message_slowly_for_test(&mut self, message: &impl Serialize, gap: Duration) {
        let frame = serde_cbor::ser::to_vec(message).unwrap();
        let packet = self
            .outbound
            .encrypt_to_vec(&frame, PacketType::Genuine, None);
        for (i, byte) in packet.iter().enumerate() {
            if i > 0 {
                std::thread::sleep(gap);
            }
            if self.writer.write_all(&[*byte]).is_err() {
                return;
            }
        }
    }

    /// Record the `session_id_sig` from the maker's Hello.
    pub(crate) fn set_maker_session_sig(&mut self, sig: Option<Signature>) {
        self.maker_session_sig = sig;
    }

    /// Check that the maker holding `tweakable_point` signed this session id,
    /// binding the channel to that maker's identity.
    pub(crate) fn authenticate(&self, tweakable_point: &PublicKey) -> Result<(), NetError> {
        let sig = self
            .maker_session_sig
            .as_ref()
            .ok_or(Bip324Error::MissingSessionIdSig)?;
        verify_session_sig(&self.session_id, sig, tweakable_point)
    }
}

fn set_shared_deadline(shared: &SharedDeadline, deadline: Option<Instant>) {
    *shared.lock().unwrap_or_else(PoisonError::into_inner) = deadline;
}

/// Fills `buf` under the shared deadline. A passed deadline and, at a message
/// boundary, a clean close get their own [`Bip324Error`] variants.
fn read_exact_from(
    reader: &mut impl Read,
    buf: &mut [u8],
    at_boundary: bool,
) -> Result<(), NetError> {
    reader.read_exact(buf).map_err(|e| {
        if is_deadline_expired(&e) {
            Bip324Error::ReadDeadlineExpired.into()
        } else if at_boundary && e.kind() == ErrorKind::UnexpectedEof {
            Bip324Error::ConnectionClosed.into()
        } else {
            NetError::IO(e)
        }
    })
}

/// Reads the opening `first` bytes of a frame. A `deadline` already passed
/// fails the read before it takes even a buffered byte. Otherwise the first
/// byte must arrive before `deadline`, or else before `idle_end`, which is
/// reported as the retryable timeout an idle socket gives. The rest must
/// follow within `assembly` and before `deadline`, which stays armed for the
/// rest of the frame.
fn read_frame_start(
    reader: &mut impl Read,
    shared: &SharedDeadline,
    first: &mut [u8],
    deadline: Option<Instant>,
    idle_end: Option<Instant>,
    assembly: Duration,
) -> Result<(), NetError> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(Bip324Error::ReadDeadlineExpired.into());
    }
    set_shared_deadline(shared, deadline.or(idle_end));
    match read_exact_from(reader, &mut first[..1], true) {
        Err(NetError::Bip324Error(Bip324Error::ReadDeadlineExpired)) if deadline.is_none() => {
            return Err(NetError::IO(ErrorKind::TimedOut.into()));
        }
        result => result?,
    }
    let assembly = Instant::now() + assembly;
    set_shared_deadline(shared, Some(deadline.map_or(assembly, |d| d.min(assembly))));
    read_exact_from(reader, &mut first[1..], false)
}

/// The length-prefixed plaintext framing of releases before BIP324: a 4 byte
/// big-endian length, then one CBOR message. Reads keep the same deadlines as
/// [`Bip324Stream::read_frame`].
pub struct PlaintextStream {
    reader: BufReader<DeadlineReader>,
    writer: TcpStream,
    deadline: SharedDeadline,
    idle_timeout: Option<Duration>,
    /// How long a started frame may take to arrive in full.
    assembly_timeout: Duration,
}

impl std::fmt::Debug for PlaintextStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlaintextStream").finish_non_exhaustive()
    }
}

impl PlaintextStream {
    /// Wrap a connected TCP stream. Its read timeout is the wait between messages.
    pub fn new(stream: TcpStream) -> Result<Self, NetError> {
        let deadline = Arc::new(Mutex::new(None));
        let idle_timeout = stream.read_timeout()?;
        let reader = BufReader::new(DeadlineReader {
            idle_timeout,
            applied: None,
            socket: stream.try_clone()?,
            deadline: deadline.clone(),
        });
        Ok(Self {
            reader,
            writer: stream,
            deadline,
            idle_timeout,
            assembly_timeout: MESSAGE_ASSEMBLY_TIMEOUT,
        })
    }

    /// Shortens the time a started frame may take, so a test need not wait
    /// out [`MESSAGE_ASSEMBLY_TIMEOUT`].
    #[cfg(test)]
    pub(crate) fn set_assembly_timeout(&mut self, timeout: Duration) {
        self.assembly_timeout = timeout;
    }

    /// Read the next message's raw bytes, with the deadlines of
    /// [`Bip324Stream::read_frame`].
    pub fn read_frame(&mut self, deadline: Option<Instant>) -> Result<Vec<u8>, NetError> {
        self.read_frame_capped(deadline, MAX_RPC_MESSAGE_SIZE)
    }

    /// [`Self::read_frame`], refusing a frame longer than `max_len` bytes
    /// before allocating for it.
    pub(crate) fn read_frame_capped(
        &mut self,
        deadline: Option<Instant>,
        max_len: usize,
    ) -> Result<Vec<u8>, NetError> {
        let result = self.read_frame_inner(deadline, max_len);
        set_shared_deadline(&self.deadline, None);
        result
    }

    fn read_frame_inner(
        &mut self,
        deadline: Option<Instant>,
        max_len: usize,
    ) -> Result<Vec<u8>, NetError> {
        let idle_end = self.idle_timeout.map(|t| Instant::now() + t);
        let mut len_bytes = [0u8; 4];
        read_frame_start(
            &mut self.reader,
            &self.deadline,
            &mut len_bytes,
            deadline,
            idle_end,
            self.assembly_timeout,
        )?;
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len > max_len {
            return Err(NetError::MessageTooLarge);
        }
        let mut message = vec![0u8; len];
        read_exact_from(&mut self.reader, &mut message, false)?;
        Ok(message)
    }

    /// Send already-encoded message bytes as one length-prefixed frame.
    pub fn send_frame(&mut self, frame: &[u8]) -> Result<(), NetError> {
        if frame.len() > MAX_RPC_MESSAGE_SIZE {
            return Err(NetError::MessageTooLarge);
        }
        self.writer.write_all(&(frame.len() as u32).to_be_bytes())?;
        self.writer.write_all(frame)?;
        self.writer.flush()?;
        Ok(())
    }
}

/// A connection to a peer: BIP324 when both ends support it, else the
/// plaintext framing that releases before BIP324 speak.
#[derive(Debug)]
pub enum PeerStream {
    /// BIP324, its session bound to the maker's identity by the Hello.
    Encrypted(Box<Bip324Stream>),
    /// Plaintext, only with a peer that does not list BIP324.
    Plaintext(PlaintextStream),
}

impl PeerStream {
    /// Maker side: serve a new connection in whichever framing the taker
    /// opened it with. Choosing, and a BIP324 handshake, end by `deadline`.
    pub(crate) fn accept(
        socket: TcpStream,
        network: Network,
        deadline: Instant,
    ) -> Result<Self, NetError> {
        let idle_timeout = socket.read_timeout()?;
        let first = peek_first_byte(&socket, deadline);
        socket.set_read_timeout(idle_timeout)?;
        if first? == 0 {
            return Ok(Self::Plaintext(PlaintextStream::new(socket)?));
        }
        Ok(Bip324Stream::new(socket, network, bip324::Role::Responder, Some(deadline))?.into())
    }

    /// Whether this connection runs BIP324.
    pub(crate) fn is_encrypted(&self) -> bool {
        matches!(self, Self::Encrypted(_))
    }

    /// The BIP324 session id; plaintext connections have none.
    pub(crate) fn session_id(&self) -> Option<&SessionId> {
        match self {
            Self::Encrypted(stream) => Some(stream.session_id()),
            Self::Plaintext(_) => None,
        }
    }

    /// Read the next message and decode it as `T`.
    pub fn read_message<T: DeserializeOwned>(&mut self) -> Result<T, NetError> {
        Ok(serde_cbor::from_slice(&self.read_frame(None)?)?)
    }

    /// Read the next message's raw bytes; see [`Bip324Stream::read_frame`].
    pub fn read_frame(&mut self, deadline: Option<Instant>) -> Result<Vec<u8>, NetError> {
        match self {
            Self::Encrypted(stream) => stream.read_frame(deadline),
            Self::Plaintext(stream) => stream.read_frame(deadline),
        }
    }

    /// Serialize a message to CBOR and send it.
    pub fn send_message(&mut self, message: &impl Serialize) -> Result<(), NetError> {
        self.send_frame(&serde_cbor::ser::to_vec(message)?)
    }

    /// Send already-encoded message bytes.
    pub(crate) fn send_frame(&mut self, frame: &[u8]) -> Result<(), NetError> {
        match self {
            Self::Encrypted(stream) => stream.send_frame(frame),
            Self::Plaintext(stream) => stream.send_frame(frame),
        }
    }

    /// Record the `session_id_sig` from the maker's Hello.
    pub(crate) fn set_maker_session_sig(&mut self, sig: Option<Signature>) {
        if let Self::Encrypted(stream) = self {
            stream.set_maker_session_sig(sig);
        }
    }

    /// Check that the maker holding `tweakable_point` signed this session id.
    /// A plaintext connection carries no identity to check, as before BIP324;
    /// the taker opens one only to a maker that does not list BIP324.
    pub(crate) fn authenticate(&self, tweakable_point: &PublicKey) -> Result<(), NetError> {
        match self {
            Self::Encrypted(stream) => stream.authenticate(tweakable_point),
            Self::Plaintext(_) => Ok(()),
        }
    }

    #[cfg(feature = "lightning-core")]
    /// The socket's write timeout.
    pub(crate) fn write_timeout(&self) -> io::Result<Option<Duration>> {
        self.socket().write_timeout()
    }

    #[cfg(feature = "lightning-core")]
    /// Sets the socket's write timeout, as [`TcpStream::set_write_timeout`].
    pub(crate) fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket().set_write_timeout(timeout)
    }

    #[cfg(feature = "lightning-core")]
    fn socket(&self) -> &TcpStream {
        match self {
            Self::Encrypted(stream) => &stream.writer,
            Self::Plaintext(stream) => &stream.writer,
        }
    }
}

impl From<Bip324Stream> for PeerStream {
    fn from(stream: Bip324Stream) -> Self {
        Self::Encrypted(Box::new(stream))
    }
}

/// Waits until the peer's first byte is readable and returns it unread.
fn peek_first_byte(socket: &TcpStream, deadline: Instant) -> Result<u8, NetError> {
    let mut first = [0u8; 1];
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(Bip324Error::ReadDeadlineExpired)?;
        socket.set_read_timeout(Some(left))?;
        match socket.peek(&mut first) {
            Ok(0) => return Err(Bip324Error::ConnectionClosed.into()),
            Ok(_) => return Ok(first[0]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(Bip324Error::ReadDeadlineExpired.into())
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// The maker's tweakable private key, held so a Hello can sign its session id
/// without waiting on the wallet lock. Erased on drop and never printed.
pub(crate) struct SessionSigner(bitcoin::secp256k1::SecretKey);

impl SessionSigner {
    pub(crate) fn new(tweakable_privkey: bitcoin::secp256k1::SecretKey) -> Self {
        Self(tweakable_privkey)
    }

    /// Signs `session_id` for the maker's Hello.
    pub(crate) fn sign(&self, session_id: &SessionId) -> Signature {
        sign_session_id(session_id, &self.0)
    }
}

impl Drop for SessionSigner {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}

impl std::fmt::Debug for SessionSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionSigner(<redacted>)")
    }
}

/// Sign a BIP324 session id with the maker's tweakable key.
pub(crate) fn sign_session_id(
    session_id: &SessionId,
    tweakable_privkey: &bitcoin::secp256k1::SecretKey,
) -> Signature {
    Secp256k1::signing_only().sign_ecdsa_low_r(
        &Message::from_digest(*session_id.as_bytes()),
        tweakable_privkey,
    )
}

fn verify_session_sig(
    session_id: &SessionId,
    sig: &Signature,
    tweakable_point: &PublicKey,
) -> Result<(), NetError> {
    Secp256k1::verification_only()
        .verify_ecdsa(
            &Message::from_digest(*session_id.as_bytes()),
            sig,
            &tweakable_point.inner,
        )
        .map_err(|e| Bip324Error::SessionIdSigInvalid(e).into())
}

/// A handshaken loopback connection: the initiator (taker) side, whose
/// idle read timeout is `taker_idle`, and the responder (maker) side.
#[cfg(test)]
pub(crate) fn loopback_pair(taker_idle: Option<Duration>) -> (Bip324Stream, Bip324Stream) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let maker = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        Bip324Stream::new(socket, Network::Regtest, bip324::Role::Responder, None).unwrap()
    });
    let socket = TcpStream::connect(addr).unwrap();
    socket.set_read_timeout(taker_idle).unwrap();
    let taker = Bip324Stream::new(socket, Network::Regtest, bip324::Role::Initiator, None).unwrap();
    (taker, maker.join().unwrap())
}

/// A real session id from a loopback handshake, for tests that drive the
/// maker's handlers without a socket. `SessionId` has no public constructor.
#[cfg(all(test, feature = "integration-test"))]
pub(crate) fn loopback_session_id() -> SessionId {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("loopback address");
    let responder = std::thread::spawn(move || {
        let (socket, _) = listener.accept().expect("accept loopback");
        Bip324Stream::new(socket, Network::Regtest, bip324::Role::Responder, None)
            .map(|stream| *stream.session_id())
    });
    let socket = TcpStream::connect(addr).expect("connect loopback");
    let initiator = Bip324Stream::new(socket, Network::Regtest, bip324::Role::Initiator, None)
        .expect("loopback handshake");
    let responder_id = responder
        .join()
        .expect("loopback responder panicked")
        .expect("loopback responder handshake");
    assert_eq!(
        *initiator.session_id(),
        responder_id,
        "loopback session ids differ"
    );
    responder_id
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::SecretKey;
    use std::{net::TcpListener, thread};

    fn pair(network: Network) -> (Bip324Stream, Bip324Stream) {
        pair_with_maker_idle(network, None)
    }

    fn pair_with_maker_idle(
        network: Network,
        maker_idle: Option<Duration>,
    ) -> (Bip324Stream, Bip324Stream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let maker = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(maker_idle).unwrap();
            Bip324Stream::new(socket, network, bip324::Role::Responder, None).unwrap()
        });
        let socket = TcpStream::connect(addr).unwrap();
        let taker = Bip324Stream::new(socket, network, bip324::Role::Initiator, None).unwrap();
        (taker, maker.join().unwrap())
    }

    #[test]
    fn roundtrip_and_session_binding() {
        let (mut taker, mut maker) = pair(Network::Regtest);
        assert_eq!(taker.session_id(), maker.session_id());

        taker.send_message(&"hello".to_string()).unwrap();
        assert_eq!(maker.read_message::<String>().unwrap(), "hello");
        maker.send_message(&42u32).unwrap();
        assert_eq!(taker.read_message::<u32>().unwrap(), 42);

        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[7; 32]).unwrap();
        let point = PublicKey::new(sk.public_key(&secp));
        let other = PublicKey::new(SecretKey::from_slice(&[8; 32]).unwrap().public_key(&secp));

        assert!(matches!(
            taker.authenticate(&point),
            Err(NetError::Bip324Error(Bip324Error::MissingSessionIdSig))
        ));
        taker.set_maker_session_sig(Some(sign_session_id(maker.session_id(), &sk)));
        taker.authenticate(&point).unwrap();
        assert!(matches!(
            taker.authenticate(&other),
            Err(NetError::Bip324Error(Bip324Error::SessionIdSigInvalid(_)))
        ));

        let (mut second_taker, second_maker) = pair(Network::Regtest);
        assert_ne!(second_taker.session_id(), maker.session_id());
        second_taker.set_maker_session_sig(Some(sign_session_id(maker.session_id(), &sk)));
        assert!(matches!(
            second_taker.authenticate(&point),
            Err(NetError::Bip324Error(Bip324Error::SessionIdSigInvalid(_)))
        ));
        second_taker.set_maker_session_sig(Some(sign_session_id(second_maker.session_id(), &sk)));
        second_taker.authenticate(&point).unwrap();
    }

    #[test]
    fn clean_close_is_connection_closed() {
        let (taker, mut maker) = pair(Network::Regtest);
        drop(taker);
        assert!(matches!(
            maker.read_frame(None),
            Err(NetError::Bip324Error(Bip324Error::ConnectionClosed))
        ));
    }

    #[test]
    fn stalled_handshake_hits_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Connect but never speak.
        let _silent = TcpStream::connect(addr).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let result = Bip324Stream::new(
            socket,
            Network::Regtest,
            bip324::Role::Responder,
            Some(Instant::now() + Duration::from_millis(100)),
        );
        assert!(matches!(
            result,
            Err(NetError::Bip324Error(Bip324Error::ReadDeadlineExpired))
        ));
    }

    #[test]
    fn handshake_stall_after_preamble_hits_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(&BIP324_PREAMBLE).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let result = Bip324Stream::new(
            socket,
            Network::Regtest,
            bip324::Role::Responder,
            Some(Instant::now() + Duration::from_millis(100)),
        );
        assert!(matches!(
            result,
            Err(NetError::Bip324Error(Bip324Error::ReadDeadlineExpired))
        ));
    }

    /// A frame already buffered when the caller's deadline has passed is not
    /// returned, in either framing.
    #[test]
    fn a_buffered_frame_is_not_read_past_the_deadline() {
        let (mut taker, mut maker) = pair(Network::Regtest);
        taker.send_message(&1u8).unwrap();
        taker.send_message(&2u8).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            maker.read_frame(Some(deadline)).unwrap(),
            serde_cbor::to_vec(&1u8).unwrap()
        );
        assert!(matches!(
            maker.read_frame(Some(Instant::now())),
            Err(NetError::Bip324Error(Bip324Error::ReadDeadlineExpired))
        ));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let mut taker = PlaintextStream::new(socket).unwrap();
        let mut maker = PlaintextStream::new(accepted).unwrap();
        taker.send_frame(b"one").unwrap();
        taker.send_frame(b"two").unwrap();
        assert_eq!(maker.read_frame(Some(deadline)).unwrap(), b"one");
        assert!(matches!(
            maker.read_frame(Some(Instant::now())),
            Err(NetError::Bip324Error(Bip324Error::ReadDeadlineExpired))
        ));
        assert_eq!(maker.read_frame(Some(deadline)).unwrap(), b"two");
    }

    /// Without a caller deadline, a plaintext frame sent slowly, each byte
    /// inside the idle timeout, fails once the assembly limit passes.
    #[test]
    fn a_plaintext_frame_sent_slowly_fails_at_the_assembly_limit() {
        let assembly = Duration::from_millis(300);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut taker = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut maker = PlaintextStream::new(socket).unwrap();
        maker.set_assembly_timeout(assembly);
        let sender = thread::spawn(move || {
            for byte in [0u8, 0, 0, 100].iter().chain([0u8; 100].iter()) {
                if taker.write_all(&[*byte]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        let start = Instant::now();
        let result = maker.read_frame(None);
        let took = start.elapsed();
        drop(maker);
        sender.join().unwrap();
        assert!(
            matches!(
                result,
                Err(NetError::Bip324Error(Bip324Error::ReadDeadlineExpired))
            ),
            "{:?}",
            result
        );
        assert!(
            took >= assembly && took < Duration::from_secs(2),
            "took {:?}",
            took
        );
    }

    /// With a caller deadline, a decoy that fills the idle timeout does not
    /// end the read: a genuine message that follows before the deadline is
    /// still returned.
    #[test]
    fn decoys_do_not_cut_a_read_short_of_its_deadline() {
        let (mut taker, mut maker) =
            pair_with_maker_idle(Network::Regtest, Some(Duration::from_millis(50)));
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(75));
            let packet = taker.outbound.encrypt_to_vec(&[], PacketType::Decoy, None);
            taker.writer.write_all(&packet).unwrap();
            thread::sleep(Duration::from_millis(25));
            taker.send_message(&7u8).unwrap();
            taker
        });
        let frame = maker.read_frame(Some(Instant::now() + Duration::from_millis(500)));
        let _taker = sender.join().unwrap();
        assert_eq!(frame.unwrap(), serde_cbor::to_vec(&7u8).unwrap());
    }

    #[test]
    fn idle_timeout_leaves_stream_usable() {
        let (mut taker, mut maker) =
            pair_with_maker_idle(Network::Regtest, Some(Duration::from_millis(50)));
        let err = maker.read_frame(None).unwrap_err();
        assert!(
            matches!(&err, NetError::IO(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)),
            "{:?}",
            err
        );
        taker.send_message(&1u8).unwrap();
        assert_eq!(maker.read_message::<u8>().unwrap(), 1);
    }

    #[test]
    fn decoys_do_not_extend_the_idle_wait() {
        let idle = Duration::from_millis(300);
        let (mut taker, mut maker) = pair_with_maker_idle(Network::Regtest, Some(idle));
        let decoy = |t: &mut Bip324Stream| t.outbound.encrypt_to_vec(&[], PacketType::Decoy, None);
        let writer = thread::spawn(move || {
            // Decoys well inside the idle timeout, for far longer than it.
            for _ in 0..30 {
                let packet = decoy(&mut taker);
                if taker.writer.write_all(&packet).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        let started = Instant::now();
        let err = maker.read_frame(None).unwrap_err();
        assert!(
            matches!(&err, NetError::IO(e) if e.kind() == ErrorKind::TimedOut),
            "{:?}",
            err
        );
        assert!(started.elapsed() < idle * 3, "{:?}", started.elapsed());
        drop(maker);
        writer.join().unwrap();
    }

    /// One decoy late in the idle window, then silence: the read must give up
    /// when the window ends (300ms), not one full window after the decoy.
    #[test]
    fn a_late_decoy_does_not_restart_the_idle_window() {
        let idle = Duration::from_millis(300);
        let (mut taker, mut maker) = pair_with_maker_idle(Network::Regtest, Some(idle));
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(250));
            let packet = taker.outbound.encrypt_to_vec(&[], PacketType::Decoy, None);
            taker.writer.write_all(&packet).unwrap();
            // Keep the socket open past the window.
            thread::sleep(Duration::from_millis(600));
        });
        let started = Instant::now();
        let err = maker.read_frame(None).unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(&err, NetError::IO(e) if e.kind() == ErrorKind::TimedOut),
            "{:?}",
            err
        );
        assert!(elapsed < Duration::from_millis(450), "{:?}", elapsed);
        writer.join().unwrap();
    }

    #[test]
    fn oversized_packet_is_refused_before_allocating() {
        let (mut taker, mut maker) = pair(Network::Regtest);
        // A genuine packet whose declared length exceeds the cap.
        let packet = taker.outbound.encrypt_to_vec(
            &vec![0u8; MAX_RPC_MESSAGE_SIZE + 1],
            PacketType::Genuine,
            None,
        );
        // Write from another thread: the maker stops reading after the length.
        let writer = thread::spawn(move || {
            let _ = taker.writer.write_all(&packet);
        });
        assert!(matches!(
            maker.read_frame(None),
            Err(NetError::MessageTooLarge)
        ));
        drop(maker);
        writer.join().unwrap();
    }

    /// The maker's side of the connection `client` opens, accepted with a 2 s
    /// deadline.
    fn accepted(client: impl FnOnce(TcpStream) + Send + 'static) -> Result<PeerStream, NetError> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let taker = thread::spawn(move || client(TcpStream::connect(addr).unwrap()));
        let (socket, _) = listener.accept().unwrap();
        let maker = PeerStream::accept(
            socket,
            Network::Regtest,
            Instant::now() + Duration::from_secs(2),
        );
        taker.join().unwrap();
        maker
    }

    #[test]
    fn accept_tells_plaintext_from_bip324_by_the_first_byte() {
        let mut plaintext = accepted(|socket| {
            PlaintextStream::new(socket)
                .unwrap()
                .send_frame(b"hello")
                .unwrap();
        })
        .unwrap();
        assert!(!plaintext.is_encrypted());
        assert!(plaintext.session_id().is_none());
        assert_eq!(plaintext.read_frame(None).unwrap(), b"hello");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let taker = thread::spawn(move || {
            let mut taker = Bip324Stream::new(
                TcpStream::connect(addr).unwrap(),
                Network::Regtest,
                bip324::Role::Initiator,
                None,
            )
            .unwrap();
            taker.send_frame(b"hello").unwrap();
            *taker.session_id()
        });
        let (socket, _) = listener.accept().unwrap();
        let mut encrypted = PeerStream::accept(
            socket,
            Network::Regtest,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        assert!(encrypted.is_encrypted());
        assert_eq!(encrypted.session_id(), Some(&taker.join().unwrap()));
        assert_eq!(encrypted.read_frame(None).unwrap(), b"hello");
    }

    #[test]
    fn a_connection_that_is_neither_plaintext_nor_bip324_is_refused() {
        let result = accepted(|mut socket| {
            socket.write_all(&[0x01; 68]).unwrap();
        });
        assert!(matches!(
            result,
            Err(NetError::Bip324Error(Bip324Error::UnexpectedPreamble))
        ));
    }

    #[test]
    fn a_silent_connection_is_refused_at_the_accept_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _taker = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let started = Instant::now();
        let result = PeerStream::accept(
            socket,
            Network::Regtest,
            started + Duration::from_millis(300),
        );
        assert!(matches!(
            result,
            Err(NetError::Bip324Error(Bip324Error::ReadDeadlineExpired))
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// Plaintext reads end the way BIP324 reads do: a close between frames,
    /// a frame stalled past its deadline, and an idle socket.
    #[test]
    fn plaintext_reads_end_like_bip324_reads() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut taker = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut maker = PlaintextStream::new(socket).unwrap();

        assert!(matches!(
            maker.read_frame(None),
            Err(NetError::IO(e)) if e.kind() == ErrorKind::TimedOut
        ));
        taker.write_all(&[0, 0]).unwrap();
        assert!(matches!(
            maker.read_frame(Some(Instant::now() + Duration::from_millis(300))),
            Err(NetError::Bip324Error(Bip324Error::ReadDeadlineExpired))
        ));
        drop(taker);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let taker = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let mut maker = PlaintextStream::new(socket).unwrap();
        drop(taker);
        assert!(matches!(
            maker.read_frame(None),
            Err(NetError::Bip324Error(Bip324Error::ConnectionClosed))
        ));
    }

    #[test]
    fn plaintext_refuses_an_oversized_frame_before_allocating() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut taker = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let mut maker = PlaintextStream::new(socket).unwrap();
        taker.write_all(&BIP324_PREAMBLE).unwrap();
        assert!(matches!(
            maker.read_frame(None),
            Err(NetError::MessageTooLarge)
        ));
    }

    /// A connected taker socket and the maker's plaintext stream over it.
    fn plaintext_pair() -> (TcpStream, PlaintextStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let taker = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        (taker, PlaintextStream::new(socket).unwrap())
    }

    /// A 3 byte frame under a 300 ms deadline, sent as its length and then
    /// silence, as one body byte every 200 ms, or as one length byte every
    /// 200 ms. Both paced frames would be whole after 600 ms.
    #[test]
    fn a_capped_read_ends_at_its_deadline_however_the_frame_is_paced() {
        let paces: [[&[u8]; 4]; 3] = [
            [&[0, 0, 0, 3], &[], &[], &[]],
            [&[0, 0, 0, 3], &[1], &[2], &[3]],
            [&[0], &[0], &[0], &[3, 1, 2, 3]],
        ];
        for pieces in paces {
            let (mut taker, mut maker) = plaintext_pair();
            let deadline = Instant::now() + Duration::from_millis(300);
            let sender = thread::spawn(move || {
                for piece in pieces {
                    taker.write_all(piece).unwrap();
                    thread::sleep(Duration::from_millis(200));
                }
            });
            let result = maker.read_frame_capped(Some(deadline), 8);
            sender.join().unwrap();
            assert!(
                matches!(
                    result,
                    Err(NetError::Bip324Error(Bip324Error::ReadDeadlineExpired))
                ),
                "{:?}",
                result
            );
        }
    }

    /// Under a cap of 3, a 3 byte frame is read, and lengths of 4 and `u32::MAX`
    /// are refused with no body sent. `read_frame` still takes a length of
    /// 10 MiB: it waits for the body until its 300 ms deadline.
    #[test]
    fn a_capped_read_refuses_a_frame_over_its_cap_from_the_length_alone() {
        let deadline = Some(Instant::now() + Duration::from_secs(10));
        let (mut taker, mut maker) = plaintext_pair();
        taker.write_all(&[0, 0, 0, 3, 1, 2, 3]).unwrap();
        assert_eq!(maker.read_frame_capped(deadline, 3).unwrap(), [1, 2, 3]);

        for len in [4, u32::MAX] {
            let (mut taker, mut maker) = plaintext_pair();
            taker.write_all(&len.to_be_bytes()).unwrap();
            let result = maker.read_frame_capped(deadline, 3);
            assert!(
                matches!(result, Err(NetError::MessageTooLarge)),
                "{:?}",
                result
            );
        }

        let (mut taker, mut maker) = plaintext_pair();
        taker
            .write_all(&(MAX_RPC_MESSAGE_SIZE as u32).to_be_bytes())
            .unwrap();
        assert!(matches!(
            maker.read_frame(Some(Instant::now() + Duration::from_millis(300))),
            Err(NetError::Bip324Error(Bip324Error::ReadDeadlineExpired))
        ));
    }

    /// A client that closes before any byte, inside the length or inside the
    /// body ends the read at once, not at the 10 s deadline. Before any byte
    /// that is `ConnectionClosed`; after one it is an `UnexpectedEof`.
    #[test]
    fn a_capped_read_ends_at_once_when_the_client_closes() {
        let cuts: [&[u8]; 3] = [&[], &[0, 0], &[0, 0, 0, 3, 1]];
        for sent in cuts {
            let (mut taker, mut maker) = plaintext_pair();
            taker.write_all(sent).unwrap();
            drop(taker);
            let result = maker.read_frame_capped(Some(Instant::now() + Duration::from_secs(10)), 8);
            if sent.is_empty() {
                assert!(
                    matches!(
                        result,
                        Err(NetError::Bip324Error(Bip324Error::ConnectionClosed))
                    ),
                    "{:?}",
                    result
                );
            } else {
                assert!(
                    matches!(&result, Err(NetError::IO(e)) if e.kind() == ErrorKind::UnexpectedEof),
                    "{:?}",
                    result
                );
            }
        }
    }
}
