//! A deterministic in-memory [`LightningBackend`] for tests.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use bitcoin::{
    hashes::{sha256, Hash},
    key::CompressedPublicKey,
    secp256k1::{PublicKey, Secp256k1, SecretKey},
    Address, Amount, BlockHash, Network, Txid,
};

use super::{
    backend::LightningBackend,
    error::LightningError,
    types::{
        Balances, Bolt11Invoice, ChannelId, ChannelInfo, ChannelState, InvoiceParams, LnEvent,
        NodeInfo, OpenChannelRequest, PaymentId, PaymentOutcome, Preimage,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InvoiceStatus {
    /// Created, nothing has arrived yet.
    Open,
    /// A hold-invoice HTLC has arrived and is waiting for claim/fail.
    Held { amount_msat: u64 },
    /// Settled (claimed or paid).
    Settled,
    /// Cancelled via `fail_held_payment`.
    Cancelled,
}

#[derive(Debug)]
struct MockInvoice {
    invoice: String,
    amount_msat: Option<u64>,
    /// Preimage known to the mock. `Some` for regular invoices (backend
    /// generated), `None` for hold invoices (held by the caller).
    preimage: Option<Preimage>,
    is_hold: bool,
    status: InvoiceStatus,
    /// Node that created the invoice (receives `PaymentClaimable` /
    /// `PaymentReceived`).
    owner: usize,
    /// Node that paid it, once paid (receives `PaymentSuccessful` /
    /// `PaymentFailed`).
    payer: Option<usize>,
    /// The payer's node has lost its record of the payment, which still
    /// goes on: see [`MockLightningBackend::lose_payment_record`].
    payer_record_lost: bool,
}

/// Invoice ledger and event routing shared by all nodes of a mock network.
#[derive(Debug, Default)]
struct SharedLedger {
    invoices: HashMap<sha256::Hash, MockInvoice>,
    /// One event queue per node.
    queues: Vec<VecDeque<LnEvent>>,
    next_id: u64,
}

impl SharedLedger {
    fn push(&mut self, node: usize, event: LnEvent) {
        self.queues[node].push_back(event);
    }
}

/// Per-node state (balances and channels are node-local).
#[derive(Debug, Default)]
struct LocalState {
    onchain_balance: Amount,
    channels: Vec<ChannelInfo>,
}

/// Who really performs a mock node's on-chain send: the address and amount
/// it was asked for, and the txid of the transaction it made.
pub type OnchainSender = Box<dyn Fn(&Address, Amount) -> Result<Txid, String> + Send>;

/// A deterministic, in-memory Lightning backend for unit and integration
/// tests.
///
/// State transitions that would normally be driven by the network (HTLC
/// arrival, channel confirmation) are triggered explicitly through the
/// `simulate_*` helpers. Events are queued FIFO per node and drained via
/// [`LightningBackend::poll_event`].
///
/// [`MockLightningBackend::new`] creates a standalone node that plays both
/// ends of its payments (its queue sees both payer- and payee-side events).
/// [`MockLightningBackend::new_pair`] creates two nodes over one shared
/// invoice ledger: a payment made on one node parks/settles on the other,
/// and each node's queue only sees its own side's events — mirroring two
/// real nodes.
pub struct MockLightningBackend {
    local: Mutex<LocalState>,
    ledger: Arc<Mutex<SharedLedger>>,
    node_index: usize,
    node_id: PublicKey,
    node_sk: SecretKey,
    /// CLTV bound passed to the most recent [`LightningBackend::pay_invoice`]
    /// call. The mock does no routing, but swaps must bound their routes, so
    /// tests assert on it.
    last_pay_cltv_bound: Mutex<Option<u32>>,
    /// `min_final_cltv_expiry_delta` requested by the most recent
    /// [`LightningBackend::create_hold_invoice`] call, so tests can check the
    /// hold a swap-out asks for.
    last_hold_cltv_delta: Mutex<Option<u16>>,
    /// Block height reported as the deadline for claiming a held payment.
    ///
    /// Defaults to a height far past any test's chain tip, modelling a node
    /// whose hold window is generous. Stock ldk-node's is only a few blocks
    /// wide; [`MockLightningBackend::set_claim_deadline`] reproduces that.
    claim_deadline: Mutex<Option<u32>>,
    /// How many times [`LightningBackend::has_payment_record`] was called.
    payment_record_lookups: AtomicUsize,
    /// Fail every [`LightningBackend::has_payment_record`] call, as an
    /// unreachable or broken backend would.
    fail_payment_record_lookups: AtomicBool,
    /// Who really performs [`LightningBackend::send_onchain`], when a test
    /// needs the coins to arrive rather than only the balance to move.
    ///
    /// The mock keeps no chain of its own, so its own send is bookkeeping: a
    /// balance goes down and an invented txid comes back. A test that has a
    /// regtest node behind it installs the send here with
    /// [`MockLightningBackend::set_onchain_sender`], and the mock reports the
    /// txid that sender returns.
    onchain_sender: Mutex<Option<OnchainSender>>,
    /// How many [`LightningBackend`] calls this node has answered, of any
    /// kind. A job that must pay for each call it makes — the RPC reply
    /// budget `ln-fund-channel` is given, say — is held to a count with this.
    calls: AtomicUsize,
    /// How many more [`LightningBackend::balances`] reads fail before the
    /// node answers again, as a sidecar that is briefly down would.
    fail_balance_reads: AtomicUsize,
    /// What a cooperative close and an on-chain send cost this node, in that
    /// order. Zero by default, which models a node whose chain work is free
    /// and keeps every test that does not care about fees exact;
    /// [`MockLightningBackend::set_chain_fees`] makes them cost something.
    chain_fees: Mutex<(Amount, Amount)>,
}

impl Default for MockLightningBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockLightningBackend {
    fn with_ledger(ledger: Arc<Mutex<SharedLedger>>, node_index: usize, key_byte: u8) -> Self {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[key_byte; 32]).expect("constant key is valid");
        Self {
            local: Mutex::new(LocalState::default()),
            ledger,
            node_index,
            node_id: PublicKey::from_secret_key(&secp, &sk),
            node_sk: sk,
            last_pay_cltv_bound: Mutex::new(None),
            last_hold_cltv_delta: Mutex::new(None),
            claim_deadline: Mutex::new(Some(1_000_000)),
            payment_record_lookups: AtomicUsize::new(0),
            fail_payment_record_lookups: AtomicBool::new(false),
            onchain_sender: Mutex::new(None),
            calls: AtomicUsize::new(0),
            fail_balance_reads: AtomicUsize::new(0),
            chain_fees: Mutex::new((Amount::ZERO, Amount::ZERO)),
        }
    }

    /// Makes the next `count` balance reads fail before the node answers
    /// again. A waiter that treats one failed read as final gives up here,
    /// where one that keeps asking until its deadline does not.
    pub fn fail_next_balance_reads(&self, count: usize) {
        self.fail_balance_reads.store(count, Ordering::SeqCst);
    }

    /// Makes this node's chain work cost something: `close` comes off what a
    /// cooperative close credits, and `send` is charged on top of every
    /// on-chain send, as a real node's wallet pays it.
    ///
    /// Both are zero until this is called, so a test that sets them is the
    /// only one that sees them.
    pub fn set_chain_fees(&self, close: Amount, send: Amount) {
        *self.chain_fees.lock().unwrap() = (close, send);
    }

    /// How many payment-record lookups this node has answered or failed.
    pub fn payment_record_lookups(&self) -> usize {
        self.payment_record_lookups.load(Ordering::SeqCst)
    }

    /// Makes every later payment-record lookup fail, or work again.
    pub fn fail_payment_record_lookups(&self, fail: bool) {
        self.fail_payment_record_lookups
            .store(fail, Ordering::SeqCst);
    }

    /// Sets the claim deadline reported with held payments. `None` models a
    /// backend that does not report one at all.
    pub fn set_claim_deadline(&self, deadline: Option<u32>) {
        *self.claim_deadline.lock().unwrap() = deadline;
    }

    /// How many backend calls this node has answered, of any kind.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// Counts one call. Every trait method below starts with this, so a job's
    /// cost is whatever it actually asked for and not what it meant to ask.
    fn count(&self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }

    /// Hands [`LightningBackend::send_onchain`] to `send`, which makes the
    /// payment for real and answers with its txid.
    ///
    /// For a test that waits for the coins themselves: the mock has no chain,
    /// so without this its send only moves a number and invents a txid, and
    /// nothing a wallet watches ever arrives.
    pub fn set_onchain_sender(&self, send: OnchainSender) {
        *self.onchain_sender.lock().unwrap() = Some(send);
    }

    /// The `max_total_cltv_expiry_delta` of the last `pay_invoice` call on
    /// this node, or `None` if it never paid (or paid unbounded).
    pub fn last_pay_cltv_bound(&self) -> Option<u32> {
        *self.last_pay_cltv_bound.lock().unwrap()
    }

    /// The `min_final_cltv_expiry_delta` the last hold invoice on this node
    /// was requested with, or `None` if none was (or none was specified).
    pub fn last_hold_cltv_delta(&self) -> Option<u16> {
        *self.last_hold_cltv_delta.lock().unwrap()
    }

    /// Builds a real, signed BOLT11 invoice string so code under test can
    /// run genuine invoice verification against mock invoices.
    fn build_bolt11(
        &self,
        payment_hash: sha256::Hash,
        amount_msat: Option<u64>,
        description: String,
        expiry_secs: u32,
        min_final_cltv_expiry_delta: Option<u16>,
    ) -> String {
        use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
        let secp = Secp256k1::new();
        let mut secret = [0u8; 32];
        secret[..32].copy_from_slice(payment_hash.as_byte_array());
        let builder = InvoiceBuilder::new(Currency::Regtest)
            .description(description)
            .payment_hash(payment_hash)
            .payment_secret(PaymentSecret(secret))
            .duration_since_epoch(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("system clock after unix epoch"),
            )
            // Honoured rather than left to the BOLT11 default, so a test
            // can mint an invoice that is already past its expiry and see
            // what the swap code does with one.
            .expiry_time(std::time::Duration::from_secs(u64::from(expiry_secs)))
            // As LDK encodes it: the requested delta plus 3, or its 42 floor.
            .min_final_cltv_expiry_delta(
                min_final_cltv_expiry_delta.map_or(42, |delta| u64::from(delta) + 3),
            );
        let builder = match amount_msat {
            Some(msat) => builder.amount_milli_satoshis(msat),
            None => builder,
        };
        builder
            .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &self.node_sk))
            .expect("mock invoice construction is infallible")
            .to_string()
    }

    /// Creates a standalone mock node with a fixed node id and zero balances.
    pub fn new() -> Self {
        let ledger = Arc::new(Mutex::new(SharedLedger {
            queues: vec![VecDeque::new()],
            ..Default::default()
        }));
        Self::with_ledger(ledger, 0, 0x42)
    }

    /// Creates two mock nodes sharing one invoice ledger, so payments flow
    /// between them like between two real nodes.
    pub fn new_pair() -> (Arc<Self>, Arc<Self>) {
        let ledger = Arc::new(Mutex::new(SharedLedger {
            queues: vec![VecDeque::new(), VecDeque::new()],
            ..Default::default()
        }));
        (
            Arc::new(Self::with_ledger(Arc::clone(&ledger), 0, 0x42)),
            Arc::new(Self::with_ledger(ledger, 1, 0x43)),
        )
    }

    /// Sets the mock's on-chain balance.
    pub fn set_onchain_balance(&self, amount: Amount) {
        self.local.lock().unwrap().onchain_balance = amount;
    }

    /// Simulates the arrival of an HTLC paying the hold invoice registered
    /// for `payment_hash`, queuing a [`LnEvent::PaymentClaimable`] on the
    /// invoice owner's node.
    ///
    /// # Panics
    ///
    /// Panics if no hold invoice is registered for `payment_hash` or the
    /// invoice is not open (test misuse).
    pub fn simulate_htlc_arrival(&self, payment_hash: sha256::Hash, amount_msat: u64) {
        let mut ledger = self.ledger.lock().unwrap();
        let invoice = ledger
            .invoices
            .get_mut(&payment_hash)
            .expect("simulate_htlc_arrival: unknown payment hash");
        assert!(invoice.is_hold, "simulate_htlc_arrival: not a hold invoice");
        assert_eq!(
            invoice.status,
            InvoiceStatus::Open,
            "simulate_htlc_arrival: invoice not open"
        );
        invoice.status = InvoiceStatus::Held { amount_msat };
        let owner = invoice.owner;
        ledger.push(
            owner,
            LnEvent::PaymentClaimable {
                payment_id: PaymentId(payment_hash.to_string()),
                payment_hash: Some(payment_hash),
                amount_msat: Some(amount_msat),
                claim_deadline: *self.claim_deadline.lock().unwrap(),
            },
        );
    }

    /// Makes this node lose its record of the payment it made for
    /// `payment_hash`, as ldk-node does if it crashes, or fails to write the
    /// record, after LDK has taken the payment on. The payment goes on: it
    /// can still settle or fail, and this node still sees the event, but
    /// [`LightningBackend::payment_outcome`] reports it `NotFound` for good.
    ///
    /// # Panics
    ///
    /// Panics if this node never paid an invoice for `payment_hash` (test
    /// misuse).
    pub fn lose_payment_record(&self, payment_hash: sha256::Hash) {
        let mut ledger = self.ledger.lock().unwrap();
        let invoice = ledger
            .invoices
            .get_mut(&payment_hash)
            .filter(|invoice| invoice.payer == Some(self.node_index))
            .expect("lose_payment_record: this node did not pay that hash");
        invoice.payer_record_lost = true;
    }

    /// Queues `event` on this node, as if the node had emitted it.
    pub fn push_event(&self, event: LnEvent) {
        self.ledger.lock().unwrap().push(self.node_index, event);
    }

    /// Marks the channel `channel_id` as ready, queuing a
    /// [`LnEvent::ChannelStateChanged`].
    ///
    /// # Panics
    ///
    /// Panics if the channel does not exist (test misuse).
    pub fn simulate_channel_ready(&self, channel_id: &ChannelId) {
        let mut local = self.local.lock().unwrap();
        let channel = local
            .channels
            .iter_mut()
            .find(|c| &c.user_channel_id == channel_id)
            .expect("simulate_channel_ready: unknown channel");
        channel.state = ChannelState::Ready;
        channel.is_usable = true;
        let event = LnEvent::ChannelStateChanged {
            channel_id: channel.user_channel_id.clone(),
            counterparty: Some(channel.counterparty),
            state: ChannelState::Ready,
        };
        self.ledger.lock().unwrap().push(self.node_index, event);
    }

    fn next_id(&self) -> u64 {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.next_id += 1;
        ledger.next_id
    }
}

impl LightningBackend for MockLightningBackend {
    fn node_info(&self) -> Result<NodeInfo, LightningError> {
        self.count();
        Ok(NodeInfo {
            node_id: self.node_id,
            block_height: 0,
            block_hash: BlockHash::all_zeros(),
        })
    }

    fn balances(&self) -> Result<Balances, LightningError> {
        self.count();
        // Counted down without ever wrapping past zero, so a second reader
        // cannot turn the last failure into an endless one.
        let mut left = self.fail_balance_reads.load(Ordering::SeqCst);
        while left > 0 {
            match self.fail_balance_reads.compare_exchange(
                left,
                left - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Err(LightningError::General("balance read failed".to_string())),
                Err(seen) => left = seen,
            }
        }
        let local = self.local.lock()?;
        let total_lightning_msat: u64 = local
            .channels
            .iter()
            .filter(|c| c.state == ChannelState::Ready || c.state == ChannelState::Pending)
            .map(|c| c.outbound_capacity_msat)
            .sum();
        Ok(Balances {
            total_onchain: local.onchain_balance,
            spendable_onchain: local.onchain_balance,
            anchor_reserve: Amount::ZERO,
            total_lightning: Amount::from_sat(total_lightning_msat / 1000),
        })
    }

    fn new_onchain_address(&self) -> Result<Address, LightningError> {
        self.count();
        let id = self.next_id();
        let secp = Secp256k1::new();
        let mut sk_bytes = [0u8; 32];
        sk_bytes[..8].copy_from_slice(&id.to_be_bytes());
        sk_bytes[31] = 1;
        let sk =
            SecretKey::from_slice(&sk_bytes).map_err(|e| LightningError::General(e.to_string()))?;
        let pk = CompressedPublicKey(PublicKey::from_secret_key(&secp, &sk));
        Ok(Address::p2wpkh(&pk, Network::Regtest))
    }

    fn send_onchain(
        &self,
        address: &Address,
        amount: Option<Amount>,
        _fee_rate_sat_vb: Option<u64>,
    ) -> Result<Txid, LightningError> {
        self.count();
        let fee = self.chain_fees.lock()?.1;
        let mut local = self.local.lock()?;
        let sent = match amount {
            // The fee is paid on top, out of the same wallet: a balance equal
            // to the amount is not enough to send it.
            Some(amount) => {
                let spent = amount
                    .checked_add(fee)
                    .ok_or(LightningError::InsufficientFunds)?;
                if spent > local.onchain_balance {
                    return Err(LightningError::InsufficientFunds);
                }
                local.onchain_balance -= spent;
                amount
            }
            // Everything, less what it costs to send it.
            None => {
                let held = std::mem::replace(&mut local.onchain_balance, Amount::ZERO);
                held.checked_sub(fee)
                    .ok_or(LightningError::InsufficientFunds)?
            }
        };
        drop(local);
        // An installed sender owns the transaction, and its txid is the one a
        // caller can wait for on-chain. Taken after the balance moves, so a
        // sender that fails leaves the mock's books saying the funds left:
        // that is the real thing's failure too, where a broadcast can fail
        // after the wallet has spent its coins.
        if let Some(send) = self.onchain_sender.lock()?.as_ref() {
            return send(address, sent).map_err(LightningError::General);
        }
        let id = self.next_id();
        let mut txid_bytes = [0u8; 32];
        txid_bytes[..8].copy_from_slice(&id.to_be_bytes());
        Ok(Txid::from_byte_array(txid_bytes))
    }

    fn open_channel(&self, req: OpenChannelRequest) -> Result<ChannelId, LightningError> {
        self.count();
        let capacity_msat = req
            .channel_amount
            .to_sat()
            .checked_mul(1000)
            .ok_or_else(|| LightningError::General("channel amount overflows msat".to_string()))?;
        let push_msat = req.push_to_counterparty_msat.unwrap_or(0);
        let outbound_msat = capacity_msat.checked_sub(push_msat).ok_or_else(|| {
            LightningError::General("push exceeds the channel amount".to_string())
        })?;
        let id = self.next_id();
        // Balance check and deduction under one lock, so two concurrent
        // opens cannot both pass the check and overdraw.
        let mut local = self.local.lock()?;
        if req.channel_amount > local.onchain_balance {
            return Err(LightningError::InsufficientFunds);
        }
        local.onchain_balance -= req.channel_amount;
        let channel_id = ChannelId(format!("mock-chan-{id}"));
        local.channels.push(ChannelInfo {
            channel_id: format!("{id:064x}"),
            user_channel_id: channel_id.clone(),
            counterparty: req.node_pubkey,
            value: req.channel_amount,
            outbound_capacity_msat: outbound_msat,
            inbound_capacity_msat: push_msat,
            is_outbound: true,
            confirmations: Some(0),
            state: ChannelState::Pending,
            is_usable: false,
        });
        Ok(channel_id)
    }

    fn close_channel(
        &self,
        channel_id: &ChannelId,
        counterparty: &PublicKey,
        _force: bool,
    ) -> Result<(), LightningError> {
        self.count();
        let close_fee = self.chain_fees.lock()?.0;
        let mut local = self.local.lock()?;
        let channel = local
            .channels
            .iter_mut()
            .find(|c| &c.user_channel_id == channel_id && &c.counterparty == counterparty)
            .ok_or_else(|| LightningError::General(format!("unknown channel: {channel_id}")))?;
        if channel.state == ChannelState::Closed {
            return Err(LightningError::General(format!(
                "channel already closed: {channel_id}"
            )));
        }
        channel.state = ChannelState::Closed;
        channel.is_usable = false;
        // The close pays its own fee out of the channel balance, so the node
        // is credited less than the channel held.
        let refund = Amount::from_sat(channel.outbound_capacity_msat / 1000)
            .checked_sub(close_fee)
            .unwrap_or(Amount::ZERO);
        let event = LnEvent::ChannelStateChanged {
            channel_id: channel.user_channel_id.clone(),
            counterparty: Some(channel.counterparty),
            state: ChannelState::Closed,
        };
        local.onchain_balance += refund;
        drop(local);
        self.ledger.lock()?.push(self.node_index, event);
        Ok(())
    }

    fn list_channels(&self) -> Result<Vec<ChannelInfo>, LightningError> {
        self.count();
        Ok(self.local.lock()?.channels.clone())
    }

    fn create_invoice(&self, params: InvoiceParams) -> Result<Bolt11Invoice, LightningError> {
        self.count();
        let id = self.next_id();
        let mut preimage_bytes = [0u8; 32];
        preimage_bytes[..8].copy_from_slice(&id.to_be_bytes());
        let preimage = Preimage(preimage_bytes);
        let payment_hash = preimage.payment_hash();
        let invoice = self.build_bolt11(
            payment_hash,
            params.amount_msat,
            params.description,
            params.expiry_secs,
            params.min_final_cltv_expiry_delta,
        );
        self.ledger.lock()?.invoices.insert(
            payment_hash,
            MockInvoice {
                invoice: invoice.clone(),
                amount_msat: params.amount_msat,
                preimage: Some(preimage),
                is_hold: false,
                status: InvoiceStatus::Open,
                owner: self.node_index,
                payer: None,
                payer_record_lost: false,
            },
        );
        Ok(Bolt11Invoice {
            invoice,
            payment_hash,
        })
    }

    fn pay_invoice(
        &self,
        invoice: &str,
        amount_msat: Option<u64>,
        max_total_cltv_expiry_delta: Option<u32>,
    ) -> Result<PaymentId, LightningError> {
        self.count();
        // No routing to constrain in-memory; recorded so tests can assert
        // that swap code bounds its routes.
        *self.last_pay_cltv_bound.lock()? = max_total_cltv_expiry_delta;
        let mut ledger = self.ledger.lock()?;
        let (payment_hash, entry) = ledger
            .invoices
            .iter_mut()
            .find(|(_, inv)| inv.invoice == invoice)
            .map(|(hash, inv)| (*hash, inv))
            .ok_or_else(|| LightningError::InvalidInvoice(invoice.to_string()))?;
        if entry.status != InvoiceStatus::Open {
            return Err(LightningError::InvalidInvoice(format!(
                "invoice not payable: {invoice}"
            )));
        }
        // A real node refuses an expired invoice; accepting one here would
        // let caller code that never checks the expiry pass against the mock
        // and fail against a sidecar. The same reasoning as the
        // fixed-amount check below.
        if invoice
            .parse::<lightning_invoice::Bolt11Invoice>()
            .map(|parsed| parsed.would_expire(crate::lightning::invoice::unix_now()))
            .unwrap_or(false)
        {
            return Err(LightningError::InvalidInvoice(format!(
                "invoice has expired: {invoice}"
            )));
        }
        let amount_msat = match (entry.amount_msat, amount_msat) {
            // The trait requires `amount_msat` to be None for a fixed-amount
            // invoice; accepting one anyway would let broken caller code
            // pass mock-backed tests and fail against a real node.
            (Some(_), Some(_)) => {
                return Err(LightningError::InvalidInvoice(
                    "amount must not be supplied for a fixed-amount invoice".to_string(),
                ))
            }
            (Some(fixed), None) => fixed,
            (None, Some(amount)) => amount,
            (None, None) => {
                return Err(LightningError::InvalidInvoice(
                    "amount required for variable-amount invoice".to_string(),
                ))
            }
        };
        entry.payer = Some(self.node_index);
        let owner = entry.owner;
        if entry.is_hold {
            // The payment parks at the invoice owner's node until it is
            // claimed or failed by that side.
            entry.status = InvoiceStatus::Held { amount_msat };
            ledger.push(
                owner,
                LnEvent::PaymentClaimable {
                    payment_id: PaymentId(payment_hash.to_string()),
                    payment_hash: Some(payment_hash),
                    amount_msat: Some(amount_msat),
                    claim_deadline: *self.claim_deadline.lock()?,
                },
            );
        } else {
            entry.status = InvoiceStatus::Settled;
            let preimage = entry.preimage;
            ledger.push(
                self.node_index,
                LnEvent::PaymentSuccessful {
                    payment_id: PaymentId(payment_hash.to_string()),
                    payment_hash: Some(payment_hash),
                    preimage,
                    fee_paid_msat: Some(0),
                },
            );
            ledger.push(
                owner,
                LnEvent::PaymentReceived {
                    payment_id: PaymentId(payment_hash.to_string()),
                    payment_hash: Some(payment_hash),
                    amount_msat: Some(amount_msat),
                },
            );
        }
        Ok(PaymentId(payment_hash.to_string()))
    }

    fn create_hold_invoice(
        &self,
        payment_hash: sha256::Hash,
        params: InvoiceParams,
    ) -> Result<Bolt11Invoice, LightningError> {
        self.count();
        *self.last_hold_cltv_delta.lock()? = params.min_final_cltv_expiry_delta;
        let invoice = self.build_bolt11(
            payment_hash,
            params.amount_msat,
            params.description,
            params.expiry_secs,
            params.min_final_cltv_expiry_delta,
        );
        let mut ledger = self.ledger.lock()?;
        if ledger.invoices.contains_key(&payment_hash) {
            return Err(LightningError::General(format!(
                "invoice already exists for hash: {payment_hash}"
            )));
        }
        ledger.invoices.insert(
            payment_hash,
            MockInvoice {
                invoice: invoice.clone(),
                amount_msat: params.amount_msat,
                preimage: None,
                is_hold: true,
                status: InvoiceStatus::Open,
                owner: self.node_index,
                payer: None,
                payer_record_lost: false,
            },
        );
        Ok(Bolt11Invoice {
            invoice,
            payment_hash,
        })
    }

    fn claim_held_payment(&self, preimage: &Preimage) -> Result<(), LightningError> {
        self.count();
        let mut ledger = self.ledger.lock()?;
        let payment_hash = preimage.payment_hash();
        let (amount_msat, owner, payer) = match ledger.invoices.get_mut(&payment_hash) {
            Some(invoice) if invoice.is_hold => match invoice.status {
                InvoiceStatus::Held { amount_msat } => {
                    invoice.status = InvoiceStatus::Settled;
                    invoice.preimage = Some(*preimage);
                    (amount_msat, invoice.owner, invoice.payer)
                }
                _ => return Err(LightningError::PaymentNotFound),
            },
            _ => return Err(LightningError::PaymentNotFound),
        };
        // The claim releases the preimage to the payer via
        // `PaymentSuccessful` and settles the owner via `PaymentReceived`.
        // A standalone node (or a simulated arrival with no payer) plays
        // both ends and sees both events on its own queue.
        ledger.push(
            payer.unwrap_or(owner),
            LnEvent::PaymentSuccessful {
                payment_id: PaymentId(payment_hash.to_string()),
                payment_hash: Some(payment_hash),
                preimage: Some(*preimage),
                fee_paid_msat: Some(0),
            },
        );
        ledger.push(
            owner,
            LnEvent::PaymentReceived {
                payment_id: PaymentId(payment_hash.to_string()),
                payment_hash: Some(payment_hash),
                amount_msat: Some(amount_msat),
            },
        );
        Ok(())
    }

    fn fail_held_payment(&self, payment_hash: sha256::Hash) -> Result<(), LightningError> {
        self.count();
        let mut ledger = self.ledger.lock()?;
        let payer = match ledger.invoices.get_mut(&payment_hash) {
            Some(invoice) if invoice.is_hold => match invoice.status {
                InvoiceStatus::Open | InvoiceStatus::Held { .. } => {
                    invoice.status = InvoiceStatus::Cancelled;
                    invoice.payer
                }
                _ => return Err(LightningError::PaymentNotFound),
            },
            _ => return Err(LightningError::PaymentNotFound),
        };
        if let Some(payer) = payer {
            ledger.push(
                payer,
                LnEvent::PaymentFailed {
                    payment_id: PaymentId(payment_hash.to_string()),
                    payment_hash: Some(payment_hash),
                },
            );
        }
        Ok(())
    }

    fn payment_outcome(
        &self,
        payment_hash: sha256::Hash,
    ) -> Result<PaymentOutcome, LightningError> {
        self.count();
        let ledger = self.ledger.lock()?;
        // Only an invoice this node paid is its payment. An HTLC that reached
        // one of its own invoices from elsewhere is not.
        let Some(invoice) = ledger
            .invoices
            .get(&payment_hash)
            .filter(|invoice| invoice.payer == Some(self.node_index))
            .filter(|invoice| !invoice.payer_record_lost)
        else {
            return Ok(PaymentOutcome::NotFound);
        };
        Ok(match (invoice.status, invoice.preimage) {
            (InvoiceStatus::Settled, Some(preimage)) => PaymentOutcome::Settled(preimage),
            (InvoiceStatus::Settled, None) | (InvoiceStatus::Held { .. }, _) => {
                PaymentOutcome::Pending
            }
            // The payee failed it back.
            (InvoiceStatus::Cancelled, _) => PaymentOutcome::Failed,
            // Paying an invoice moves it out of Open for good.
            (InvoiceStatus::Open, _) => PaymentOutcome::NotFound,
        })
    }

    fn has_payment_record(&self, payment_hash: sha256::Hash) -> Result<bool, LightningError> {
        self.count();
        self.payment_record_lookups.fetch_add(1, Ordering::SeqCst);
        if self.fail_payment_record_lookups.load(Ordering::SeqCst) {
            return Err(LightningError::Api {
                code: "InternalServerError".to_string(),
                message: "mock: payment record lookup failed".to_string(),
            });
        }
        // This node created the invoice, or paid it and still has the record.
        Ok(self
            .ledger
            .lock()?
            .invoices
            .get(&payment_hash)
            .is_some_and(|invoice| {
                invoice.owner == self.node_index
                    || (invoice.payer == Some(self.node_index) && !invoice.payer_record_lost)
            }))
    }

    fn poll_event(&self) -> Result<Option<LnEvent>, LightningError> {
        self.count();
        Ok(self.ledger.lock()?.queues[self.node_index].pop_front())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn peer_pubkey() -> PublicKey {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x17; 32]).unwrap();
        PublicKey::from_secret_key(&secp, &sk)
    }

    fn open_request(amount_sat: u64) -> OpenChannelRequest {
        OpenChannelRequest {
            node_pubkey: peer_pubkey(),
            address: "127.0.0.1:9735".to_string(),
            channel_amount: Amount::from_sat(amount_sat),
            push_to_counterparty_msat: None,
            announce_channel: false,
        }
    }

    #[test]
    fn hold_invoice_happy_path() {
        let mock = MockLightningBackend::new();
        let preimage = Preimage([7u8; 32]);
        let payment_hash = preimage.payment_hash();

        let invoice = mock
            .create_hold_invoice(payment_hash, InvoiceParams::default())
            .unwrap();
        assert_eq!(invoice.payment_hash, payment_hash);

        mock.simulate_htlc_arrival(payment_hash, 50_000);
        match mock.poll_event().unwrap() {
            Some(LnEvent::PaymentClaimable {
                payment_hash: hash,
                amount_msat,
                ..
            }) => {
                assert_eq!(hash, Some(payment_hash));
                assert_eq!(amount_msat, Some(50_000));
            }
            other => panic!("expected PaymentClaimable, got {:?}", other),
        }

        mock.claim_held_payment(&preimage).unwrap();
        // The claim settles both ends: payer-side PaymentSuccessful (carrying
        // the revealed preimage) first, then payee-side PaymentReceived.
        match mock.poll_event().unwrap() {
            Some(LnEvent::PaymentSuccessful {
                payment_hash: hash,
                preimage: released,
                ..
            }) => {
                assert_eq!(hash, Some(payment_hash));
                assert_eq!(released, Some(preimage));
            }
            other => panic!("expected PaymentSuccessful, got {:?}", other),
        }
        match mock.poll_event().unwrap() {
            Some(LnEvent::PaymentReceived {
                payment_hash: hash,
                amount_msat,
                ..
            }) => {
                assert_eq!(hash, Some(payment_hash));
                assert_eq!(amount_msat, Some(50_000));
            }
            other => panic!("expected PaymentReceived, got {:?}", other),
        }

        // Claiming twice fails: the payment is already settled.
        assert!(matches!(
            mock.claim_held_payment(&preimage),
            Err(LightningError::PaymentNotFound)
        ));
    }

    /// The paired mode routes each side's events to its own node: the payer
    /// sees `PaymentSuccessful`/`PaymentFailed`, the invoice owner sees
    /// `PaymentClaimable`/`PaymentReceived`, and neither steals the other's.
    #[test]
    fn paired_nodes_route_events_to_their_own_queues() {
        let (owner, payer) = MockLightningBackend::new_pair();
        let preimage = Preimage([7u8; 32]);
        let payment_hash = preimage.payment_hash();

        let invoice = owner
            .create_hold_invoice(payment_hash, InvoiceParams::default())
            .unwrap();
        payer
            .pay_invoice(&invoice.invoice, Some(50_000), Some(200))
            .unwrap();

        // The held payment parks at the owner; the payer sees nothing yet.
        assert!(payer.poll_event().unwrap().is_none());
        assert!(matches!(
            owner.poll_event().unwrap(),
            Some(LnEvent::PaymentClaimable { .. })
        ));

        owner.claim_held_payment(&preimage).unwrap();
        // Settlement: preimage goes to the payer, receipt to the owner.
        match payer.poll_event().unwrap() {
            Some(LnEvent::PaymentSuccessful {
                preimage: released, ..
            }) => assert_eq!(released, Some(preimage)),
            other => panic!("expected PaymentSuccessful, got {:?}", other),
        }
        assert!(matches!(
            owner.poll_event().unwrap(),
            Some(LnEvent::PaymentReceived { .. })
        ));
        assert!(payer.poll_event().unwrap().is_none());
        assert!(owner.poll_event().unwrap().is_none());
    }

    /// Failing a held payment notifies the payer.
    #[test]
    fn paired_fail_held_payment_notifies_payer() {
        let (owner, payer) = MockLightningBackend::new_pair();
        let preimage = Preimage([9u8; 32]);
        let payment_hash = preimage.payment_hash();
        let invoice = owner
            .create_hold_invoice(payment_hash, InvoiceParams::default())
            .unwrap();
        payer
            .pay_invoice(&invoice.invoice, Some(1_000), Some(200))
            .unwrap();
        let _ = owner.poll_event().unwrap();

        owner.fail_held_payment(payment_hash).unwrap();
        assert!(matches!(
            payer.poll_event().unwrap(),
            Some(LnEvent::PaymentFailed { .. })
        ));
    }

    /// A node reports the outcome of the payments it made, and nothing for a
    /// hash it never paid, even one whose invoice it holds an HTLC for.
    #[test]
    fn payment_outcome_reports_only_the_nodes_own_payments() {
        let (owner, payer) = MockLightningBackend::new_pair();
        let preimages = [Preimage([0x11; 32]), Preimage([0x12; 32])];
        let invoices: Vec<String> = preimages
            .iter()
            .map(|preimage| {
                owner
                    .create_hold_invoice(preimage.payment_hash(), InvoiceParams::default())
                    .unwrap()
                    .invoice
            })
            .collect();
        let outcome = |node: &MockLightningBackend, preimage: &Preimage| {
            node.payment_outcome(preimage.payment_hash()).unwrap()
        };

        // Unknown, and created but unpaid.
        let unknown = Preimage([0x13; 32]);
        assert_eq!(outcome(&payer, &unknown), PaymentOutcome::NotFound);
        assert_eq!(outcome(&payer, &preimages[0]), PaymentOutcome::NotFound);

        for invoice in &invoices {
            payer.pay_invoice(invoice, Some(1_000), Some(200)).unwrap();
        }
        assert_eq!(outcome(&payer, &preimages[0]), PaymentOutcome::Pending);
        // The owner holds the HTLC, but the payment is not its own.
        assert_eq!(outcome(&owner, &preimages[0]), PaymentOutcome::NotFound);

        owner.claim_held_payment(&preimages[0]).unwrap();
        owner
            .fail_held_payment(preimages[1].payment_hash())
            .unwrap();
        assert_eq!(
            outcome(&payer, &preimages[0]),
            PaymentOutcome::Settled(preimages[0])
        );
        assert_eq!(outcome(&payer, &preimages[1]), PaymentOutcome::Failed);
        assert_eq!(outcome(&owner, &preimages[0]), PaymentOutcome::NotFound);
        assert_eq!(outcome(&owner, &preimages[1]), PaymentOutcome::NotFound);

        // An HTLC simulated into a standalone node's own invoice is not a
        // payment of that node.
        let standalone = MockLightningBackend::new();
        let held = Preimage([0x14; 32]);
        standalone
            .create_hold_invoice(held.payment_hash(), InvoiceParams::default())
            .unwrap();
        standalone.simulate_htlc_arrival(held.payment_hash(), 1_000);
        assert_eq!(outcome(&standalone, &held), PaymentOutcome::NotFound);
    }

    /// A node has a record of an invoice it created, from the start, and of
    /// a payment it made until it loses that record.
    #[test]
    fn payment_record_covers_both_directions_of_the_node_only() {
        let (owner, payer) = MockLightningBackend::new_pair();
        let preimage = Preimage([0x31; 32]);
        let hash = preimage.payment_hash();
        let has = |node: &MockLightningBackend| node.has_payment_record(hash).unwrap();

        assert!(!has(&owner) && !has(&payer));
        let invoice = owner
            .create_hold_invoice(hash, InvoiceParams::default())
            .unwrap();
        assert!(has(&owner), "the owner has no record of its own invoice");
        assert!(!has(&payer));

        payer
            .pay_invoice(&invoice.invoice, Some(1_000), Some(200))
            .unwrap();
        owner.claim_held_payment(&preimage).unwrap();
        assert!(has(&owner) && has(&payer));

        payer.lose_payment_record(hash);
        assert!(!has(&payer));
        assert!(has(&owner));
    }

    /// A payment whose record the payer lost reads as `NotFound` for good,
    /// but it still settles, and the payer still hears of it.
    #[test]
    fn lost_payment_record_still_settles() {
        let (owner, payer) = MockLightningBackend::new_pair();
        let preimage = Preimage([0x21; 32]);
        let invoice = owner
            .create_hold_invoice(preimage.payment_hash(), InvoiceParams::default())
            .unwrap();
        payer
            .pay_invoice(&invoice.invoice, Some(1_000), Some(200))
            .unwrap();
        payer.lose_payment_record(preimage.payment_hash());
        assert_eq!(
            payer.payment_outcome(preimage.payment_hash()).unwrap(),
            PaymentOutcome::NotFound
        );

        owner.claim_held_payment(&preimage).unwrap();
        assert_eq!(
            payer.payment_outcome(preimage.payment_hash()).unwrap(),
            PaymentOutcome::NotFound
        );
        match payer.poll_event().unwrap() {
            Some(LnEvent::PaymentSuccessful {
                preimage: released, ..
            }) => assert_eq!(released, Some(preimage)),
            other => panic!("expected PaymentSuccessful, got {:?}", other),
        }
    }

    #[test]
    fn claim_with_wrong_or_unregistered_preimage_fails() {
        let mock = MockLightningBackend::new();
        let preimage = Preimage([7u8; 32]);
        let payment_hash = preimage.payment_hash();
        mock.create_hold_invoice(payment_hash, InvoiceParams::default())
            .unwrap();
        mock.simulate_htlc_arrival(payment_hash, 1_000);

        // Wrong preimage hashes to an unregistered payment hash.
        let wrong = Preimage([8u8; 32]);
        assert!(matches!(
            mock.claim_held_payment(&wrong),
            Err(LightningError::PaymentNotFound)
        ));

        // Fully unregistered hash cannot be failed either.
        assert!(matches!(
            mock.fail_held_payment(Preimage([9u8; 32]).payment_hash()),
            Err(LightningError::PaymentNotFound)
        ));
    }

    #[test]
    fn fail_held_payment_cancels_and_blocks_claim() {
        let mock = MockLightningBackend::new();
        let preimage = Preimage([7u8; 32]);
        let payment_hash = preimage.payment_hash();
        mock.create_hold_invoice(payment_hash, InvoiceParams::default())
            .unwrap();
        mock.simulate_htlc_arrival(payment_hash, 1_000);
        let _ = mock.poll_event().unwrap();

        mock.fail_held_payment(payment_hash).unwrap();
        assert!(matches!(
            mock.claim_held_payment(&preimage),
            Err(LightningError::PaymentNotFound)
        ));
    }

    #[test]
    fn regular_invoice_round_trip() {
        let mock = MockLightningBackend::new();
        let invoice = mock
            .create_invoice(InvoiceParams {
                amount_msat: Some(25_000),
                ..Default::default()
            })
            .unwrap();

        let payment_id = mock.pay_invoice(&invoice.invoice, None, Some(200)).unwrap();
        assert_eq!(payment_id.0, invoice.payment_hash.to_string());

        match mock.poll_event().unwrap() {
            Some(LnEvent::PaymentSuccessful {
                payment_hash,
                preimage,
                ..
            }) => {
                assert_eq!(payment_hash, Some(invoice.payment_hash));
                assert_eq!(
                    preimage.unwrap().payment_hash(),
                    invoice.payment_hash,
                    "released preimage must commit to the invoice hash"
                );
            }
            other => panic!("expected PaymentSuccessful, got {:?}", other),
        }
        assert!(matches!(
            mock.poll_event().unwrap(),
            Some(LnEvent::PaymentReceived { .. })
        ));

        // Unknown invoice strings are rejected.
        assert!(matches!(
            mock.pay_invoice("lnbcrt-unknown", None, None),
            Err(LightningError::InvalidInvoice(_))
        ));
    }

    #[test]
    fn channel_lifecycle() {
        let mock = MockLightningBackend::new();
        mock.set_onchain_balance(Amount::from_sat(1_000_000));

        let channel_id = mock.open_channel(open_request(400_000)).unwrap();
        let channels = mock.list_channels().unwrap();
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].state, ChannelState::Pending);
        assert_eq!(
            mock.balances().unwrap().total_onchain,
            Amount::from_sat(600_000)
        );

        mock.simulate_channel_ready(&channel_id);
        assert_eq!(mock.list_channels().unwrap()[0].state, ChannelState::Ready);
        assert!(matches!(
            mock.poll_event().unwrap(),
            Some(LnEvent::ChannelStateChanged {
                state: ChannelState::Ready,
                ..
            })
        ));

        mock.close_channel(&channel_id, &peer_pubkey(), false)
            .unwrap();
        assert_eq!(mock.list_channels().unwrap()[0].state, ChannelState::Closed);
        assert!(matches!(
            mock.poll_event().unwrap(),
            Some(LnEvent::ChannelStateChanged {
                state: ChannelState::Closed,
                ..
            })
        ));
        // Channel balance returns on-chain after close.
        assert_eq!(
            mock.balances().unwrap().total_onchain,
            Amount::from_sat(1_000_000)
        );

        // Closing again fails.
        assert!(mock
            .close_channel(&channel_id, &peer_pubkey(), false)
            .is_err());
    }

    #[test]
    fn insufficient_funds() {
        let mock = MockLightningBackend::new();
        mock.set_onchain_balance(Amount::from_sat(1_000));

        assert!(matches!(
            mock.open_channel(open_request(2_000)),
            Err(LightningError::InsufficientFunds)
        ));

        let address = mock.new_onchain_address().unwrap();
        assert!(matches!(
            mock.send_onchain(&address, Some(Amount::from_sat(2_000)), None),
            Err(LightningError::InsufficientFunds)
        ));

        // Send-all always succeeds and drains the balance.
        mock.send_onchain(&address, None, None).unwrap();
        assert_eq!(mock.balances().unwrap().total_onchain, Amount::ZERO);
    }

    #[test]
    fn poll_event_is_fifo_and_drains() {
        let mock = MockLightningBackend::new();
        mock.set_onchain_balance(Amount::from_sat(1_000_000));
        let a = mock.open_channel(open_request(100_000)).unwrap();
        let b = mock.open_channel(open_request(100_000)).unwrap();
        mock.simulate_channel_ready(&a);
        mock.simulate_channel_ready(&b);

        match mock.poll_event().unwrap() {
            Some(LnEvent::ChannelStateChanged { channel_id, .. }) => assert_eq!(channel_id, a),
            other => panic!("expected ChannelStateChanged, got {:?}", other),
        }
        match mock.poll_event().unwrap() {
            Some(LnEvent::ChannelStateChanged { channel_id, .. }) => assert_eq!(channel_id, b),
            other => panic!("expected ChannelStateChanged, got {:?}", other),
        }
        assert!(mock.poll_event().unwrap().is_none());
    }

    #[test]
    fn shared_across_threads_as_trait_object() {
        let backend: Arc<dyn LightningBackend> = Arc::new(MockLightningBackend::new());
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let backend = Arc::clone(&backend);
                std::thread::spawn(move || {
                    backend.node_info().unwrap();
                    backend.create_invoice(InvoiceParams::default()).unwrap()
                })
            })
            .collect();
        let mut hashes: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().unwrap().payment_hash)
            .collect();
        hashes.sort();
        hashes.dedup();
        assert_eq!(hashes.len(), 4, "invoices must be unique across threads");
    }

    #[test]
    fn preimage_payment_hash_is_sha256() {
        let preimage = Preimage([3u8; 32]);
        assert_eq!(
            preimage.payment_hash(),
            sha256::Hash::hash(&[3u8; 32]),
            "payment hash must be single SHA256 of the preimage"
        );
        assert_eq!(preimage.to_hex(), "03".repeat(32));
    }
}
