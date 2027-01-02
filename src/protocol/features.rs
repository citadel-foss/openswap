//! Feature names: what peers offer and require, and what stored records need.
//!
//! Rules every later release must keep:
//! - Names are append-only. A name, its meaning, its reader and its recovery are
//!   never removed, and a supported name stays in `Hello` for reconnect checks.
//! - `x-v(N+1)` keeps every guarantee of `x-vN`; anything else is a new family.
//!   Requiring `x-vN` means "family `x` at version N or higher".
//! - An incompatible encryption or KDF change adds a format name and keeps the old reader.

use crate::utill::parse_list;
use std::io;

/// One entry of the feature registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Feature {
    /// Wire and disk name, `[a-z0-9-]`.
    pub name: &'static str,
    /// Protocol flows this feature applies to. Nothing else in the code says which.
    pub flows: &'static [&'static str],
    /// A Lightning flow: known only to builds with the `lightning-core` cargo
    /// feature (which `lightning` includes). Knowing a flow lets a taker pin
    /// it and open records of it; a maker also needs the full `lightning`
    /// feature, and a working node, to serve one, and only advertises a
    /// Lightning offer when it can.
    pub lightning: bool,
}

/// Protocol features this build recognizes. Transport names are in
/// [`TRANSPORTS`] and disk format names in `crate::security::FORMAT_NAMES`;
/// [`supported`] includes both.
pub const KNOWN: &[Feature] = &[
    Feature {
        name: "legacy",
        flows: &["legacy"],
        lightning: false,
    },
    Feature {
        name: "taproot",
        flows: &["taproot"],
        lightning: false,
    },
    Feature {
        name: "ln-swap-in",
        flows: &["ln-swap-in"],
        lightning: true,
    },
    Feature {
        name: "ln-swap-out",
        flows: &["ln-swap-out"],
        lightning: true,
    },
    Feature {
        name: TAPROOT_SIZED_HASHLOCK,
        flows: &["taproot"],
        lightning: false,
    },
    Feature {
        name: LEGACY_HANDOVER_PREIMAGE,
        flows: &["legacy"],
        lightning: false,
    },
];

/// The peer serves BIP324 connections. A transport, not a flow: it is never
/// pinned, and a taker that has seen it never talks plaintext to that maker.
pub const BIP324: &str = "bip324-v1";

/// Transport names this build serves, listed in `Hello` beside [`KNOWN`].
pub const TRANSPORTS: &[&str] = &[BIP324];

/// Taproot hashlock leaves check the preimage size.
///
/// Earlier builds use a leaf any preimage hashing to the hash opens, which
/// lets a taker claim a maker's outgoing coin with a preimage the maker
/// cannot store or claim with. A maker can't accept that leaf safely, and a
/// peer without this name offers or expects only that leaf.
///
/// A stored swapcoin on the sized leaf requires it too: an older build reads
/// the hash at the unsized leaf's offset, so it would miss the preimage a
/// downstream claim reveals and let the sender refund the incoming coin.
pub const TAPROOT_SIZED_HASHLOCK: &str = "taproot-sized-hashlock";

/// The Legacy taker sends the preimage with its private keys, and the maker
/// refuses a handover without it.
///
/// A maker without the preimage cannot claim an incoming contract that is
/// broadcast before its sweep. A peer without this name neither sends nor
/// saves the preimage, so it is refused before funding.
pub const LEGACY_HANDOVER_PREIMAGE: &str = "legacy-handover-preimage";

/// Requirements every swap of their flow has, on top of any configured.
pub const BUILT_IN_REQUIRES: &[&str] = &[TAPROOT_SIZED_HASHLOCK, LEGACY_HANDOVER_PREIMAGE];

/// Required by a stored swap-out record that holds an authorization secret.
///
/// Older builds read such a record but ignore the secret and the fields
/// beside it, then drop them on their next save: the maker loses the only
/// copy of the secret its funded script commits to, the taker its claim. A
/// name they do not know makes them refuse the wallet instead.
pub const LN_SWAP_OUT_AUTH: &str = "ln-swap-out-auth";

/// Required by a stored taker swap-out record that holds a broadcast claim.
///
/// The claim's broadcast made the preimage public. An older build reads the
/// record but drops the claim on its next save; once upgraded again, the
/// taker would no longer know the preimage is out, and could withhold the
/// claim near the refund while the maker holds both the preimage and the
/// refund. A name the older build does not know makes it refuse the wallet
/// until the claim confirms and the record goes.
pub const LN_SWAP_OUT_CLAIM: &str = "ln-swap-out-claim";

/// Names only stored records require. They mark a record layout an older
/// build would misread, never a protocol flow, so they stay out of [`KNOWN`]
/// and its pin negotiation; the same append-only rules apply.
pub const RECORD_ONLY: &[Feature] = &[
    Feature {
        name: LN_SWAP_OUT_AUTH,
        flows: &[],
        lightning: true,
    },
    Feature {
        name: LN_SWAP_OUT_CLAIM,
        flows: &[],
        lightning: true,
    },
];

/// Names this build can serve.
pub fn supported() -> Vec<&'static str> {
    KNOWN
        .iter()
        .chain(RECORD_ONLY)
        .filter(|f| cfg!(feature = "lightning-core") || !f.lightning)
        .map(|f| f.name)
        .chain(TRANSPORTS.iter().copied())
        .chain(crate::security::FORMAT_NAMES.iter().copied())
        .collect()
}

/// Names from a peer's Hello that this build keeps, in registry order:
/// [`KNOWN`] features, then [`TRANSPORTS`].
pub fn recognized() -> impl Iterator<Item = &'static str> {
    KNOWN
        .iter()
        .map(|f| f.name)
        .chain(TRANSPORTS.iter().copied())
}

/// Most names a peer's feature list may hold.
pub const MAX_FEATURES: usize = 128;
/// Longest feature name a peer may send.
pub const MAX_FEATURE_NAME_LEN: usize = 64;

/// Refuses a list with too many names or an overlong one.
pub fn check_bounds(names: &[String]) -> Result<(), String> {
    if names.len() > MAX_FEATURES {
        return Err(format!("more than {MAX_FEATURES} feature names"));
    }
    if names.iter().any(|n| n.len() > MAX_FEATURE_NAME_LEN) {
        return Err(format!(
            "a feature name is longer than {MAX_FEATURE_NAME_LEN} bytes"
        ));
    }
    Ok(())
}

/// Splits `x-vN` into family `x` and version N. A name without a canonical
/// `-vN` suffix (no leading zero) is its own family at version 0.
pub fn family_and_version(name: &str) -> (&str, u32) {
    name.rsplit_once("-v")
        .filter(|(_, n)| !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|(family, n)| Some((family, n.parse().ok()?)))
        .unwrap_or((name, 0))
}

/// Whether `name` is a well-formed feature name.
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Returns the required names that no offered name meets. An offered name meets
/// a required one when it is in the same family at the same or a higher version.
pub fn check_requires<R: AsRef<str>>(
    required: impl IntoIterator<Item = R>,
    offered: &[impl AsRef<str>],
) -> Result<(), Vec<String>> {
    let missing: Vec<String> = required
        .into_iter()
        .filter(|r| {
            let (family, version) = family_and_version(r.as_ref());
            !offered.iter().any(|o| {
                let (o_family, o_version) = family_and_version(o.as_ref());
                o_family == family && o_version >= version
            })
        })
        .map(|r| r.as_ref().to_string())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}

/// Picks a swap's pins for `flow`: per family that changes the flow, the highest
/// version both sides list. Pins are exact names, unlike requirements.
pub fn choose_pins(flow: &str, theirs: &[String]) -> Vec<String> {
    let ours = supported();
    let mut pins: Vec<&str> = Vec::new();
    for feature in KNOWN.iter().filter(|f| {
        f.flows.contains(&flow) && ours.contains(&f.name) && theirs.iter().any(|t| t == f.name)
    }) {
        let (family, version) = family_and_version(feature.name);
        match pins
            .iter_mut()
            .find(|pin| family_and_version(pin).0 == family)
        {
            Some(pin) if family_and_version(pin).1 < version => *pin = feature.name,
            Some(_) => {}
            None => pins.push(feature.name),
        }
    }
    pins.into_iter().map(String::from).collect()
}

/// Whether `name` is in the family of a transport in [`TRANSPORTS`].
fn is_transport(name: &str) -> bool {
    let family = family_and_version(name).0;
    TRANSPORTS.iter().any(|t| family_and_version(t).0 == family)
}

/// Whether a requirement constrains `flow`. A family this build doesn't know
/// always does, so an unknown requirement refuses the swap instead of passing it.
/// A transport never does: the session meets it, see [`unmet_by_session`].
fn applies_to(required: &str, flow: &str) -> bool {
    if is_transport(required) {
        return false;
    }
    let family = family_and_version(required).0;
    let mut known = KNOWN
        .iter()
        .filter(|f| family_and_version(f.name).0 == family)
        .peekable();
    known.peek().is_none() || known.any(|f| f.flows.contains(&flow))
}

/// The requirements the Hello can already judge: families this build doesn't
/// know apply to every flow. Known families wait for the swap's pins, and
/// transports are met by the session, see [`unmet_by_session`].
pub fn unmet_at_hello(required: &[String], offered: &[String]) -> Result<(), Vec<String>> {
    check_requires(
        required.iter().filter(|r| {
            let family = family_and_version(r).0;
            !is_transport(r) && !KNOWN.iter().any(|f| family_and_version(f.name).0 == family)
        }),
        offered,
    )
}

/// The transport requirements a session leaves unmet. An encrypted session
/// meets every name in [`TRANSPORTS`]; a plaintext one meets none, whatever
/// the peer lists.
pub fn unmet_by_session(required: &[String], encrypted: bool) -> Result<(), Vec<String>> {
    let served: &[&str] = if encrypted { TRANSPORTS } else { &[] };
    check_requires(required.iter().filter(|r| is_transport(r)), served)
}

/// The requirements a swap on `flow` leaves unmet with these pins over this
/// session: [`unmet_for_flow`] and [`unmet_by_session`] together.
pub fn unmet_for_swap(
    required: &[String],
    pins: &[String],
    flow: &str,
    encrypted: bool,
) -> Result<(), Vec<String>> {
    let mut missing = unmet_for_flow(required, pins, flow)
        .err()
        .unwrap_or_default();
    missing.extend(
        unmet_by_session(required, encrypted)
            .err()
            .unwrap_or_default(),
    );
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}

/// The requirements a swap on `flow` leaves unmet with these pins, counting
/// [`BUILT_IN_REQUIRES`].
pub fn unmet_for_flow(required: &[String], pins: &[String], flow: &str) -> Result<(), Vec<String>> {
    check_requires(
        required
            .iter()
            .map(String::as_str)
            .chain(BUILT_IN_REQUIRES.iter().copied())
            .filter(|r| applies_to(r, flow)),
        pins,
    )
}

/// Checks a peer's pins for one swap and returns its flow. Every pin must be a
/// name we serve that changes that one flow, at most one per family, and our
/// requirements for the flow must be met.
pub fn check_pins(pins: &[String], required: &[String]) -> Result<&'static str, String> {
    check_bounds(pins)?;
    let ours = supported();
    let flows: Vec<&'static str> = ours
        .iter()
        .copied()
        .filter(|name| {
            pins.iter().any(|p| p == name) && KNOWN.iter().any(|f| f.flows.contains(name))
        })
        .collect();
    let [flow] = flows[..] else {
        return Err(format!("pins {pins:?} must name exactly one flow"));
    };
    if let Some(stray) = pins.iter().find(|p| {
        !KNOWN
            .iter()
            .any(|f| f.name == p.as_str() && ours.contains(&f.name) && f.flows.contains(&flow))
    }) {
        return Err(format!("pin {stray:?} is not served for {flow}"));
    }
    for (i, pin) in pins.iter().enumerate() {
        let family = family_and_version(pin).0;
        if pins[..i].iter().any(|p| family_and_version(p).0 == family) {
            return Err(format!("more than one pin in family {family:?}"));
        }
    }
    unmet_for_flow(required, pins, flow)
        .map_err(|missing| format!("pins leave required features unmet: {missing:?}"))?;
    Ok(flow)
}

/// Reads a `require_features` config value. A malformed list or name stops
/// startup; a name this build can't serve only warns, as requiring it is the user's choice.
pub(crate) fn parse_require_features(value: Option<&String>) -> io::Result<Vec<String>> {
    let names = parse_list(value)?;
    check_bounds(&names).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("require_features: {e}"))
    })?;
    if let Some(bad) = names.iter().find(|n| !is_valid_name(n)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("require_features: invalid feature name {bad:?}"),
        ));
    }
    if let Err(unknown) = check_requires(&names, &supported()) {
        log::warn!("require_features lists names this build does not support: {unknown:?}");
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compat_registry_keeps_names_flows_and_build_support() {
        for (name, flow, lightning) in [
            ("legacy", "legacy", false),
            ("taproot", "taproot", false),
            ("ln-swap-in", "ln-swap-in", true),
            ("ln-swap-out", "ln-swap-out", true),
        ] {
            let entries: Vec<_> = KNOWN.iter().filter(|f| f.name == name).collect();
            assert_eq!(entries.len(), 1, "{name}");
            assert!(entries[0].flows.contains(&flow), "{}", name);
            assert_eq!(entries[0].lightning, lightning, "{name}");
            assert_eq!(
                supported().contains(&name),
                !lightning || cfg!(feature = "lightning-core")
            );
        }
        for (i, feature) in KNOWN.iter().enumerate() {
            assert!(!feature.flows.is_empty());
            assert!(!KNOWN[..i].iter().any(|f| f.name == feature.name));
        }
    }

    #[test]
    fn transports_are_kept_but_never_change_a_flow() {
        for name in TRANSPORTS {
            assert!(is_valid_name(name));
            assert!(supported().contains(name));
            assert!(recognized().any(|n| n == *name));
            assert!(!KNOWN
                .iter()
                .any(|f| family_and_version(f.name).0 == family_and_version(name).0));
            for flow in ["legacy", "taproot", "ln-swap-in", "ln-swap-out"] {
                assert!(choose_pins(flow, &[name.to_string()]).is_empty());
            }
        }
        assert_eq!(family_and_version(BIP324), ("bip324", 1));
    }

    #[test]
    fn a_transport_requirement_is_met_by_the_session_not_by_pins() {
        let required = vec![BIP324.to_string(), "taproot".to_string()];
        let pins = names(&["taproot", TAPROOT_SIZED_HASHLOCK]);
        assert_eq!(unmet_for_flow(&required, &pins, "taproot"), Ok(()));
        assert_eq!(check_pins(&pins, &required), Ok("taproot"));
        assert_eq!(
            unmet_for_flow(&required, &[], "taproot"),
            Err(names(&["taproot", TAPROOT_SIZED_HASHLOCK]))
        );
        assert_eq!(
            unmet_for_flow(
                &[BIP324.to_string(), "future-v1".to_string()],
                &pins,
                "taproot"
            ),
            Err(vec!["future-v1".to_string()])
        );
        assert_eq!(unmet_at_hello(&required, &[]), Ok(()));
        assert_eq!(unmet_by_session(&required, true), Ok(()));
        assert_eq!(
            unmet_by_session(&required, false),
            Err(vec![BIP324.to_string()])
        );
        assert_eq!(
            unmet_by_session(&["bip324-v2".to_string()], true),
            Err(vec!["bip324-v2".to_string()])
        );
        assert_eq!(unmet_by_session(&["future-v1".to_string()], false), Ok(()));
        assert_eq!(
            unmet_at_hello(&["future-v1".to_string()], &[BIP324.to_string()]),
            Err(vec!["future-v1".to_string()])
        );
    }

    /// A taker that requires BIP324 swaps with a maker it reached over BIP324
    /// and refuses one it reached in plaintext, whatever the flow.
    #[test]
    fn a_taker_requiring_bip324_swaps_only_over_bip324() {
        let required = vec![BIP324.to_string()];
        for flow in ["legacy", "taproot", "ln-swap-in", "ln-swap-out"] {
            let pins = full_pins(flow);
            assert_eq!(unmet_for_swap(&required, &pins, flow, true), Ok(()));
            assert_eq!(
                unmet_for_swap(&required, &pins, flow, false),
                Err(vec![BIP324.to_string()])
            );
        }
        let required = vec![BIP324.to_string(), "taproot".to_string()];
        assert_eq!(
            unmet_for_swap(&required, &[], "taproot", false),
            Err(names(&["taproot", TAPROOT_SIZED_HASHLOCK, BIP324]))
        );
    }

    #[test]
    fn compat_requirement_versions_do_not_cross_families() {
        for (required, offered, met) in [
            ("x-v2", "x-v1", false),
            ("x-v2", "x-v2", true),
            ("x-v2", "x-v3", true),
            ("x-v2", "y-v3", false),
            ("x-v2", "x", false),
            ("x", "x-v1", true),
            ("x-v01", "x-v1", false),
            ("x-v01", "x-v01", true),
            ("x-v4294967295", "x-v4294967295", true),
            ("ln-swap-in", "ln-swap-out", false),
        ] {
            assert_eq!(
                check_requires([required], &[offered]).is_ok(),
                met,
                "{required}, {offered}"
            );
        }
        assert_eq!(
            check_requires(["future-v1"], &[] as &[&str]),
            Err(vec!["future-v1".to_string()])
        );
    }

    #[test]
    fn versions_split_only_on_a_canonical_suffix() {
        assert_eq!(family_and_version("taproot"), ("taproot", 0));
        assert_eq!(family_and_version("bip324-v1"), ("bip324", 1));
        assert_eq!(family_and_version("x-v12"), ("x", 12));
        for own_family in ["x-v", "x-v0", "x-v01", "x-v+1", "x-v1a", "x-v99999999999"] {
            assert_eq!(family_and_version(own_family), (own_family, 0));
        }
    }

    #[test]
    fn a_higher_version_meets_a_lower_requirement() {
        let offered = ["taproot", "x-v2"];
        assert_eq!(
            check_requires(["x-v1", "x-v2", "taproot"], &offered),
            Ok(())
        );
        assert_eq!(
            check_requires(["x-v3", "y-v1", "legacy"], &offered),
            Err(vec![
                "x-v3".to_string(),
                "y-v1".to_string(),
                "legacy".to_string()
            ])
        );
        assert_eq!(check_requires(["x"], &offered), Ok(()));
        assert_eq!(check_requires(Vec::<&str>::new(), &offered), Ok(()));
    }

    #[test]
    fn registry_names_are_valid_and_lightning_needs_the_cargo_feature() {
        assert!(KNOWN.iter().all(|f| is_valid_name(f.name)));
        assert!(!is_valid_name("") && !is_valid_name("Taproot") && !is_valid_name("a b"));
        assert_eq!(
            supported().contains(&"ln-swap-in"),
            cfg!(feature = "lightning-core")
        );
        assert!(supported().contains(&"taproot"));
    }

    #[test]
    fn feature_lists_are_bounded() {
        let names = |n: usize| vec!["a".to_string(); n];
        assert!(check_bounds(&names(MAX_FEATURES)).is_ok());
        assert!(check_bounds(&names(MAX_FEATURES + 1)).is_err());
        assert!(check_bounds(&["a".repeat(MAX_FEATURE_NAME_LEN + 1)]).is_err());
        assert!(check_pins(&names(MAX_FEATURES + 1), &[]).is_err());
    }

    #[test]
    fn hello_defers_known_families_to_pins() {
        let required = vec!["ln-swap-out".to_string(), "x-v1".to_string()];
        assert_eq!(
            unmet_at_hello(&required, &[]),
            Err(vec!["x-v1".to_string()])
        );
        assert_eq!(unmet_at_hello(&required, &["x-v1".to_string()]), Ok(()));
    }

    #[test]
    fn require_features_fails_closed_on_bad_names() {
        let read = |v: &str| parse_require_features(Some(&v.to_string()));
        assert_eq!(
            read(r#"["taproot", "future-v1"]"#).unwrap(),
            ["taproot", "future-v1"]
        );
        assert!(read(r#"["Taproot"]"#).is_err());
        assert!(read(r#"[""]"#).is_err());
        assert!(parse_require_features(None).unwrap().is_empty());
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| n.to_string()).collect()
    }

    /// Every pin a swap on `flow` needs, built-in requirements included.
    fn full_pins(flow: &str) -> Vec<String> {
        match flow {
            "taproot" => names(&[flow, TAPROOT_SIZED_HASHLOCK]),
            "legacy" => names(&[flow, LEGACY_HANDOVER_PREIMAGE]),
            _ => names(&[flow]),
        }
    }

    #[test]
    fn pins_take_only_mutual_names_for_the_flow() {
        let theirs = names(&["legacy", "taproot", TAPROOT_SIZED_HASHLOCK, "future-v9"]);
        assert_eq!(
            choose_pins("taproot", &theirs),
            ["taproot", TAPROOT_SIZED_HASHLOCK]
        );
        assert_eq!(choose_pins("legacy", &theirs), ["legacy"]);
        assert!(choose_pins("taproot", &names(&["legacy"])).is_empty());
    }

    #[test]
    fn pins_are_checked_for_one_served_flow() {
        let taproot = names(&["taproot", TAPROOT_SIZED_HASHLOCK]);
        assert_eq!(check_pins(&taproot, &[]), Ok("taproot"));
        for bad in [
            names(&[]),
            names(&[TAPROOT_SIZED_HASHLOCK]),
            names(&["legacy", TAPROOT_SIZED_HASHLOCK]),
            names(&["legacy", "taproot"]),
            names(&["taproot", "taproot"]),
            names(&["taproot", "future-v1"]),
        ] {
            assert!(check_pins(&bad, &[]).is_err(), "{:?}", bad);
        }
    }

    #[test]
    fn requirements_bind_only_their_own_flows_but_unknown_ones_bind_all() {
        let taproot = names(&["taproot", TAPROOT_SIZED_HASHLOCK]);
        // `legacy` changes only the legacy flow, so a taproot swap meets it.
        assert_eq!(
            unmet_for_flow(&names(&["legacy"]), &taproot, "taproot"),
            Ok(())
        );
        assert!(unmet_for_flow(&names(&["future-v1"]), &taproot, "taproot").is_err());
        assert!(check_pins(&taproot, &names(&["future-v1"])).is_err());
    }

    #[test]
    fn compat_pins_obey_flow_requirements_and_build_support() {
        let theirs = KNOWN.iter().map(|f| f.name.to_string()).collect::<Vec<_>>();
        for flow in ["legacy", "taproot", "ln-swap-in", "ln-swap-out"] {
            let pins = choose_pins(flow, &theirs);
            let served = supported().contains(&flow);
            let full = full_pins(flow);
            assert_eq!(pins, if served { full.clone() } else { vec![] });
            assert_eq!(check_pins(&full, &[]).is_ok(), served);
            assert!(check_pins(&names(&[flow, flow]), &[]).is_err());
            assert!(check_pins(&full, &names(&["future-v1"])).is_err());
            assert!(check_pins(&full, &names(&[&format!("{flow}-v1")])).is_err());
        }
        assert_eq!(
            unmet_for_flow(
                &names(&["ln-swap-in-v1"]),
                &names(&["taproot", TAPROOT_SIZED_HASHLOCK]),
                "taproot"
            ),
            Ok(())
        );
    }

    #[test]
    fn taproot_swaps_need_the_sized_hashlock_whatever_is_configured() {
        // A peer from before the size check pins only `taproot`; its leaf lets
        // a taker hide the preimage, so neither side may swap with it.
        let old_peer = names(&["legacy", "taproot"]);
        let pins = choose_pins("taproot", &old_peer);
        assert_eq!(pins, ["taproot"]);
        assert_eq!(
            unmet_for_flow(&[], &pins, "taproot"),
            Err(names(&[TAPROOT_SIZED_HASHLOCK]))
        );
        assert!(check_pins(&pins, &[]).is_err());
    }

    #[test]
    fn legacy_swaps_need_the_handover_preimage_in_both_directions() {
        let old_peer = names(&["legacy", "taproot", TAPROOT_SIZED_HASHLOCK]);
        // Our taker refuses an old maker, whose Hello lacks the name.
        let pins = choose_pins("legacy", &old_peer);
        assert_eq!(
            unmet_for_flow(&[], &pins, "legacy"),
            Err(names(&[LEGACY_HANDOVER_PREIMAGE]))
        );
        // Our maker refuses the pins an old taker sends.
        assert!(check_pins(&names(&["legacy"]), &[]).is_err());
        assert_eq!(check_pins(&full_pins("legacy"), &[]), Ok("legacy"));
        // Taproot with the same peer is untouched.
        assert_eq!(
            check_pins(&choose_pins("taproot", &old_peer), &[]),
            Ok("taproot")
        );
    }
}
