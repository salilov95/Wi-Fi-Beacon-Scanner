//! Deterministic WLAN scenarios, no physical Wi-Fi or network permission needed.
use wbs_core::conn::{ConnSample, ConnTracker};
use wbs_core::measurement::{select_rows, Completion};
use wbs_core::model::Bss;
use wbs_core::rules::group_radios;
use wbs_core::session::SessionTracker;

const A: &str = "02:00:00:00:00:0a";
const B: &str = "02:00:00:00:00:0b";

fn bss(mac: &str) -> Bss {
    Bss::new(mac, b"OFFICE".to_vec(), -55, 80, 5_180_000, 100, 0, 0, vec![])
}

fn ticks(unix: u64) -> u64 {
    116_444_736_000_000_000 + unix * 10_000_000
}

#[test]
fn old_rows_are_excluded_even_after_confirmation() {
    let (rows, info) = select_rows(
        vec![(bss(A), ticks(99)), (bss(B), ticks(100)), (bss(A), 0)],
        100.0,
        102.0,
        Completion::Notified,
    )
    .unwrap();
    assert_eq!(rows[0].bssid, B);
    assert_eq!(info.received, [Some(100.0), None]);
    assert_eq!(info.cached, 1);
    assert!(select_rows(vec![(bss(A), ticks(99))], 100.0, 102.0, Completion::Notified).is_err());
    assert!(select_rows(vec![], 100.0, 102.0, Completion::Notified).is_ok());
}

#[test]
fn fallback_requires_new_reception_evidence() {
    for mode in [Completion::TimedOut, Completion::Unavailable(50)] {
        assert!(select_rows(vec![(bss(A), 0)], 100.0, 102.0, mode).is_err());
        assert!(select_rows(vec![], 100.0, 102.0, mode).is_err());
        let (rows, info) = select_rows(
            vec![
                (bss(A), ticks(99)),
                (bss(B), ticks(101)),
                (bss(A), ticks(999)),
                (bss(B), 1),
            ],
            100.0,
            102.0,
            mode,
        )
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(info.received, [Some(101.0)]);
        assert_eq!((info.cached, info.skipped_unknown), (1, 2));
    }
}

fn joined() -> SessionTracker {
    let mut t = SessionTracker::new();
    t.stage(1.0, "start", "OFFICE", "", None, "");
    t.stage(1.1, "complete", "OFFICE", A, None, "");
    t
}

#[test]
fn same_ap_reassociation_is_a_connection_even_with_a_late_target() {
    for explicit in [false, true] {
        let mut t = joined();
        if explicit {
            t.stage(2.0, "roam_start", "OFFICE", A, None, "");
        }
        t.stage(2.1, "associating", "OFFICE", "00:00:00:00:00:00", None, "");
        t.stage(2.2, "connected", "OFFICE", &A.to_uppercase(), None, "");
        t.stage(2.3, "roam_end", "OFFICE", A, None, "");
        let s = t.sessions.back().unwrap();
        assert_eq!((&*s.kind, &*s.result, &*s.bssid_from), ("connect", "ok", A));
        assert_eq!(t.summary().get("roams").unwrap().as_f64(), Some(0.0));
    }
}

#[test]
fn only_linked_same_network_changes_are_inferred_as_roams() {
    for (stage, ssid) in [
        ("disconnected", "OFFICE"),
        ("fail", "OFFICE"),
        ("", "GUEST"),
        ("", "OFFICE"),
    ] {
        let mut t = joined();
        if !stage.is_empty() {
            t.stage(1.8, stage, "OFFICE", A, None, "");
        }
        t.stage(2.0, "associating", ssid, B, None, "");
        t.stage(2.1, "connected", ssid, B, None, "");
        t.stage(2.2, "complete", ssid, B, None, "");
        let s = t.sessions.back().unwrap();
        assert_eq!(
            s.kind,
            if stage.is_empty() && ssid == "OFFICE" {
                "roam"
            } else {
                "connect"
            }
        );
        assert_eq!(s.total_ms(), Some(100));
    }
}

#[test]
fn failed_completion_and_reversed_clocks_do_not_invent_a_roam_or_zero_delay() {
    let mut t = joined();
    t.stage(2.0, "start", "OFFICE", "", None, "");
    t.stage(2.1, "complete", "OFFICE", B, Some(12), "failed");
    t.stage(3.0, "associating", "OFFICE", B, None, "");
    t.stage(2.9, "connected", "OFFICE", B, None, "");
    let s = t.sessions.back().unwrap();
    assert_eq!(s.kind, "connect");
    assert_eq!(s.total_ms(), None);
}

#[test]
fn disconnect_breaks_pingpong_sequence() {
    let mut c = ConnTracker::new();
    for (i, bssid) in [A, B, "", B, A].into_iter().enumerate() {
        let events = c.add_sample(ConnSample {
            t: i as f64,
            ssid: "OFFICE".into(),
            bssid: bssid.into(),
            state: if bssid.is_empty() { "disconnected" } else { "connected" }.into(),
            ..Default::default()
        });
        assert!(!events.iter().any(|e| e.kind == "pingpong"));
    }
}

#[test]
fn radio_grouping_respects_band_center_and_width() {
    let a = bss(A);
    let mut b = bss(B);
    assert_eq!(group_radios(&[&a, &b]).len(), 1);
    b.info.vht = true;
    b.info.vht_width = Some(1);
    b.info.vht_seg0 = 42;
    assert_eq!(b.info.width_mhz(), 80);
    assert_eq!(group_radios(&[&a, &b]).len(), 2);
    let mut c = b.clone();
    c.info.vht_seg0 = 58;
    assert_eq!(group_radios(&[&b, &c]).len(), 2);
    let mut six = bss(B);
    six.freq_khz = 5_955_000;
    six.info.he6_width = Some(3);
    six.info.he6_ccfs0 = 7;
    six.info.he6_ccfs1 = 15;
    assert_eq!(six.info.width_mhz(), 160);
    assert_eq!(six.center_channel(), 15.0);
    assert_eq!(group_radios(&[&a, &six]).len(), 2);
}

#[test]
fn late_completion_can_resolve_unknown_target_or_report_failure() {
    let mut t = joined();
    t.stage(2.0, "roam_start", "OFFICE", A, None, "");
    t.stage(2.1, "connected", "OFFICE", "", None, "");
    t.stage(2.2, "roam_end", "OFFICE", A, None, "");
    assert_eq!(t.sessions.back().unwrap().kind, "connect");
    t.stage(3.0, "associating", "OFFICE", B, None, "");
    t.stage(3.1, "connected", "OFFICE", B, None, "");
    t.stage(3.2, "complete", "OFFICE", "", Some(123), "failed");
    assert_eq!(t.sessions.back().unwrap().result, "fail");
    t.stage(3.4, "associating", "OFFICE", A, None, "");
    assert_eq!(t.sessions.back().unwrap().kind, "connect");
}

#[test]
fn silent_attempt_expires_without_a_new_notification() {
    let mut t = joined();
    t.stage(2.0, "associating", "OFFICE", B, None, "");
    t.advance(123.0);
    assert_eq!(t.sessions.back().unwrap().result, "aborted");
    t.stage(124.0, "associating", "OFFICE", A, None, "");
    assert_eq!(t.sessions.back().unwrap().kind, "connect");
    t.stage(124.2, "connected", "OFFICE", A, None, "");
    t.advance(250.0);
    assert_eq!(t.sessions.back().unwrap().result, "ok");
    assert_eq!(t.sessions.back().unwrap().total_ms(), Some(200));
    assert!(t.last_connected(123.0, 30.0).is_none());
}
