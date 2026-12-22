//! `/api/*` без окна: маршруты, настройки, выгрузки, ошибки. Совпадение `/api/state` с 1.x по данным
//! проверяет `tools/compare_state.py` (Python-версия против `examples/devserver`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use wbs_core::app::{App, Backend, Config, FixtureBackend, ScanError};
use wbs_core::i18n::Lang;
use wbs_core::json::{parse, Value};
use wbs_core::model::Snapshot;

fn fixture(name: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../../contract/fixtures/{name}.json"));
    std::fs::read_to_string(p).unwrap()
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("wbs-app-test-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn app_with(cfg: Config, backend: Box<dyn Backend>) -> Arc<App> {
    App::new(Config { test_mode: true, ..cfg }, backend)
}

fn app() -> Arc<App> {
    let snap = Snapshot::from_json(&fixture("demo-office")).unwrap();
    app_with(Config::default(), Box::new(FixtureBackend { snap }))
}

fn call(a: &Arc<App>, method: &str, url: &str, body: &str) -> (u16, Value) {
    let r = a.handle(method, url, body.as_bytes());
    let v = parse(std::str::from_utf8(&r.body).unwrap()).unwrap_or(Value::Null);
    (r.status, v)
}

fn wait_scan(a: &Arc<App>) -> Value {
    let t0 = Instant::now();
    loop {
        let (_, s) = call(a, "GET", "/api/state", "");
        if s.get("scanning") == Some(&Value::Bool(false)) {
            return s;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "скан не закончился");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Каждый адрес `/api/...`, который зовёт окно 1.x (app.js), должен иметь маршрут хотя бы для GET или POST.
/// «not found» - ответ на неизвестный маршрут; так нашёлся пропущенный `/api/conn/clear`.
#[test]
fn every_ui_route_exists() {
    let a = app();
    let js = String::from_utf8(a.handle("GET", "/app.js", b"").body).unwrap();
    let mut paths: Vec<String> = js
        .match_indices("/api/")
        .map(|(i, _)| {
            js[i..]
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || *c == '/' || *c == '_')
                .collect::<String>()
        })
        .map(|p| {
            if p == "/api/export/" {
                "/api/export/csv".to_string()
            } else {
                p
            }
        })
        .collect();
    paths.sort();
    paths.dedup();
    assert!(paths.len() >= 20, "{paths:?}");
    assert!(paths.iter().any(|p| p == "/api/conn/clear"));
    for p in &paths {
        let found = ["GET", "POST"].iter().any(|m| {
            let (_, v) = call(&a, m, p, "{}");
            v.get("error").and_then(Value::as_str) != Some("not found")
        });
        assert!(found, "окно зовёт {p}, а маршрута нет");
    }
}

#[test]
fn conn_clear() {
    let a = app();
    assert_eq!(
        call(&a, "POST", "/api/conn/clear", "{}"),
        (200, parse(r#"{"ok":true}"#).unwrap())
    );
}

#[test]
fn static_files_and_lang() {
    let a = app();
    let r = a.handle("GET", "/", b"");
    let html = String::from_utf8(r.body.clone()).unwrap();
    assert!(html.contains("<html lang=\"ru\">"), "{}", &html[..80]);
    assert_eq!(r.ctype, "text/html; charset=utf-8");
    assert!(r
        .standard_headers()
        .iter()
        .any(|(k, v)| *k == "Content-Security-Policy" && v.contains("script-src 'self'")));
    for p in [
        "/eap.js",
        "/doc.js",
        "/cap.js",
        "/lab.js",
        "/measurement.js",
        "/app.js",
        "/i18n.js",
        "/app.css",
    ] {
        let r = a.handle("GET", p, b"");
        assert_eq!(r.status, 200, "{p}");
        assert!(r.body.len() > 1000, "{p}");
    }
    let (st, _) = call(&a, "POST", "/api/prefs", r#"{"lang":"en","theme":"dark"}"#);
    assert_eq!(st, 200);
    let html = String::from_utf8(a.handle("GET", "/", b"").body).unwrap();
    assert!(html.contains("<html lang=\"en\" data-theme=\"dark\">"));
    assert_eq!(call(&a, "GET", "/nope", "").0, 404);
}

#[test]
fn scan_history_and_exports() {
    let a = app();
    let (_, s) = call(&a, "GET", "/api/state", "");
    assert_eq!(s.get("taken_at"), Some(&Value::Null));
    assert_eq!(call(&a, "POST", "/api/export/csv", r#"{"scope":"all"}"#).0, 409);
    let (st, v) = call(&a, "POST", "/api/scan", r#"{"interface":0,"wait":4}"#);
    assert_eq!((st, v.get("started")), (202, Some(&Value::Bool(true))));
    let s = wait_scan(&a);
    call(&a, "POST", "/api/scan", "{}");
    let s2 = wait_scan(&a);
    assert_eq!(s.get("scan_count"), Some(&Value::Int(1)));
    assert_eq!(s2.get("scan_count"), Some(&Value::Int(2)));
    let bss = s2.get("bss").and_then(Value::as_array).unwrap();
    assert_eq!(bss.len(), 22);
    assert_eq!(bss[0].get("seen"), Some(&Value::Int(2)));
    assert_eq!(bss[0].get("seen_pct"), Some(&Value::Int(100)));
    // выгрузки
    let r = a.handle("POST", "/api/export/csv", br#"{"scope":"all"}"#);
    assert_eq!(r.status, 200);
    assert!(r.body.starts_with(&[0xEF, 0xBB, 0xBF, b's', b's', b'i', b'd']));
    assert!(r
        .headers
        .iter()
        .any(|(k, v)| *k == "Content-Disposition" && v.contains("wifi-bss.csv")));
    let r = a.handle("POST", "/api/export/history", br#"{"scope":"all"}"#);
    let text = String::from_utf8_lossy(&r.body).to_string();
    assert_eq!(text.lines().count(), 1 + 22 * 2, "{text}");
    let r = a.handle(
        "POST",
        "/api/export/json",
        br#"{"scope":"list","bssids":["00:00:00:00:00:00"]}"#,
    );
    assert_eq!(r.status, 400);
    let r = a.handle("GET", "/api/export/json", b"");
    let snap = Snapshot::from_json(std::str::from_utf8(&r.body).unwrap()).unwrap();
    assert_eq!(snap.bss.len(), 22);
    assert_eq!(call(&a, "POST", "/api/export/focus", r#"{"scope":"focus"}"#).0, 404);
    assert_eq!(call(&a, "POST", "/api/export/csv", r#"{"scope":"focus"}"#).0, 400);
    let r = a.handle("POST", "/api/export/html", br#"{"scope":"all"}"#);
    assert!(String::from_utf8(r.body).unwrap().starts_with("<!doctype html>"));
    let r = a.handle("POST", "/api/export/xlsx", br#"{"scope":"all"}"#);
    assert_eq!((r.status, &r.body[..2]), (200, &b"PK"[..]));
    // база для сравнения - текущий снапшот: diff нет, is_current
    assert_eq!(call(&a, "POST", "/api/baseline", r#"{"current":true}"#).0, 200);
    let (_, s) = call(&a, "GET", "/api/state", "");
    assert_eq!(s.get("diff"), Some(&Value::Null));
    assert_eq!(
        s.get("baseline").and_then(|b| b.get("is_current")),
        Some(&Value::Bool(true))
    );
    assert_eq!(call(&a, "POST", "/api/baseline", r#"{"clear":1}"#).0, 200);
    let (_, s) = call(&a, "GET", "/api/state", "");
    assert_eq!(s.get("baseline"), Some(&Value::Null));
}

/// Отчёт на английском: ни одной строки интерфейса по-русски (данные - SSID, причины Windows - тут латиницей).
/// Журнал и сессии - из сценария contract/journal/scenarios/demo.json, проигранного на английском.
#[test]
fn english_report_has_no_russian() {
    use wbs_core::app::ConnSink;
    let a = app();
    assert_eq!(call(&a, "POST", "/api/prefs", r#"{"lang":"en"}"#).0, 200);
    assert_eq!(call(&a, "POST", "/api/config", r#"{"focus":["CORP"]}"#).0, 200);
    assert_eq!(call(&a, "POST", "/api/scan", "{}").0, 202);
    wait_scan(&a);
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../contract/journal/scenarios/demo.json");
    let text = std::fs::read_to_string(p).unwrap();
    let src = parse(&text).unwrap();
    let ops = src.get("ops").and_then(Value::as_array).unwrap().clone();
    wbs_core::i18n::with_lang(Lang::En, || {
        a.with_conn(&mut |c| {
            for o in &ops {
                wbs_core::conn::replay_op(c, o).unwrap();
            }
        })
    });
    for scope in ["all", "focus"] {
        let r = a.handle(
            "POST",
            "/api/export/html",
            format!(r#"{{"scope":"{scope}"}}"#).as_bytes(),
        );
        let html = String::from_utf8(r.body).unwrap();
        for section in [
            "id='problems'",
            "id='load'",
            "id='connection'",
            "id='sessions'",
            "id='bss'",
            "<svg",
        ] {
            assert!(html.contains(section), "{scope}: нет {section}");
        }
        if html.contains("<article class='f ") {
            assert!(html.contains("href='#problems'"));
            assert!(html.contains("Start here"));
        } else {
            assert!(!html.contains("class='priority'"));
        }
        let ru: Vec<&str> = html
            .split(['<', '>'])
            .filter(|t| t.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c)))
            // причины из самого сценария (так их пишет русская Windows) - данные, а не интерфейс
            .filter(|t| !text.contains(t.rsplit(": ").next().unwrap_or(t)))
            .collect();
        assert!(ru.is_empty(), "{scope}: русский текст в английском отчёте: {ru:?}");
    }
}

#[test]
fn config_and_prefs_files() {
    let dir = tmpdir("prefs");
    let legacy = dir.join("1x").join("prefs.json");
    std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
    std::fs::write(
        &legacy,
        "\u{feff}{\"theme\":\"nord\",\"focus\":[\"CORP\"],\"lang\":\"en\",\"evil\":\"<script>\"}",
    )
    .unwrap();
    let own = dir.join("2x").join("prefs.json");
    let snap = Snapshot::from_json(&fixture("demo-office")).unwrap();
    let a = app_with(
        Config {
            prefs_path: Some(own.clone()),
            legacy_prefs_path: Some(legacy.clone()),
            ..Config::default()
        },
        Box::new(FixtureBackend { snap }),
    );
    assert_eq!(a.lang(), Lang::En);
    let (_, p) = call(&a, "GET", "/api/prefs", "");
    assert_eq!(p.to_json(), r#"{"theme":"nord","lang":"en","focus":["CORP"]}"#);
    let (_, s) = call(&a, "GET", "/api/state", "");
    assert_eq!(s.get("focus").unwrap().to_json(), r#"["CORP"]"#);
    // своих настроек ещё нет: файл 1.x не трогаем, свои появятся при первом сохранении
    assert!(!own.exists());
    assert_eq!(
        call(&a, "POST", "/api/config", r#"{"focus":"CORP"}"#).0,
        400,
        "focus должен быть списком"
    );
    call(&a, "POST", "/api/config", r#"{"focus":[" Home ",""],"weak_rssi":-70}"#);
    let saved = parse(&std::fs::read_to_string(&own).unwrap()).unwrap();
    assert_eq!(saved.get("focus").unwrap().to_json(), r#"["Home"]"#);
    // смена языка без lang в запросе язык не сбрасывает; focus через prefs не меняется
    call(&a, "POST", "/api/prefs", r#"{"theme":"light","focus":["X"]}"#);
    let saved = parse(&std::fs::read_to_string(&own).unwrap()).unwrap();
    assert_eq!(saved.to_json(), r#"{"theme":"light","focus":["Home"],"lang":"en"}"#);
    assert!(std::fs::read_to_string(&legacy).unwrap().contains("nord"));
    let _ = std::fs::remove_dir_all(&dir);
}

struct Denied;
impl Backend for Denied {
    fn name(&self) -> &str {
        "denied"
    }
    fn interfaces(&self) -> Result<Vec<String>, String> {
        Err(wbs_core::i18n::trf(
            "%s: код ошибки %d (%s)",
            &[
                wbs_core::i18n::Arg::S("WlanOpenHandle".into()),
                wbs_core::i18n::Arg::I(1062),
                wbs_core::i18n::Arg::S("-".into()),
            ],
        ))
    }
    fn scan(&self, _: usize, _: f64) -> Result<Snapshot, ScanError> {
        Err(ScanError::location())
    }
}

#[test]
fn scan_errors_and_misc_routes() {
    let a = app_with(
        Config {
            system_lang: Lang::En,
            ..Config::default()
        },
        Box::new(Denied),
    );
    let (_, s) = call(&a, "GET", "/api/state", "");
    assert_eq!(s.get("interfaces").unwrap().to_json(), "[]");
    // ошибка перечисления адаптеров при запуске - тоже на языке программы
    let ie = s.get("interfaces_error").and_then(Value::as_str).unwrap();
    assert!(ie.contains("error code 1062"), "{ie}");
    call(&a, "POST", "/api/scan", "{}");
    let s = wait_scan(&a);
    assert_eq!(s.get("error_kind"), Some(&Value::Str("location".into())));
    let err = s.get("error").and_then(Value::as_str).unwrap();
    assert!(
        err.starts_with("Windows denied the app access"),
        "перевод подсказки: {err}"
    );
    assert_eq!(call(&a, "POST", "/api/scan", "not json").0, 400);
    assert_eq!(call(&a, "POST", "/api/clientlog", "not json").0, 200);
    assert_eq!(call(&a, "POST", "/api/open", r#"{"target":"x"}"#).0, 400);
    let (st, v) = call(&a, "POST", "/api/open", r#"{"target":"logs"}"#);
    assert_eq!((st, v.get("ok")), (200, Some(&Value::Bool(false))));
    // журнал Windows: у источника без него - понятная ошибка и пустой список (как в 1.x)
    let (_, w) = call(&a, "GET", "/api/winlog?hours=24", "");
    assert_eq!(w.get("events").unwrap().to_json(), "[]");
    assert!(!w.get("error").and_then(Value::as_str).unwrap().is_empty());
    assert_eq!(w.get("hours"), None);
    let (_, u) = call(&a, "GET", "/api/update", "");
    assert!(u.get("error").and_then(Value::as_str).unwrap().contains("GitHub"));
    assert_eq!(
        u.get("current").and_then(Value::as_str),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(call(&a, "POST", "/api/load", r#"{"version":7}"#).0, 400);
    assert_eq!(call(&a, "POST", "/api/load", &fixture("synthetic-edge")).0, 200);
    let (_, s) = call(&a, "GET", "/api/state", "");
    assert_eq!(s.get("bss").and_then(Value::as_array).map(Vec::len), Some(15));
    assert_eq!(s.get("error"), Some(&Value::Null));
    let r = a.handle("POST", "/api/quit", b"{}");
    assert!(r.quit);
    assert_eq!(a.handle("PUT", "/api/state", b"").status, 405);
}

#[test]
fn polling_refreshes_the_snapshot_only_when_necessary() {
    let a = app();
    let mut snap = Snapshot::from_json(&fixture("demo-office")).unwrap();
    let sample = snap.bss[0].clone();
    snap.bss = (0..512)
        .map(|id| {
            let mut b = sample.clone();
            b.bssid = format!("02:00:00:00:{:02x}:{:02x}", id / 256, id % 256);
            b
        })
        .collect();
    a.load_snapshot(snap);
    let full = a.handle("GET", "/api/state?since=0", b"").body;
    let state = parse(std::str::from_utf8(&full).unwrap()).unwrap();
    assert_eq!(state.get("bss").unwrap().as_array().unwrap().len(), 512);
    let mut rev = state.get("revision").unwrap().to_json();
    let partial = a.handle("GET", &format!("/api/state?since={rev}"), b"").body;
    eprintln!("512 BSS full={} bytes partial={} bytes", full.len(), partial.len());
    assert!(partial.len() < full.len() / 20);
    let delta = parse(std::str::from_utf8(&partial).unwrap()).unwrap();
    assert_eq!(delta.get("partial"), Some(&Value::Bool(true)));
    assert!(delta.get("bss").is_none() && delta.get("history").is_none());
    for key in ["conn", "sessions", "survey", "now", "error", "scanning"] {
        assert!(delta.get(key).is_some());
    }
    for (url, body) in [
        ("/api/config", r#"{"focus":["TEST"]}"#),
        ("/api/baseline", r#"{"current":true}"#),
        ("/api/prefs", r#"{"lang":"en"}"#),
        ("/api/load", &fixture("demo-office")),
    ] {
        assert_eq!(call(&a, "POST", url, body).0, 200);
        let (_, new) = call(&a, "GET", &format!("/api/state?since={rev}"), "");
        assert!(new.get("bss").is_some(), "{url}");
        assert_ne!(new.get("revision").unwrap().to_json(), rev);
        rev = new.get("revision").unwrap().to_json();
    }
    assert!(a.state().get("revision").is_none());
}

#[test]
fn opening_a_file_wins_against_an_inflight_scan() {
    use std::sync::mpsc::{channel, Receiver};
    use std::sync::Mutex;
    struct Delayed(Mutex<Receiver<()>>);
    impl Backend for Delayed {
        fn name(&self) -> &str {
            "delayed"
        }
        fn interfaces(&self) -> Result<Vec<String>, String> {
            Ok(vec![])
        }
        fn scan(&self, _: usize, _: f64) -> Result<Snapshot, ScanError> {
            self.0.lock().unwrap().recv_timeout(Duration::from_secs(5)).unwrap();
            Ok(Snapshot::from_json(&fixture("demo-base")).unwrap())
        }
    }
    let (tx, rx) = channel();
    let a = app_with(Config::default(), Box::new(Delayed(Mutex::new(rx))));
    assert!(a.start_scan(0, 1.0));
    assert!(!a.start_scan(1, 1.0));
    let mut file = Snapshot::from_json(&fixture("demo-office")).unwrap();
    file.interface = "offline".into();
    a.load_snapshot(file);
    tx.send(()).unwrap();
    let s = wait_scan(&a);
    assert_eq!(s.get("adapter").unwrap().as_str(), Some("offline"));
    assert_eq!(s.get("scan_count"), Some(&Value::Int(1)));
    assert_eq!(s.get("last_scan_ms"), Some(&Value::Null));
}

const PLAN: &str = r#"{"mime":"image/png","data":"iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAEElEQVR4nGP4z8AARAwQCgAf7gP9i18U1AAAAABJRU5ErkJggg=="}"#;

#[test]
fn export_is_bound_to_the_table_and_file_is_separate_from_live_observations() {
    use wbs_core::app::ConnSink;
    use wbs_core::conn::ConnSample;
    let a = app();
    assert!(a.start_scan(0, 1.0));
    wait_scan(&a);
    let initial = call(&a, "GET", "/api/state?since=0", "").1;
    let rev = initial.get("revision").unwrap().to_json();
    let old = format!(r#"{{"revision":{rev}}}"#);
    a.with_conn(&mut |c| {
        c.add_sample(ConnSample {
            t: 100.0,
            state: "connected".into(),
            ssid: "LOCAL_ONLY".into(),
            bssid: "00:33:44:55:66:77".into(),
            ..Default::default()
        });
    });
    let html = a.handle("POST", "/api/export/html", old.as_bytes());
    assert_eq!(html.status, 200);
    assert!(String::from_utf8_lossy(&html.body).contains("LOCAL_ONLY"));
    a.load_snapshot(Snapshot::from_json(&fixture("demo-office")).unwrap());
    assert_eq!(a.handle("POST", "/api/export/html", old.as_bytes()).status, 409);
    let file = call(&a, "GET", "/api/state?since=0", "").1;
    assert_eq!(file.get("loaded_file"), Some(&Value::Bool(true)));
    let body = format!(r#"{{"revision":{}}}"#, file.get("revision").unwrap().to_json());
    let html = a.handle("POST", "/api/export/html", body.as_bytes());
    let content = String::from_utf8(html.body).unwrap();
    assert!(content.contains("Снимок из файла"));
    assert!(!content.contains("LOCAL_ONLY"));
    assert!(a.start_scan(0, 1.0));
    let state = wait_scan(&a);
    assert_eq!(state.get("scan_count"), Some(&Value::Int(1)));
    assert!(state
        .get("bss")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .all(|b| b.get("seen") == Some(&Value::Int(1))));
    assert!(a.start_scan(0, 1.0));
    assert_eq!(wait_scan(&a).get("scan_count"), Some(&Value::Int(2)));
    assert!(a.start_scan(1, 1.0));
    assert_eq!(wait_scan(&a).get("scan_count"), Some(&Value::Int(1)));
}

#[test]
fn a_point_queued_during_a_scan_uses_the_adapter_selected_at_click_time() {
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::Mutex;
    struct TwoAdapters {
        signal: Sender<usize>,
        release: Mutex<Receiver<()>>,
    }
    impl Backend for TwoAdapters {
        fn name(&self) -> &str {
            "windows"
        }
        fn interfaces(&self) -> Result<Vec<String>, String> {
            Ok(vec!["A".into(), "B".into()])
        }
        fn scan(&self, idx: usize, _: f64) -> Result<Snapshot, ScanError> {
            self.signal.send(idx).unwrap();
            self.release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(8))
                .unwrap();
            let mut s = Snapshot::from_json(&fixture("demo-base")).unwrap();
            s.interface = self.interfaces().unwrap()[idx].clone();
            for b in &mut s.bss {
                b.rssi = -50 - idx as i32;
            }
            Ok(s)
        }
    }
    let (release, rx) = channel();
    let (signal, started) = channel();
    let a = app_with(
        Config::default(),
        Box::new(TwoAdapters {
            signal,
            release: Mutex::new(rx),
        }),
    );
    assert_eq!(call(&a, "POST", "/api/survey/plan", PLAN).0, 200);
    assert!(a.start_scan(0, 1.0));
    assert_eq!(started.recv_timeout(Duration::from_secs(5)).unwrap(), 0);
    let point = r#"{"x":0.1,"y":0.2,"interface":1}"#;
    assert_eq!(call(&a, "POST", "/api/survey/point", point).0, 200);
    assert_eq!(call(&a, "POST", "/api/survey/point", point).0, 400);
    release.send(()).unwrap();
    assert_eq!(started.recv_timeout(Duration::from_secs(5)).unwrap(), 1);
    let points = || {
        call(&a, "GET", "/api/survey/points", "")
            .1
            .get("points")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .clone()
    };
    assert_eq!(points().get("status").unwrap().as_str(), Some("pending"));
    release.send(()).unwrap();
    let state = wait_scan(&a);
    assert_eq!(state.get("adapter").unwrap().as_str(), Some("B"));
    let point = points();
    assert_eq!(point.get("status").unwrap().as_str(), Some("done"));
    assert_eq!(point.get("adapter").unwrap().as_str(), Some("B"));
    assert!(point.get("results").unwrap().to_json().contains("-51"));
    let project = call(&a, "GET", "/api/survey/project", "").1;
    assert_eq!(call(&a, "POST", "/api/survey/project", &project.to_json()).0, 200);
    assert_eq!(points(), point);
}

#[test]
fn survey_import_preserves_ids_and_errors_and_rejects_stale_measurements() {
    let a = app();
    assert_eq!(call(&a, "POST", "/api/survey/plan", PLAN).0, 200);
    let mut project = call(&a, "GET", "/api/survey/project", "").1;
    let Value::Obj(ref mut fields) = project else { panic!() };
    fields.retain(|(key, _)| key != "points");
    fields.push((
        "points".into(),
        parse(
            r#"[{"id":7,"x":0.1,"y":0.5,"t":5,"scan_t":6,"adapter":"USB","status":"done"},
        {"id":9,"x":0.3,"y":0.4,"t":9,"status":"failed","error":"missing","results":{"stale":["X","5",36,-60]}},
        {"id":9,"x":0.4,"y":0.5,"t":11,"status":"pending"}]"#,
        )
        .unwrap(),
    ));
    assert_eq!(call(&a, "POST", "/api/survey/project", &project.to_json()).0, 200);
    let d = call(&a, "GET", "/api/survey/points", "").1;
    let pts = d.get("points").unwrap().as_array().unwrap();
    assert_eq!(pts[0].get("id"), Some(&Value::Int(7)));
    assert_eq!(pts[0].get("scan_t").unwrap().as_f64(), Some(6.0));
    assert_eq!(pts[1].get("error").unwrap().as_str(), Some("missing"));
    assert_eq!(pts[1].get("results").unwrap().to_json(), "{}");
    assert_eq!(pts[2].get("id"), Some(&Value::Int(10)));
    assert_eq!(pts[2].get("status").unwrap().as_str(), Some("failed"));
    let (_, next) = call(&a, "POST", "/api/survey/point", r#"{"x":0.2,"y":0.5}"#);
    assert_eq!(next.get("id"), Some(&Value::Int(11)));
    wait_scan(&a);
}
