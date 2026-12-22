use super::tests::make_app;
use super::*;
use crate::provider::ModelInfo;
fn key(app: &mut TuiApp, code: KeyCode) -> Vec<TuiAction> {
    app.handle_key(code.into(), (40, 12))
}
#[test]
fn browse_registry_and_context_without_submitting() {
    for (w, h) in [(40, 12), (80, 24), (120, 35)] {
        let mut a = make_app(true);
        a.composer.set_text("ქართული");
        a.execute_slash_command("help");
        let mut seen = String::new();
        for _ in 0..SLASH_COMMANDS.len() + 5 {
            seen.push_str(&render_app_to_string(&mut a, w, h));
            assert!(key(&mut a, KeyCode::PageDown).is_empty());
        }
        for c in SLASH_COMMANDS {
            assert!(seen.contains(c.name), "{} missing at {w}", c.name);
        }
        for c in "/xyzzy".chars() {
            key(&mut a, KeyCode::Char(c));
        }
        assert!(render_app_to_string(&mut a, w, h).contains("No matches"));
        key(&mut a, KeyCode::Esc);
        for c in "/quit".chars() {
            key(&mut a, KeyCode::Char(c));
        }
        assert!(render_app_to_string(&mut a, w, h).contains("/quit"));
        assert!(key(&mut a, KeyCode::Enter).is_empty());
        assert!(a.handle_paste("/quit").is_empty());
        key(&mut a, KeyCode::Esc);
        key(&mut a, KeyCode::Esc);
        assert!(a.overlay.is_none());
        a.pinned_state_preview = Some(format!("{}\x1b[31mLAST", "line\n".repeat(80)));
        a.execute_slash_command("context");
        render_app_to_string(&mut a, w, h);
        key(&mut a, KeyCode::End);
        let last = render_app_to_string(&mut a, w, h);
        assert!(last.contains("LAST") && !last.contains('\x1b'));
        key(&mut a, KeyCode::Home);
        assert!(render_app_to_string(&mut a, w, h).contains("Session:"));
        key(&mut a, KeyCode::Esc);
        assert_eq!(a.composer.text(), "ქართული");
    }
}
#[test]
fn model_refresh_tracks_identity_and_requires_reselection() {
    let mut a = make_app(true);
    a.status.available_models = ["alpha", "bravo", "gamma"]
        .map(|s| ModelInfo {
            id: format!("{}{s}{}", "x".repeat(60), "y".repeat(60)),
            ..Default::default()
        })
        .to_vec();
    let id = a.status.available_models[1].id.clone();
    a.status.model = Some(a.status.available_models[0].id.clone());
    a.execute_slash_command("model");
    key(&mut a, KeyCode::Down);
    let view = render_app_to_string(&mut a, 40, 12);
    assert!(
        view.contains("bravo") && view.contains('*') && view.contains('>'),
        "{view}"
    );
    key(&mut a, KeyCode::Right);
    assert!(render_app_to_string(&mut a, 40, 12).contains("bravo"));
    key(&mut a, KeyCode::Esc);
    let mut st = a.status.clone();
    st.available_models.swap(1, 2);
    a.handle_ui_event(UiEvent::StatusUpdated(st));
    assert_eq!(
        key(&mut a, KeyCode::Enter),
        vec![TuiAction::SendCommand(UiCommand::SetModel { model: id })]
    );
    a.execute_slash_command("model");
    let mut st = a.status.clone();
    st.available_models.remove(0);
    a.handle_ui_event(UiEvent::StatusUpdated(st));
    assert!(key(&mut a, KeyCode::Enter).is_empty());
    key(&mut a, KeyCode::Down);
    assert!(!key(&mut a, KeyCode::Enter).is_empty());
}
#[test]
fn session_search_ignores_stale_replies_and_binds_actions_to_ids() {
    let mut a = make_app(true);
    a.composer.set_text("saved draft");
    let hit = |id: &str| SearchHit {
        session_id: id.into(),
        seq: 1,
        role: "user".into(),
        title: "title".into(),
        snippet: "snippet".into(),
        updated_ts: String::new(),
        model: None,
    };
    let results = |q: &str, ids: Vec<&str>| UiEvent::SessionSearchResults {
        query: q.into(),
        hits: ids.into_iter().map(hit).collect(),
    };
    a.execute_slash_command("sessions now");
    a.handle_ui_event(results("old", vec!["stale"]));
    assert!(key(&mut a, KeyCode::Enter).is_empty());
    a.handle_ui_event(results("now", vec!["first", "second"]));
    key(&mut a, KeyCode::Down);
    a.handle_ui_event(results("now", vec!["second", "first"]));
    key(&mut a, KeyCode::Right);
    assert!(render_app_to_string(&mut a, 40, 12).contains("second"));
    key(&mut a, KeyCode::Esc);
    assert_eq!(
        key(&mut a, KeyCode::Char('f')),
        vec![TuiAction::SendCommand(UiCommand::ForkSession {
            source_session_id: Some("second".into()),
            target: ForkTarget::Latest,
            open_forked: true
        })]
    );
    a.execute_slash_command("sessions now");
    a.handle_ui_event(results("now", vec!["first", "second"]));
    a.handle_ui_event(results("now", vec!["second"]));
    assert!(key(&mut a, KeyCode::Enter).is_empty());
    key(&mut a, KeyCode::Down);
    assert_eq!(
        key(&mut a, KeyCode::Enter),
        vec![TuiAction::SendCommand(UiCommand::OpenSession {
            session_id: "second".into()
        })]
    );
    a.execute_slash_command("model");
    key(&mut a, KeyCode::Esc);
    assert_eq!(a.composer.text(), "saved draft");
}
