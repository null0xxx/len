use super::tests::make_app;
use super::theme::{ColorDepth, ThemePolarity};
use super::*;
use crate::engine::CommandApprovalRequest;
use len_core::{OpId, ShadowId, TurnId};

#[test]
fn policy_and_pending_work_precede_variable_labels_in_every_palette() {
    let mut app = make_app(true);
    app.status.model = Some("界e\u{301}გ".repeat(100));
    app.status.workspace_root = PathBuf::from("very-long-name-".repeat(60));
    app.status.amend_mode = true;
    app.status.workspace_state = WorkspaceState::LiveDiverged;
    app.status.active_shadow = Some(crate::workspace::ShadowStatus {
        shadow_id: ShadowId::new(2),
        changed_files: 27,
        amend_mode: true,
    });
    for depth in [
        ColorDepth::None,
        ColorDepth::Ansi16,
        ColorDepth::Ansi256,
        ColorDepth::TrueColor,
    ] {
        for polarity in [ThemePolarity::Light, ThemePolarity::Dark] {
            app.theme = Theme::build(depth, polarity);
            for (mode, sandbox) in [
                (ExecutionMode::ReadOnly, ActorSandboxMode::Networked),
                (ExecutionMode::Ask, ActorSandboxMode::Host),
                (ExecutionMode::Auto, ActorSandboxMode::Confined),
                (ExecutionMode::Shadow, ActorSandboxMode::Host),
            ] {
                app.status.execution_mode = mode;
                app.status.actor_sandbox_mode = sandbox;
                for (w, h) in [(40, 12), (80, 24), (120, 35)] {
                    for online in [true, false] {
                        app.status.server_online = online;
                        let screen = render_app_to_string(&mut app, w, h);
                        let top = screen.lines().next().unwrap();
                        for label in [
                            mode.as_str(),
                            if sandbox == ActorSandboxMode::Host {
                                "HOST"
                            } else {
                                sandbox.as_str()
                            },
                            "AMEND",
                        ] {
                            assert!(top.contains(&format!("[{label}]")), "{top}");
                        }
                        assert!(
                            screen.contains("W′ 27")
                                && screen.contains(if w < 60 {
                                    "live-diverged"
                                } else {
                                    "LiveDiverged"
                                }),
                            "{screen}"
                        );
                        assert_eq!(screen.contains("Offline"), !online);
                    }
                }
            }
        }
    }
}

#[test]
fn permission_queries_report_effective_mode_and_only_idle_ask_dispatches_revoke() {
    let mut app = make_app(true);
    app.status.session_commands_approved = true;
    app.composer.set_text("/permissions");
    assert!(app.submit_composer().is_empty());
    assert!(
        app.transcript
            .plain_transcript_dump()
            .contains("/permissions revoke")
    );
    assert!(render_app_to_string(&mut app, 40, 12).contains("Cmd:session"));
    app.composer.set_text("/permissions revoke");
    assert_eq!(
        app.submit_composer(),
        vec![TuiAction::SendCommand(UiCommand::RevokeCommandApproval)]
    );
    assert!(
        app.status.session_commands_approved,
        "driver remains authoritative"
    );
    app.status.phase = EnginePhase::Streaming {
        op_id: OpId::new(42),
        round: 1,
    };
    assert!(app.execute_slash_command("permissions revoke").is_empty());
    app.status.phase = EnginePhase::Idle;
    app.status.session_commands_approved = false;
    for mode in [
        ExecutionMode::Auto,
        ExecutionMode::Shadow,
        ExecutionMode::ReadOnly,
    ] {
        app.status.execution_mode = mode;
        app.transcript.clear();
        assert!(app.execute_slash_command("permissions revoke").is_empty());
        let text = app.transcript.plain_transcript_dump();
        assert!(text.contains("/mode ask"));
        assert_eq!(
            text.contains("automatically"),
            mode != ExecutionMode::ReadOnly
        );
    }
}

#[test]
fn hidden_or_repeated_command_consent_requires_a_fresh_press_on_a_visible_decision() {
    let mut app = make_app(true);
    app.composer.set_text("draft");
    app.status.actor_sandbox_mode = ActorSandboxMode::Host;
    let req = CommandApprovalRequest {
        op_id: OpId::new(21),
        call_id: "tool-1".into(),
        command: format!("{}\nlast-line\x1b[31m", "界ე".repeat(300)),
        cwd: None,
        timeout_secs: Some(20),
        actor_sandbox_mode: ActorSandboxMode::Host,
        raw_arguments: "{}".into(),
        change: None,
    };
    let yes = KeyEvent::from(KeyCode::Char('a'));
    app.handle_ui_event(UiEvent::CommandApprovalRequested(req.clone()));
    assert!(app.handle_key(yes, (40, 12)).is_empty());
    for (w, h) in [(39, 12), (80, 9), (8, 2)] {
        render_app_to_string(&mut app, w, h);
        assert!(app.handle_key(yes, (w, h)).is_empty());
        assert!(app.handle_key(yes, (40, 12)).is_empty());
    }
    let screen = render_app_to_string(&mut app, 40, 12);
    for label in [
        "Confirm HOST Command",
        "Run once",
        "[a] Approve for session",
        "Deny",
    ] {
        assert!(screen.contains(label), "{screen}");
    }
    app.handle_key(KeyEvent::from(KeyCode::End), (40, 12));
    let tail = render_app_to_string(&mut app, 40, 12);
    assert!(tail.contains("HOST (no Landlock)"));
    app.handle_key(KeyEvent::from(KeyCode::PageUp), (40, 12));
    let tail = render_app_to_string(&mut app, 40, 12);
    assert!(tail.contains("last-line^[[31m"), "{tail}");
    assert!(
        app.handle_key(
            KeyEvent {
                kind: KeyEventKind::Repeat,
                ..yes
            },
            (40, 12)
        )
        .is_empty()
    );
    assert_eq!(app.handle_key(yes, (40, 12)).len(), 1);
    app.handle_ui_event(UiEvent::CommandApprovalRequested(CommandApprovalRequest {
        op_id: OpId::new(22),
        ..req
    }));
    assert!(app.handle_key(yes, (40, 12)).is_empty());
    render_app_to_string(&mut app, 10, 3);
    assert_eq!(
        app.handle_key(KeyEvent::from(KeyCode::Esc), (10, 3)),
        vec![TuiAction::SendCommand(UiCommand::CommandApprovalDecision {
            op_id: OpId::new(22),
            approved: false,
            approve_for_session: false
        })]
    );
    assert_eq!(app.composer.text(), "draft");
}

#[test]
fn grouped_tool_output_remains_local_to_turn_and_preserves_draft_selection_and_history() {
    use len_core::ToolStatus;
    let mut app = make_app(true);
    app.theme = Theme::build(ColorDepth::None, ThemePolarity::Light);
    let draft = "ქართული界e\u{301}".repeat(7);
    app.composer.set_text(&draft);
    app.composer.move_left();
    let caret = app.composer.cursor();
    let first = TurnId::new(1);
    let latest = TurnId::new(2);
    app.transcript
        .push_user_prompt(first, &"abc界e\u{301}".repeat(15));
    app.transcript
        .push_tool_started(first, "a", "read_file", "{}");
    app.transcript.finish_tool_call(
        first,
        "a",
        ToolStatus::Succeeded,
        None,
        Some("older".into()),
        2,
    );
    app.transcript.push_user_prompt(latest, "current");
    for (id, status) in [
        ("b", ToolStatus::Rejected),
        ("c", ToolStatus::Failed),
        ("d", ToolStatus::Succeeded),
    ] {
        app.transcript
            .push_tool_started(latest, id, "run_command", "{}");
        app.transcript.finish_tool_call(
            latest,
            id,
            status,
            Some("summary".into()),
            Some(format!("\x1b[31moutput-{id}\x1b[0m\n{}", "界".repeat(24))),
            30,
        );
    }
    app.transcript
        .append_content_delta(latest, "answer\n\n```rs\nfn main() {}\n```");
    let dump = app.transcript.plain_transcript_dump();
    let folded = render_app_to_string(&mut app, 80, 24);
    for label in ["denied run_command", "failed run_command", "30ms", "answer"] {
        assert!(folded.contains(label), "{folded}");
    }
    let toggle = KeyEvent::new(KeyCode::Char('t'), KeyModifiers::CONTROL);
    assert!(app.handle_key(toggle, (80, 24)).is_empty());
    let open = render_app_to_string(&mut app, 120, 35);
    assert!(
        open.contains("output-b")
            && open.contains("output-d")
            && !open.contains("older")
            && !open.contains('\x1b'),
        "{open}"
    );
    assert_eq!(dump, app.transcript.plain_transcript_dump());
    app.handle_key(toggle, (120, 35));
    app.handle_key(
        KeyEvent::new(KeyCode::Home, KeyModifiers::CONTROL),
        (120, 35),
    );
    render_app_to_string(&mut app, 80, 24);
    let area = app.last_transcript_area;
    app.transcript.start_selection(area, 5, area.y);
    app.transcript.update_selection(area, 67, area.y);
    let text = app.transcript.finish_selection().unwrap();
    let anchor = app.transcript.scroll_anchor;
    for (w, h) in [(40, 12), (5, 3), (120, 35), (80, 24)] {
        app.transcript.append_content_delta(latest, "more text\n");
        let screen = render_app_to_string(&mut app, w, h);
        if w >= 40 {
            assert!(screen.contains("Ctrl+End latest"), "{screen}");
        }
        assert_eq!(
            app.transcript.selected_text().as_deref(),
            Some(text.as_str())
        );
        assert_eq!(anchor, app.transcript.scroll_anchor);
        assert_eq!(app.composer.cursor(), caret);
        assert_eq!(app.composer.text(), draft);
    }
    app.handle_key(KeyEvent::new(KeyCode::End, KeyModifiers::CONTROL), (80, 24));
    assert_eq!(
        app.transcript.scroll_anchor,
        transcript::ScrollAnchor::Bottom
    );
}
